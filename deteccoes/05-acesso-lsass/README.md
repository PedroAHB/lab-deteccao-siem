# 05. Acesso ao LSASS

## 1. Resumo

Tentativa de **ler a memória do processo `lsass.exe`** para roubar credenciais. Técnica MITRE ATT&CK **T1003.001** (OS Credential Dumping: LSASS Memory), tática **Credential Access (TA0006)**.

**Resultado desta detecção é diferente das outras:** nesta `lab-windows` o ataque é **totalmente prevenido** por duas camadas do próprio Windows, então ele **não chega a acessar o LSASS** e não gera o evento que a regra detectaria. A página documenta a prevenção e deixa a regra como **camada de reserva** para hosts sem essa proteção.

## 2. O ataque

O atacante lê a memória do `lsass`, onde ficam segredos de autenticação, e salva num arquivo para extrair credenciais depois.

- **Teste:** Atomic Red Team T1003.001, GUID `2536dee2-12fb-459a-8c37-971844fa73be` ("Dump LSASS.exe Memory using comsvcs.dll"): `rundll32.exe comsvcs.dll, MiniDump <pid do lsass> <arquivo> full`.
- **Privilégio:** `lab-operador` (administrador).
- **Estado das proteções:** testado com tudo ligado e também com a proteção em tempo real desligada.

## 3. O que aconteceu: prevenção em duas camadas

| Cenário | Resultado |
|---|---|
| **Proteções ligadas** | O Defender (regra **ASR** de roubo de credenciais do LSASS) bloqueia o `rundll32`: **"Access is denied"**. Nenhum dump. |
| **Proteção em tempo real desligada** | O dump **ainda falha** — nenhum arquivo é criado. Causa: **LSA Protection** (`RunAsPPL = 2`, com trava UEFI). O `lsass` roda como **processo protegido (PPL)** e nem o administrador consegue abrir a memória dele. |

Confirmado por consulta ao Wazuh: **nenhum evento Sysmon 10** de acesso ao `lsass` com `GrantedAccess` anormal foi gerado em nenhum dos cenários, e o arquivo de dump nunca foi criado. O ataque é barrado **antes** de tocar a memória do LSASS.

## 4. Linha de base

Com as proteções ligadas, o Defender acusa o bloqueio (evento de malware/ASR). No uso normal, o `lsass` é aberto o tempo todo por processos legítimos (`svchost.exe`, `MsMpEng.exe`, `MicrosoftEdgeUpdate.exe`, `wazuh-agent.exe`, `taskmgr.exe`), sempre com um conjunto conhecido de acessos — `0x1000`, `0x2000`, `0x3000`, `0x100000`, `0x101000` — **nenhum deles com leitura de memória**.

## 5. Regra própria (reserva)

Um Sigma que casa com **Sysmon 10** (`event.code: 10`) sobre o `lsass.exe`, quando o `GrantedAccess` (`event.reason`) **não** é um dos valores normais — ou seja, um acesso incomum, como o `PROCESS_VM_READ (0x0010)` que o dump pede. Arquivo: [`regra.yml`](regra.yml).

**Nesta máquina a regra não foi implantada no detector**, porque o ataque é prevenido e nunca gera o evento. Ela fica documentada como **camada de detecção para hosts sem LSA Protection**, onde o dump conseguiria acessar o LSASS e o Sysmon 10 apareceria. O [`evento.json`](evento.json) mostra um acesso **normal** (0x1000), que a regra ignora.

## 6. Resultados

| Execução | Estado das proteções | Resultado |
|---|---|---|
| 1 | tudo ligado | **prevenido** pelo Defender (ASR, "Access is denied") |
| 2 | proteção em tempo real desligada | **prevenido** pela LSA Protection (PPL); dump falha, sem arquivo |

**0 de 2 execuções** acessaram o LSASS — o ataque não foi detectado porque foi **prevenido** (não há o que detectar). A validação possível aqui foi negativa: nenhum Sysmon 10 anormal, confirmando que a prevenção funciona.

## 7. Falsos positivos

Como a regra não roda neste host, não há falsos positivos observados. Se fosse usada num host sem LSA Protection, o falso positivo real seria um processo legítimo novo abrindo o `lsass` com um acesso ainda não catalogado — a regra depende da lista de acessos normais, que precisa ser mantida.

## 8. Resposta

1. **Valorizar a prevenção:** aqui o ataque é barrado pelo Defender e pela LSA Protection — defesa em profundidade funcionando.
2. **Se a prevenção cair:** este ataque costuma vir **depois** de desligar o Defender (ver [detecção 08](../08-defender-desativado/)); por isso a regra Sysmon 10 é a rede de segurança para quando a primeira camada falha.
3. **Investigar o acesso:** num host sem LSA Protection, cruzar o Sysmon 10 (quem abriu o `lsass` e com qual acesso) com o processo de origem.

## 9. Limitações

- A regra **não pôde ser exercitada** nesta máquina: o ataque é prevenido antes de gerar o evento. O que se validou foi a prevenção, não a detecção.
- A `LSA Protection` está com **trava UEFI** (`RunAsPPL 2`); desligá-la para testar exigiria mexer na UEFI e reiniciar, enfraquecendo um controle real — fora do escopo.
- A regra identifica o acesso anormal por **exclusão** dos valores conhecidos; é frágil se surgir um novo acesso legítimo, e não cobre técnicas que leem o LSASS sem passar pelo `OpenProcess` observável (ex.: via driver).
- Outras formas de roubo de credenciais (DPAPI, SAM, tickets Kerberos) são outras técnicas, fora desta regra.
