# 06. Criação de conta local

## 1. Resumo

Detecta a criação de uma conta de usuário local no Windows. Técnica MITRE ATT&CK **T1136.001** (Create Account: Local Account), tática **Persistence (TA0003)**. Termina em **finding** (detector `lab-windows-proprias`, a cada 1 minuto).

## 2. O ataque

O atacante cria uma conta local para ter uma porta de entrada própria, que sobrevive mesmo se a senha original for trocada ou a invasão inicial for descoberta.

- **Teste:** Atomic Red Team `T1136.001`, GUID `6657864e-0323-4206-9344-ac9cd7265a4f` ("Create a new user in a command prompt"): `net user /add T1136.001_CMD`.
- **Privilégio:** `lab-operador` (administrador).
- **Estado das proteções:** todas ligadas (Defender e proteção contra adulteração). Criar conta não é bloqueado pelo Defender.

## 3. Evidência

O evento principal é o **Security 4720**, normalizado pelo Wazuh:

| Campo no Wazuh | O que mostra | Valor no teste |
|---|---|---|
| `event.code` | tipo do evento | `4720` |
| `user.target.name` | a conta criada | `T1136.001_CMD` |
| `user.name` | quem criou | `lab-operador` |
| `event.action` | ação normalizada | `user-created` |
| `event.reason` | sessão de quem criou | `SubjectLogonId=0x3c5070` |

**O que prova:** que uma conta local foi criada, por quem e quando. **O que não prova:** se foi legítima — isso depende do contexto (quem, quando, se havia um pedido).

## 4. Linha de base

Só com as regras de fábrica, uma única criação de conta gera a regra `New user account created` (nível **baixo**), além de outras cinco de efeitos secundários (grupo, senha, habilitação), em outros eventos. A de fábrica detecta, mas em nível baixo e com ruído.

## 5. Regra própria

Um Sigma simples que casa com `event.code: 4720`, em nível **médio**, mapeado em Persistence → T1136 → T1136.001. Arquivo: [`regra.yml`](regra.yml). No painel do Wazuh 5.0 ela foi criada pelo Visual Editor (espaço Draft) e promovida até o Custom.

**O que acrescenta:** um alerta único e direto por conta criada, em nível médio (acima do baixo da de fábrica), fácil de achar no painel. Como a de fábrica já cobre bem este caso, o valor da regra própria aqui é dar um sinal claro e servir de base para as detecções seguintes.

## 6. Resultados

Execuções em 24/12/2026, com todas as proteções ligadas:

| Execução | Início (UTC) | Resultado | Regra própria | Conta |
|---|---|---|---|---|
| 1 | 13:06:40 | detectado | Lab 06 - Conta local criada | `T1136.001_CMD` |
| 2 | 13:07:03 | detectado | Lab 06 - Conta local criada | `T1136.001_CMD` |
| 3 | 13:07:24 | detectado | Lab 06 - Conta local criada | `T1136.001_CMD` |

**3 de 3 execuções** geraram o finding da regra própria. A ação legítima (`net user lab-alvo`, apenas consulta) **não** disparou.

As três foram feitas na mesma sessão do Windows, com cerca de 20 segundos entre elas. Tempo de detecção: `não medido`.

## 7. Falsos positivos

A ação legítima testada foi `net user lab-alvo` (consultar uma conta), que não cria nada e, como esperado, não gerou finding.

O falso positivo real é um **administrador criando uma conta de verdade**: isso dispara a regra. A diferença entre ataque e administração está no contexto — quem criou, em que horário, e se havia um pedido ou mudança planejada. Em um ambiente com criação frequente de contas, a regra seria ruidosa.

## 8. Resposta

1. **Verificar primeiro:** quem criou (`user.name`), quando, e se havia autorização para isso.
2. **Conter:** se não autorizada, desabilitar e depois remover a conta; revisar a que grupos ela foi adicionada.
3. **Escalar:** se a criação vier junto de outros sinais (logon suspeito, elevação, execução incomum), tratar como comprometimento e preservar os logs.

## 9. Limitações

- A regra pega **conta local**; uma conta **de domínio** gera outro evento e não casaria.
- Um atacante pode **reaproveitar uma conta existente** (habilitar a Guest, mudar a senha) em vez de criar uma nova.
- A criação durante os primeiros segundos após o boot pode não chegar ao Wazuh (ponto cego da inicialização, visto na linha de base).
- A regra dispara em **toda** criação, inclusive as legítimas: a triagem depende do contexto, não da regra.
