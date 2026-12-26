<img src="imagens/capa.svg" width="100%" alt="Laboratório de detecção com SIEM: a lab-kali ataca, a lab-windows registra e a lab-wazuh detecta">

# Laboratório de detecção com SIEM

Como saber que alguém está atacando um computador? Este projeto responde na prática: eu ataco uma máquina Windows minha, em rede isolada, e verifico o que o SIEM [Wazuh](https://wazuh.com/) enxerga.

- **8 ataques**, cada um com uma página que explica o ataque, o registro que ele deixa, a regra e os falsos positivos.
- **7 detecções próprias validadas**, com 3 de 3 ataques detectados em cada uma. A oitava foi bloqueada pelo Windows antes de poder ser testada.
- **1 incidente simulado**, com sete ataques em sequência e um relatório no fim.

**Por onde começar?** Leia a [detecção de PowerShell codificado](deteccoes/02-powershell-codificado/README.md), que as regras de fábrica não viram, ou o [relatório do incidente](incidente/README.md).

## Como funciona

```mermaid
flowchart LR
    subgraph REDE["Rede interna isolada, sem internet"]
        K["<b>lab-kali</b><br>ataca pela rede"]
        W["<b>lab-windows</b><br>é atacada e registra tudo<br>Sysmon e agente do Wazuh"]
        S["<b>lab-wazuh</b><br>recebe os registros<br>e aplica as regras"]
    end
    K -->|"força bruta"| W
    W -->|"eventos"| S
    S --> F["<b>Finding</b><br>um evento casou<br>com uma regra"]
    F --> A["<b>Alert</b><br>vários findings<br>formam um padrão"]

    classDef ataque fill:#b42318,stroke:#7a1610,color:#ffffff
    classDef aviso fill:#f5b83d,stroke:#9a6b00,color:#1f1f1f
    class K ataque
    class A aviso
```

O Wazuh 5.0 separa três coisas que é fácil confundir:

| Termo | O que é | Exemplo |
|---|---|---|
| **Evento** | O registro de algo que aconteceu. Não quer dizer ataque | Uma senha errada |
| **Finding** | Um evento que casou com uma regra | A regra de falha de logon viu a senha errada |
| **Alert** | Um padrão formado por vários findings | Cinco ou mais senhas erradas e depois a certa |

Nenhum dos três é um incidente. Isso quem conclui é a pessoa que investiga.

## As detecções

Cada ataque rodou primeiro só com as regras de fábrica. A regra própria veio depois, sabendo o que já era coberto.

| # | Ataque | MITRE ATT&CK | O que a fábrica viu | O que a regra própria acrescenta | Resultado |
|---|---|---|---|---|---|
| [01](deteccoes/01-forca-bruta/README.md) | Força bruta pela rede | T1110.001 | Cada senha errada, separada | **Um alerta** quando as falhas terminam em sucesso | 3 de 3 |
| [02](deteccoes/02-powershell-codificado/README.md) | PowerShell codificado | T1059.001 | **Nada** | A detecção em si | 3 de 3 |
| [03](deteccoes/03-tarefa-agendada/README.md) | Tarefa agendada | T1053.005 | Sim | Nada novo, foi exercício | 3 de 3 |
| [04](deteccoes/04-chave-run/README.md) | Chave Run do registro | T1547.001 | Sim, mas também acusa o Edge | **Ignora o Edge** verdadeiro | 3 de 3 |
| [05](deteccoes/05-acesso-lsass/README.md) | Roubo de credenciais do LSASS | T1003.001 | Sim, e o Defender bloqueou | Reserva, **não validada** | bloqueado |
| [06](deteccoes/06-conta-local/README.md) | Conta local nova | T1136.001 | Sim, em nível baixo | Um sinal único, em nível médio | 3 de 3 |
| [07](deteccoes/07-limpeza-logs/README.md) | Limpeza de logs | T1685.005 | Sim | Quase nada: um sinal com nome próprio | 3 de 3 |
| [08](deteccoes/08-defender-desativado/README.md) | Antivírus desligado | T1685 | Sim, em nível médio | Um sinal só para isso, em nível alto | 3 de 3 |

**O que aprendi com a tabela:** regra própria nem sempre é necessária. Em vários casos a de fábrica já bastava. O ganho real apareceu em três: a 01, a 02 e a 04.

### Quanto tempo leva para detectar

| Detecção | Os três tempos | Medido a partir de |
|---|---|---|
| 01, força bruta | 125,0 s, 101,8 s e 78,6 s | logon com sucesso até o alert |
| 02, PowerShell codificado | 54,3 s, 19,9 s e 45,9 s | evento até o finding |
| 04, chave Run | 72,2 s, 36,6 s e 61,7 s | evento até o finding |
| 03, 06, 07 e 08 | não medido | |

As regras rodam a cada minuto, por isso a variação. Três execuções mostram que a regra se repete, mas não são estatística.

## O incidente simulado

Sete ataques em sequência, em 15 minutos: da força bruta à limpeza dos logs. O [relatório](incidente/README.md) separa o que os registros provam do que é só hipótese.

- **Os sete passos deixaram sinais no Wazuh**, inclusive a tentativa de roubar credenciais, que o Defender bloqueou.
- **Apagar o log não apagou a história.** O registro sumiu da máquina, mas a cópia já estava no Wazuh.
- **O incidente mostrou erros nas minhas regras**, corrigidos depois: uma disparava com o Edge, outra com um logon anônimo.

## Limitações

- **É um laboratório.** São três máquinas e pouco uso normal. Em uma empresa haveria muito mais ruído.
- **O incidente não foi investigado às cegas.** Quem investigou já conhecia os ataques.
- **O laboratório assume que o atacante já é administrador** depois da força bruta. Ele não mostra como isso aconteceria.
- **As condições variaram.** As detecções 01, 02 e 04 foram refeitas com o snapshot restaurado e tempo medido. As outras rodaram em sequência rápida, sem medir o tempo.
- Cada página termina com as formas de escapar daquela detecção.

## Como reproduzir

Você precisa de um computador com cerca de 32 GB de memória, do VirtualBox e de tempo. As versões exatas estão em [versoes.md](ambiente/versoes.md).

1. **Crie as três máquinas** em uma rede interna do VirtualBox: Ubuntu Server com o Wazuh, Windows 11 de avaliação e Kali.
2. **Prepare o Windows** com [preparar-windows.ps1](ambiente/preparar-windows.ps1) e [auditoria.ps1](ambiente/auditoria.ps1). Instale o Sysmon com [sysmon-lab.xml](ambiente/sysmon-lab.xml).
3. **Tire a internet das três** e confira com [verificar-isolamento.ps1](ambiente/verificar-isolamento.ps1). Se algo falhar, não rode nenhum ataque.
4. **Tire um snapshot** do Windows limpo.
5. **Crie as regras** no painel do Wazuh a partir dos arquivos `regra.yml` e ligue cada uma em um detector. O painel usa um formato um pouco diferente do Sigma.
6. **Rode o ataque** descrito na página e meça com [medir_findings.py](ambiente/medir_findings.py).

<details>
<summary>As três máquinas</summary>

| Máquina | Sistema | Memória | IP na rede interna |
|---|---|---|---|
| `lab-wazuh` | Ubuntu Server 24.04, Wazuh 5.0.0 | 8 GB | 10.10.10.10 |
| `lab-windows` | Windows 11 Enterprise de avaliação, Sysmon, Atomic Red Team | 6 GB | 10.10.10.20 |
| `lab-kali` | Kali Linux, NetExec | 4 GB | 10.10.10.30 |

A `lab-wazuh` tem uma segunda placa, que só alcança o computador, para abrir o painel. Nenhuma tem acesso à internet durante os testes.

</details>

## Organização

| Pasta | O que tem |
|---|---|
| [deteccoes/](deteccoes) | Uma pasta por ataque: explicação, regra e evento de exemplo |
| [incidente/](incidente) | Relatório do incidente simulado |
| [resultados/](resultados) | [Planilha das execuções](resultados/execucoes.csv) e [linha de base](resultados/linha-de-base.md), o que o Wazuh acusa em um dia normal |
| [ambiente/](ambiente) | Scripts de preparação, versões e [campos conferidos](ambiente/campos.md) |

## Aviso

Todos os ataques foram feitos em máquinas minhas, em rede isolada. Não use estas técnicas em sistemas sem autorização por escrito do responsável.

## Créditos

- [Wazuh](https://wazuh.com/), o SIEM.
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team), os testes de ataque.
- [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon), os registros detalhados do Windows.
- [NetExec](https://github.com/Pennyw0rth/NetExec), a força bruta.
- [MITRE ATT&CK](https://attack.mitre.org/), a classificação das técnicas.

## Autor

Pedro Augusto Hackner Bittencourt · [GitHub](https://github.com/PedroAHB) · [LinkedIn](https://www.linkedin.com/in/pedrohackner)
