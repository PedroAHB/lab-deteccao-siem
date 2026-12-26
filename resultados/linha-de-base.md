# Linha de base

O que o Wazuh acusa quando nada de errado acontece. Só as regras de fábrica estavam ativas.

## Como foi medida

| Item | Valor |
|---|---|
| Período | 23/12/2026, das 12:37:55 às 13:11:17 UTC (33 minutos) |
| Estado inicial | snapshot `base-windows` restaurado, Defender ligado |
| Uso | Edge, Gerenciador de Tarefas, Configurações, Bloco de Notas, comandos simples no PowerShell, saída da conta e nova entrada |
| Eventos recebidos | 1.300 |
| Findings | 19, de 9 regras |

O período começa com a máquina ligando. A reinicialização prevista não aconteceu; no lugar dela houve uma saída da conta e uma nova entrada.

## Findings do uso normal

| Finding | Severidade | Evento | Vezes | Origem |
|---|---|---|---|---|
| Files searched for passwords (PowerShell) | alta | PowerShell 4104 | 1 | script com `secedit` e `Select-String PasswordHistorySize` |
| Registry Run key persistence set | média | Sysmon 13 | 2 | `msedge.exe`, valor `MicrosoftEdgeAutoLaunch_...` |
| Windows registry key or value modified | baixa | Sysmon 12 e 13 | 6 | `msedge.exe`, na mesma chave Run |
| Local accounts listed with net user (Sysmon) | baixa | Sysmon 1 | 2 | `net user`, iniciado por `wazuh-agent.exe` |
| Administrator privileges assigned at logon | informativa | Security 4672 | 2 | login de `lab-operador` |
| Explicit credentials used on this host | informativa | Security 4648 | 2 | conta `lab-operador` |
| Successful user authentication | informativa | Security 4624 | 2 | login de `lab-operador` |
| User logged out | informativa | Security 4647 | 1 | saída de `lab-operador` |
| System service stopped | informativa | System 7023 | 1 | serviço Downloaded Maps Manager |

## Eventos que interessam às regras próprias

| Evento | No uso normal | O que isso ensina |
|---|---|---|
| Acesso ao LSASS (Sysmon 10) | 168 acessos: `svchost.exe` 140, `MsMpEng.exe` 16, `taskmgr.exe` 8, `MicrosoftEdgeUpdate.exe` 3, `wazuh-agent.exe` 1 | O acesso sozinho não é suspeito |
| Valores de acesso ao LSASS | `0x1000`, `0x3000` e `0x101000`. Fora do período, também `0x2000` e `0x100000` | Nenhum permite ler a memória do processo (`0x10`) |
| Gravação na chave Run (Sysmon 13) | 2, ambas do `msedge.exe` | O Edge precisa ser tratado na regra |
| PowerShell iniciado (Sysmon 1) | 11: 10 pelo `wazuh-agent.exe` e 1 pelo Terminal | O próprio Wazuh usa PowerShell |
| PowerShell com parâmetro iniciado por `-e` | 0 | Bom sinal para a regra de comando codificado |
| Login pela rede (4624) | 0 | Qualquer login pela rede se destaca neste laboratório |

## Limite encontrado: eventos da inicialização

O Windows gravou 75 eventos 4624 no período, e 39 chegaram ao Wazuh. Os 36 que faltam são todos dos primeiros segundos após ligar, até 12:38:05 UTC. O primeiro evento de cada canal chegou a partir de 12:38:09.

O que acontece antes de o agente começar a ler não aparece no Wazuh. Um ataque nesse intervalo não seria detectado.

## Por que três desses findings são normais

Os três têm nome assustador. O que muda a leitura é a mesma pergunta: **qual programa fez isso, e isso combina com o trabalho dele?**

### 1. Files searched for passwords (alta)

- **O que parece:** alguém procurando senhas em arquivos.
- **O que foi:** um script exportou a política de segurança do Windows com o `secedit` e procurou nela o texto `PasswordHistorySize`. Isso é o nome de uma configuração, quantas senhas antigas o Windows lembra, e não uma senha. A regra viu a palavra "password" e disparou.
- **Como confirmei:** no mesmo período, nove processos com `secedit` aparecem no Sysmon, todos iniciados pelo `wazuh-agent.exe`, com a conta `SYSTEM`. É o próprio Wazuh conferindo se a máquina está bem configurada.
- **Quando seria suspeito:** se a busca fosse em documentos do usuário ou se quem iniciou fosse um programa desconhecido.

### 2. Registry Run key persistence set (média)

- **O que parece:** um programa garantindo que vai abrir sozinho a cada logon, como faz um malware.
- **O que foi:** o Edge gravando a própria inicialização automática, no valor `MicrosoftEdgeAutoLaunch_...`.
- **Como confirmei:** quem gravou foi o `msedge.exe`, na pasta de instalação dele.
- **Quando seria suspeito:** se o nome fosse o do Edge, mas quem gravou fosse outro programa. Por isso a exceção da [detecção 04](../deteccoes/04-chave-run/README.md) exige o nome **e** o caminho completo.

### 3. Local accounts listed with net user (baixa)

- **O que parece:** um invasor listando as contas da máquina, um dos primeiros passos depois de entrar.
- **O que foi:** o comando `net user`, executado duas vezes no mesmo segundo, menos de um minuto depois de a máquina ligar.
- **Como confirmei:** os dois foram iniciados pelo `wazuh-agent.exe`, com a conta `SYSTEM`. Ninguém digitou nada.
- **Quando seria suspeito:** se o comando viesse de um terminal aberto por um usuário, ou logo depois de um logon estranho.

**O que levo disso:** a severidade é um ponto de partida, não a resposta. O finding mais grave do dia era o próprio Wazuh trabalhando. Também não dá para ignorar tudo que vem de um programa conhecido, porque um atacante pode imitar o nome dele: o caminho e o processo que iniciou contam mais.

## Ataques, só com as regras de fábrica

Uma execução de cada em 23/12/2026, na `lab-windows`, com todas as proteções ligadas. Entre um ataque e outro, 5 minutos de espera e a limpeza do Atomic Red Team.

| Detecção | Início (UTC) | Detectado? | Findings de fábrica |
|---|---|---|---|
| 6, criação de conta | 13:33:36 | Sim | 6: New user account created (baixa), User account modified (baixa), User account enabled, User password reset e dois User added to group (médias) |
| 4, chave Run | 13:39:38 | Sim | 4: Registry Run key persistence set e Run key or Winlogon autostart value set (médias), dois Windows registry key or value modified (baixas) |
| 3, tarefa agendada | 13:45:39 | Sim | 2: Scheduled task created with schtasks.exe e Scheduled task created (médias) |
| 2, PowerShell codificado | 13:51:33 | **Não** | nenhum |

O que cada um mostrou:

- **Conta:** uma única conta gerou 6 findings. O da criação tem severidade baixa, menor que a de efeitos secundários.
- **Chave Run:** a regra `Run key or Winlogon autostart value set (Sysmon)` disparou no ataque e não com o Edge no uso normal. A outra regra média disparou nos dois casos.
- **Tarefa agendada:** a mesma ação foi vista por duas fontes, o Sysmon e o log Security.
- **PowerShell codificado:** o Wazuh recebeu a linha de comando com `-e` e, no evento 4104, o comando já decodificado. Mesmo assim, nenhuma regra disparou em mais de 6 minutos. Para confirmar que o detector funcionava, um `net user` foi executado às 13:58 e gerou finding.

### Força bruta (detecção 1), medida à parte

A força bruta veio da `lab-kali` (`10.10.10.30`) contra a conta `lab-alvo`, por SMB: 8 senhas erradas e a correta no fim.

| Da `lab-kali` | Evento | Finding de fábrica | Nível |
|---|---|---|---|
| 8 falhas | 4625 | `Logon failed - lab-alvo`, um por falha | baixo |
| 1 sucesso | 4624 | `Successful user authentication - lab-alvo` | informativo |

**As regras de fábrica não correlacionam.** Cada falha vira um finding separado, de nível baixo, e nenhum alerta de força bruta é gerado. A conta não bloqueou (8 < 10). Essa é a lacuna da detecção 1: juntar as falhas em uma janela e destacar o caso perigoso, uma sequência de falhas seguida de sucesso.

Observação: no mesmo período houve logins locais da `lab-alvo` (origem `127.0.0.1`), da troca de conta no Windows. Eles não fazem parte do ataque e aparecem separados pela origem.

### Limpeza de logs (detecção 7)

Snapshot restaurado antes. O teste limpou o log System e depois o Security (`wevtutil cl`), como `lab-operador`.

| Limpeza | Evento | Finding de fábrica | Nível |
|---|---|---|---|
| System | 104 | `Windows event log cleared` | alto |
| Security | 1102 | `Windows event log cleared` e `Security event log cleared` | alto e médio |

**As regras de fábrica cobrem bem a limpeza**, com nível alto. A regra própria só se justifica se acrescentar **qual processo** limpou (o `wevtutil.exe`, pelo Sysmon 1), já que o 104 e o 1102 não trazem o comando. A decisão fica no passo 3.8. Ponto para a página: o log local some, mas a cópia já enviada continua no Wazuh.

### Defender desligado (detecção 8)

Snapshot restaurado antes, e a proteção contra adulteração desligada à mão na tela do Windows. O teste rodou quatro `Set-MpPreference`.

| Evento | O que é | Finding de fábrica | Nível |
|---|---|---|---|
| 5001 | proteção em tempo real desligada | `Microsoft Defender real-time protection disabled` | médio |
| 5007 | configuração alterada | `...protection setting changed ... DisableScriptScanning` | médio |
| 5004 | configuração modificada | `Configuration modified` | baixo |

**As regras de fábrica detectam o 5001** (nível médio), que é o evento-chave. Detalhe importante: a proteção em tempo real voltou a `True` em cerca de 1 segundo, porque o Windows a religou sozinho; mas o 5001 foi gerado no instante em que ela caiu. A regra própria deve mirar só o 5001, ignorando o ruído do 5007. Decisão no passo 3.8.

### Acesso ao LSASS (detecção 5), com proteções ligadas

Snapshot restaurado antes, com todas as proteções ligadas. O teste tentou despejar o LSASS com `comsvcs.dll` via `rundll32`.

| O que se observou | Resultado |
|---|---|
| Processo do despejo | **bloqueado** ("Access is denied" ao iniciar) |
| Sysmon 1 (rundll32) e Sysmon 10 (LSASS) | **nenhum** |
| Arquivo de despejo | não criado |
| Eventos do Defender | 1116 (ameaça detectada) e 1117 (ação tomada) |
| Finding de fábrica | `Malware file detected`, nível **alto**, com o comando completo |

**Com o Defender ligado, o ataque é detectado e bloqueado antes de tocar o LSASS**, então o Sysmon 10 que a detecção 5 miraria não aparece. Para ver esse Sysmon 10 é preciso rodar o teste com a proteção em tempo real desligada — isso é parte da construção da detecção 5, não da linha de base, e fica anotado para a próxima fase.

No primeiro ataque apareceu também `PowerShell remoting command run against a computer`. O evento é de antes da criação da conta e vem dos scripts do Atomic Red Team, por isso não conta como detecção.

## Força bruta (detecção 1), executada

Em 23/12/2026, da `lab-kali` contra `lab-alvo`: `nxc smb 10.10.10.20 -u lab-alvo -p senhas.txt --local-auth`. Resultado do atacante: 8 `STATUS_LOGON_FAILURE` e 1 `[+]` de sucesso; a conta não bloqueou (limite de 10). A contagem no Wazuh está na seção acima, "Força bruta (detecção 1), medida à parte".
