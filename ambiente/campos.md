# Campos confirmados no piloto

Correspondência entre o que o Windows registra e o nome do campo no Wazuh. Uma linha só é preenchida depois de comparar o mesmo evento no Visualizador de Eventos e no painel.

| Evento | Campo no Windows | Campo no Wazuh | Valor conferido |
|---|---|---|---|
| Sysmon 1 | `Image` | `process.executable` | `C:\Windows\System32\whoami.exe` |
| Sysmon 1 | `CommandLine` | `process.command_line` | `"C:\WINDOWS\system32\whoami.exe"` |
| Sysmon 1 | canal de origem | `event.dataset` | `sysmon` |
| Security 4625 e 4624 | `IpAddress` | `source.ip` | `10.10.10.30` |
| Security 4625 e 4624 | `TargetUserName` | `user.target.name` | `lab-alvo` |
| Security 4625 | resultado: falha | `event.outcome` | `failure` (`event.action` = `authentication-failure`) |
| Security 4624 | resultado: sucesso | `event.outcome` | `success` (`event.action` vem vazio) |
| Sysmon 1, Security 4625 e 4624 | hora do evento | `event.start` | igual ao Windows, em milissegundos |
| Finding | hora de criação | não existe | `@timestamp` e `event.start` são copiados do evento |
| Finding | nome da regra | `wazuh.rule.title` | `Piloto - whoami executado` |
| Finding | espaço que decodificou o evento | `wazuh.space.name` | `standard`, mesmo com regra própria |

## O que o piloto mostrou

Teste de 22/12/2026: um `whoami` na `lab-windows` e dois logins SMB da `lab-kali` com a conta `lab-alvo`, um com senha errada e um com a correta.

- **Hora:** `@timestamp` é a hora em que o evento chegou ao Wazuh, de 0,4 a 8,4 segundos depois do evento. A hora real está em `event.start`.
- **Conta:** `user.name` também trouxe `lab-alvo` nos dois logins. Nos logons de serviço, porém, ele traz a conta que pediu o logon (`LAB-WINDOWS$`). Por isso as regras próprias vão usar `user.target.name`.
- **Índice:** Sysmon e Security ficam em `wazuh-events-v5-system-activity`, com `wazuh.integration.name` igual a `windows`.
- **Cópias:** nenhuma. Cada evento conferido apareceu uma vez no Wazuh.
- **Ruído do Atomic Red Team:** o `Invoke-AtomicTest` roda um `whoami` por teste, mesmo só com `-CheckPrereqs` (visto em 23/12/2026). Esse `whoami` não faz parte do ataque e não deve contar como detecção.

| Tentativa | 4625 `lab-alvo` | 4624 `lab-alvo` | 4624 `ANONYMOUS LOGON` |
|---|---|---|---|
| Senha errada | 1 | 0 | 1 |
| Senha correta | 0 | 1 | 1 |

Cada tentativa também gera um logon anônimo com sucesso, mesmo com a senha errada. A detecção de força bruta precisa ignorá-lo.

## Campos lidos nos eventos já recebidos

Leitura de 23/12/2026, só no Wazuh. Falta comparar com o Visualizador de Eventos, o que será feito na linha de base.

| Evento | O que mostra | Campo no Wazuh | Exemplo |
|---|---|---|---|
| Sysmon 10 | processo que abriu | `process.executable` | `C:\WINDOWS\system32\svchost.exe` |
| Sysmon 10 | processo aberto | `file.path` | `C:\WINDOWS\system32\lsass.exe` |
| Sysmon 10 | acesso pedido (`GrantedAccess`) | `event.reason` | `0x1000` |
| Sysmon 13 | chave e valor gravados | `registry.path` | `HKU\...\CurrentVersion\Run\MicrosoftEdgeAutoLaunch_...` |
| Sysmon 13 | conteúdo gravado | `registry.data.strings` | caminho do `msedge.exe` |
| PowerShell 4104 | texto do script | `message` | campo de texto, não exato |
| Security 4702 | nome da tarefa alterada | não aparece | só `event.action` = `scheduled-task-modified` |
| Defender 5007 | configuração alterada | `registry.path` | `HKLM\SOFTWARE\Microsoft\Windows Defender\...` |

Todos ficam em `wazuh-events-v5-system-activity`. O `event.dataset` é `sysmon`, `security`, `powershell-operational` ou `defender`.

## Um login, dois eventos

Quando um administrador entra no Windows, o sistema grava dois eventos 4624 no mesmo segundo: um da sessão com privilégio elevado (`ElevatedToken=%%1842` em `event.reason`) e outro da sessão comum (`%%1843`).

No login de 23/12/2026 às 12:28:39 UTC, os dois eventos chegaram ao Wazuh, mas houve um só finding de fábrica, o da sessão comum. O motivo ainda não foi investigado. Por isso, o número de findings não serve para contar logins: a contagem é feita nos eventos.

## Campos conferidos na linha de base dos ataques

Cada evento foi comparado com o original do Windows em 23/12/2026.

### Security 4720: conta criada

| No Windows | No Wazuh | Valor no teste |
|---|---|---|
| `TimeCreated` | `event.start` | igual, até a fração de segundo |
| `TargetUserName` | `user.target.name` | `T1136.001_CMD` (a conta nova) |
| `TargetSid` | `user.target.id` | SID da conta nova |
| `SubjectUserName` | `user.name` | `lab-operador` (quem criou) |
| `SubjectLogonId` | `event.reason` | `SubjectLogonId=0x3c5070` |

O evento também traz `event.action` = `user-created`.

### Sysmon 13: valor gravado na chave Run

| No Windows | No Wazuh | Valor no teste |
|---|---|---|
| `Image` | `process.executable` | `C:\WINDOWS\system32\reg.exe` |
| `TargetObject` | `registry.path` | `HKU\...\CurrentVersion\Run\Atomic Red Team` |
| nome do valor | `registry.value` | `Atomic Red Team` |
| `Details` | `registry.data.strings` | `C:\Path\AtomicRedTeam.exe` |
| `User` | `user.name` | `lab-operador` |

### Security 4698: tarefa agendada criada

| No Windows | No Wazuh | Valor no teste |
|---|---|---|
| `TaskName` | `event.reason` | `\spawn SubjectLogonId=0x3c5070` |
| comando da tarefa | `process.command_line` | `C:\windows\system32\cmd.exe` |
| `SubjectUserName` | `related.user` | `lab-operador` |

Diferente do 4702, o 4698 traz o nome da tarefa e o comando que ela executa. No Sysmon 1, `process.command_line` traz o comando completo do `schtasks.exe`.

### PowerShell codificado

| Evento | Campo | O que mostra |
|---|---|---|
| Sysmon 1 | `process.command_line` | `powershell.exe  -e JgAgACgA...`, com dois espaços antes do `-e` |
| PowerShell 4104 | `message` | o comando decodificado e, em outro evento, o texto final `Write-Host 'Hello, from PowerShell!'` |

### Força bruta: 4625 e 4624

| Campo | O que mostra | Valor no teste |
|---|---|---|
| `source.ip` | de onde veio a tentativa | `10.10.10.30` (a `lab-kali`) |
| `user.target.name` | conta alvo | `lab-alvo` |
| `event.code` | 4625 falha, 4624 sucesso | 8 e 1 |

Para separar o ataque dos logins locais, filtrar por `source.ip`. Logins interativos locais vêm de `127.0.0.1`.

### Limpeza de logs: 104 e 1102

| Evento | Canal | `event.action` no Wazuh | Observação |
|---|---|---|---|
| 104 | System | `security-log-cleared` | log System limpo |
| 1102 | Security | `security-log-cleared` | `message` = "The audit log was cleared" |

Nenhum dos dois traz o processo que limpou. Para isso, usar o Sysmon 1 do `wevtutil.exe`.

### Defender: 5001

| Evento | `event.action` no Wazuh | Observação |
|---|---|---|
| 5001 | `real-time-protection-disabled` | o alvo da detecção 8 |
| 5004 | `config-modified` | ruído |
| 5007 | (defender) | mudança de configuração; muito comum |

O `Get-MpComputerStatus` pode mostrar a proteção ligada logo depois, porque o Windows a religa; vale o evento 5001, não o estado atual.
