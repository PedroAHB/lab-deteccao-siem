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
