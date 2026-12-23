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
