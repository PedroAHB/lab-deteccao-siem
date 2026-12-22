# Campos confirmados no piloto

Correspondência entre o que o Windows registra e o nome do campo no Wazuh. Uma linha só é preenchida depois de comparar o mesmo evento no Visualizador de Eventos e no painel.

| Evento | Campo no Windows | Campo no Wazuh | Valor conferido |
|---|---|---|---|
| Sysmon 1 | `Image` | a registrar | |
| Sysmon 1 | `CommandLine` | a registrar | |
| Sysmon 1 | canal de origem | a registrar | |
| Security 4625 e 4624 | `IpAddress` | a registrar | |
| Security 4625 e 4624 | `TargetUserName` | a registrar | |
| Security 4625 | resultado: falha | a registrar | |
| Security 4624 | resultado: sucesso | a registrar | |
| Finding | hora de criação | a registrar | |
