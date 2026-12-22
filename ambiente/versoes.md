# Versões do laboratório

A coluna "Instalado" só recebe o que foi lido na máquina. `a registrar` significa que o item ainda não foi instalado ou conferido.

| Item | Previsto | Instalado |
|---|---|---|
| Wazuh (manager, indexer, dashboard e agente) | 5.0.0 | dashboard e agente 5.0.0 (22/12/2026); manager e indexer a conferir |
| Conteúdo CTI: `local_offset` das regras e data | o do dia do congelamento | a registrar |
| Integrações de fábrica ativas | padrão, mais as necessárias para Sysmon, PowerShell e Defender | 28 de 135, já ativas na instalação (22/12/2026). As de Windows: `windows`, `windows-sysmon`, `windows-security`, `windows-powershell`, `windows-defender` e `windows-system` |
| Ubuntu Server | 24.04 LTS | 24.04.5 LTS, kernel 6.8.0-163-generic (22/12/2026) |
| Windows 11 Enterprise (versão e build) | avaliação atual | Enterprise Evaluation 26H2, build 26300.10251 (22/12/2026) |
| Sysmon | versão atual | 15.31 (22/12/2026) |
| SHA-256 do `sysmon-lab.xml` | o do arquivo usado na instalação | `c25d82c62ad0745f8bbf10bc4b52658bc9a4e9b93374393f3b2fc90462d3b3d5` |
| Microsoft Defender (plataforma e assinaturas) | as do dia do congelamento | a registrar |
| Invoke-AtomicRedTeam | 2.3.0 | a registrar |
| Commit dos testes do Atomic Red Team | `a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6` | a registrar |
| Kali | 2026.1 | 2026.2, kernel 6.19.14+kali-amd64 (22/12/2026) |
| NetExec | versão do Kali | 1.5.1, pacote 1.5.1-0kali2 (22/12/2026) |
| VirtualBox | 7.2.24 | 7.2.24 |
| MITRE ATT&CK | v20.1 | a registrar |

## Resultado do piloto

A registrar: provas A a D, caminho usado para a regra própria e decisão entre Wazuh 5.0 e 4.14.
