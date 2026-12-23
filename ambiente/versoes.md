# Versões do laboratório

A coluna "Instalado" só recebe o que foi lido na máquina. `a registrar` significa que o item ainda não foi instalado ou conferido.

| Item | Previsto | Instalado |
|---|---|---|
| Wazuh (manager, indexer, dashboard e agente) | 5.0.0 | 5.0.0 nos quatro; pacotes do servidor 5.0.0-1 (22/12/2026) |
| Conteúdo CTI: `local_offset` das regras e data | o do dia do congelamento | regras 1702, IOCs 1151302, vulnerabilidades 1050815 (22/12/2026). Atualização agendada desligada em 23/12/2026; os três valores continuaram iguais depois do reinício |
| Integrações de fábrica ativas | padrão, mais as necessárias para Sysmon, PowerShell e Defender | 28 de 135, já ativas na instalação (22/12/2026). As de Windows: `windows`, `windows-sysmon`, `windows-security`, `windows-powershell`, `windows-defender` e `windows-system` |
| Ubuntu Server | 24.04 LTS | 24.04.5 LTS, kernel 6.8.0-163-generic (22/12/2026) |
| Windows 11 Enterprise (versão e build) | avaliação atual | Enterprise Evaluation 26H2, build 26300.10251 (22/12/2026) |
| Sysmon | versão atual | 15.31 (22/12/2026) |
| SHA-256 do `sysmon-lab.xml` | o do arquivo usado na instalação | `c25d82c62ad0745f8bbf10bc4b52658bc9a4e9b93374393f3b2fc90462d3b3d5` |
| Microsoft Defender (plataforma e assinaturas) | as do dia do congelamento | plataforma 4.18.26110.10, motor 1.1.26110.10, assinaturas 1.467.128.0 (22/12/2026; iguais em 23/12/2026, já sem internet) |
| Invoke-AtomicRedTeam | 2.3.0 | 2.3.0, com powershell-yaml 0.4.12 (22/12/2026) |
| Commit dos testes do Atomic Red Team | `a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6` | o mesmo; sete arquivos em `C:\AtomicRedTeam`, pré-requisitos atendidos sem internet (22/12/2026) |
| Kali | 2026.1 | 2026.2, kernel 6.19.14+kali-amd64 (22/12/2026) |
| NetExec | versão do Kali | 1.5.1, pacote 1.5.1-0kali2 (22/12/2026) |
| VirtualBox | 7.2.24 | 7.2.24 |
| MITRE ATT&CK | v20.1 | não se instala; é a versão de referência das técnicas |

## Snapshots-base

Criados em 23/12/2026, com as VMs desligadas pelo próprio sistema.

| Snapshot | VM | Conteúdo |
|---|---|---|
| `base-wazuh` | `lab-wazuh` | conteúdo de detecção congelado |
| `base-windows` | `lab-windows` | agente, Sysmon, auditoria e Atomic Red Team prontos; Defender ligado |

A restauração do `base-windows` foi testada no mesmo dia. O arquivo criado depois do snapshot sumiu, o agente voltou ativo com o mesmo ID, sem duplicata, e um `whoami` novo chegou ao Wazuh. O `base-wazuh` ainda não foi restaurado. Os relógios das três VMs diferiam em menos de 0,3 segundo.

## Resultado do piloto

Executado em 22/12/2026.

| Prova | O que verifica | Resultado |
|---|---|---|
| A | Os eventos chegam ao Wazuh | aprovada: Sysmon 1 do `whoami` e Security 4625 |
| B | Os campos têm os valores do Windows | aprovada: ver `campos.md` |
| C | Uma regra própria é promovida até o Custom | aprovada, sem erro |
| D | A regra própria gera um finding | aprovada: `whoami` às 21:40:16, finding visível às 21:41:31 |

- **Caminho usado:** A, sem copiar decodificadores. A regra própria usa os eventos já decodificados pela integração de fábrica `windows`.
- **Dois findings por execução:** a regra do piloto casou com o início (Sysmon 1) e o fim (Sysmon 5) do mesmo processo. As regras definitivas precisam filtrar `event.code`.
- **Limitação:** o finding não guarda a hora em que foi criado. O tempo de detecção terá de ser medido de outra forma.

**Decisão (22/12/2026): o laboratório segue com o Wazuh 5.0.** A alternativa era a 4.14, caso alguma prova falhasse.
