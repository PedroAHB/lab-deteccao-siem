# 03. Persistência por tarefa agendada

## 1. Resumo

Detecta a criação de uma **tarefa agendada** no Windows, usada para executar algo em um horário ou gatilho (logon, intervalo). Técnica MITRE ATT&CK **T1053.005** (Scheduled Task), táticas **Persistence (TA0003)** e **Execution (TA0002)**. Termina em **finding** (detector `lab-windows-proprias`, a cada 1 minuto).

## 2. O ataque

O atacante cria uma tarefa agendada que roda o seu programa de forma recorrente ou a cada logon — persistência (e também execução) que sobrevive a reinícios.

- **Teste:** `schtasks /create /tn <nome> /tr C:\Windows\System32\calc.exe /sc onlogon /f`. Corresponde ao método do Atomic Red Team T1053.005, executado direto no terminal.
- **Privilégio:** `lab-operador` (administrador). Uma tarefa de usuário comum é possível; tarefas do sistema exigem elevação.
- **Estado das proteções:** todas ligadas. Criar tarefa agendada não é bloqueado pelo Defender.

## 3. Evidência

O evento usado é o **Security 4698** (A scheduled task was created) — o evento canônico da criação de tarefa:

| Campo no Wazuh | O que mostra | Valor no teste |
|---|---|---|
| `event.code` | tipo do evento | `4698` |
| `event.action` | ação normalizada | `scheduled-task-created` |
| `event.reason` | nome da tarefa e sessão | `\PersistIncidente SubjectLogonId=0x1f9a29` (do incidente) |
| `process.command_line` | o que a tarefa executa | `calc.exe` (do incidente) |
| `user.name` | quem criou | `lab-operador` |
| `user.domain` | domínio/host do criador | `LAB-WINDOWS` |
| `host.name` | onde | `lab-windows` |

**O que prova:** que uma tarefa agendada foi criada, por quem e quando. **O que não prova:** se é maliciosa — isso depende do que a tarefa executa e do contexto.

## 4. Linha de base

Só com as regras de fábrica, criar uma tarefa já gera dois findings de nível médio: `Scheduled task created with schtasks.exe` (Sysmon) e `Scheduled task created` (Security 4698). **A regra própria não cobre nada novo**: ela serve de exercício e de sinal com nome próprio.

## 5. Regra própria

Um Sigma que casa com `event.code: 4698`, em nível **médio**, mapeado em Persistence → T1053 → T1053.005. Arquivo: [`regra.yml`](regra.yml). No painel do Wazuh 5.0 foi criada pelo Visual Editor (Draft), promovida ao Custom e **ligada no detector** `lab-windows-proprias`.

**Por que o 4698:** gera um finding por tarefa criada, independente da ferramenta (via `schtasks`, PowerShell ou API, todas passam pelo Agendador e geram o 4698). Como o 4698 é um evento **comum** (o Windows e apps criam tarefas), na validação filtrei por `user.name: lab-operador` para separar as minhas das tarefas do sistema.

## 6. Resultados

Execuções em 24/12/2026, com todas as proteções ligadas:

| Execução | Início (UTC) | Resultado | Regra própria | Tarefa |
|---|---|---|---|---|
| 1 | 23:26:18 | detectado | Lab 03 - Tarefa agendada | `LabSched1` |
| 2 | 23:26:33 | detectado | Lab 03 - Tarefa agendada | `LabSched2` |
| 3 | 23:26:48 | detectado | Lab 03 - Tarefa agendada | `LabSched3` |

**3 de 3 execuções** geraram o finding da regra própria. A ação legítima (`schtasks /query`, apenas consultar tarefas) **não** disparou — ela não cria nada, então não gera o 4698.

As três foram feitas na mesma sessão do Windows, com cerca de 15 segundos entre elas. Tempo de detecção: `não medido`.

## 7. Falsos positivos

A ação legítima testada foi **consultar** tarefas (`schtasks /query`), que é read-only e, como esperado, não gerou finding.

O falso positivo real é grande aqui: **o Windows, instaladores e administradores criam tarefas agendadas o tempo todo**, e todas geram o 4698. Isso aconteceu neste laboratório: em 26/12/2026, às 02:59 UTC, a regra disparou com a tarefa `PlatformExperiencesHelper_OnUnlock`, criada pelo próprio Windows. É a detecção mais ruidosa deste conjunto. A triagem depende de **quem** criou, **o que** a tarefa executa e **quando** — não da regra sozinha. Num ambiente real, valeria refinar (por exemplo, por processo criador ou por conteúdo da tarefa).

## 8. Resposta

1. **Verificar primeiro:** quem criou (`user.name`), o nome da tarefa (`event.reason`) e o que ela executa (`process.command_line`).
2. **Decidir:** se a tarefa chama um binário conhecido de um app instalado, provável legítima; se roda um script, um temporário ou um caminho incomum, tratar como persistência.
3. **Conter:** se maliciosa, remover a tarefa (`schtasks /delete`) e investigar o que ela executava e desde quando.

## 9. Limitações

- O 4698 dispara em **toda** criação de tarefa, inclusive as legítimas — alto volume, triagem obrigatória.
- O nome da tarefa vem junto com o identificador da sessão, no mesmo campo (`event.reason`).
- Cobre a criação (4698); a **alteração** de uma tarefa existente (4702) e a **exclusão** (4699) são outros eventos e não casam.
- Depende de o evento 4698 estar sendo auditado e enviado ao Wazuh (está, neste laboratório).
