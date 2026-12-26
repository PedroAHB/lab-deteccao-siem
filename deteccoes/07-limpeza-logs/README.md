# 07. Limpeza de logs

## 1. Resumo

Detecta a limpeza do log de eventos do Windows com o `wevtutil`. Técnica MITRE ATT&CK **T1685.005** (Disable or Modify Tools: Clear Windows Event Logs), tática **Defense Impairment (TA0112)**. Era a T1070.001 até o MITRE reorganizar essa parte. Termina em **finding** (detector `lab-windows-proprias`, a cada 1 minuto).

## 2. O ataque

Depois de agir, o atacante apaga os logs de eventos para destruir rastros — o que fez, quando e como. É um sinal forte, porque limpar o log inteiro quase nunca é uma ação legítima de rotina num endpoint.

- **Teste:** `wevtutil cl System` (limpa o log System). Corresponde ao método do Atomic Red Team (pasta T1070.001, o código antigo) ("Clear Logs"), executado direto no terminal administrador.
- **Privilégio:** `lab-operador` (administrador — limpar log exige elevação).
- **Estado das proteções:** todas ligadas. Limpar o log não é bloqueado pelo Defender.

## 3. Evidência

O evento que delata **quem** limpou é o **Sysmon 1** (criação de processo), não o evento de log apagado em si:

| Campo no Wazuh | O que mostra | Valor no teste |
|---|---|---|
| `event.code` | tipo do evento (Sysmon) | `1` |
| `process.name` | processo que rodou | `wevtutil.exe` |
| `process.command_line` | comando completo | `"...\wevtutil.exe" cl System` |
| `process.parent.name` | quem chamou | `powershell.exe` |
| `user.name` | quem executou | `lab-operador` |

**Por que o Sysmon 1 e não o 1102/104:** o evento nativo de "log apagado" (Security 1102, System 104) é gravado *no próprio log que está sendo apagado* e não diz qual processo nem qual linha de comando fez isso. O Sysmon 1 captura o `wevtutil cl` com o processo pai e o usuário — exatamente o que falta no 104/1102.

**O que prova:** que o `wevtutil` foi usado para limpar um log, por quem e com qual comando. **O que não prova:** se a limpeza foi autorizada (manutenção) ou maliciosa.

## 4. Linha de base

Só com as regras de fábrica, limpar o log já dispara **duas** regras dedicadas:

- `Windows event log cleared` (nível **high**)
- `Event log cleared with wevtutil (Sysmon)` (nível **medium**)

Ou seja, o Wazuh **já cobre bem** esta técnica de fábrica — melhor que a criação de conta. A detecção aqui confirma essa cobertura e acrescenta um sinal próprio.

## 5. Regra própria

Um Sigma que casa com `process.name: wevtutil.exe` **e** `process.command_line` contendo `cl` (o subcomando de limpar), em nível **high**, mapeado em T1685.005. Arquivo: [`regra.yml`](regra.yml). No painel do Wazuh 5.0 foi criada pelo Visual Editor (Draft), promovida ao Custom e **ligada no detector** `lab-windows-proprias`.

**O que acrescenta:** um alerta próprio, com nome e nível claros, que distingue a **limpeza** (`cl`) de usos legítimos do mesmo binário, como **exportar** um log (`epl`) — este último não dispara. Como a de fábrica já cobre a técnica, o valor aqui é ter um sinal dedicado e validar que a regra sabe separar `cl` de `epl`.

## 6. Resultados

Execuções em 24/12/2026, com todas as proteções ligadas:

| Execução | Início (UTC) | Resultado | Regra própria | Comando |
|---|---|---|---|---|
| 1 | 17:51:07 | detectado | Lab 07 - Limpeza de logs | `wevtutil cl System` |
| 2 | 17:51:22 | detectado | Lab 07 - Limpeza de logs | `wevtutil cl System` |
| 3 | 17:51:37 | detectado | Lab 07 - Limpeza de logs | `wevtutil cl System` |

**3 de 3 execuções** geraram o finding da regra própria. A ação legítima (`wevtutil epl Application ...`, exportar um log) **não** disparou.

As três foram feitas na mesma sessão do Windows, com cerca de 15 segundos entre elas e sem restaurar o snapshot. Tempo de detecção: `não medido`.

## 7. Falsos positivos

A ação legítima testada foi **exportar** um log (`wevtutil epl`), que preserva em vez de apagar e, como esperado, não gerou finding.

Os falsos positivos reais:

- um **administrador limpando logs de propósito** (manutenção, testes) — dispara a regra;
- um comando `wevtutil` com um **nome de log que contenha "cl"** (ex.: `CloudStore`) — o casamento por `contains` pegaria. A triagem olha o subcomando (`cl` isolado) e o contexto.

## 8. Resposta

1. **Verificar primeiro:** quem rodou (`user.name`), o processo pai (`process.parent.name`) e se havia manutenção autorizada.
2. **Tratar como forte:** limpeza de log raramente é legítima num endpoint; junto de outros sinais, é indício de que alguém está apagando rastros.
3. **Preservar:** como o log local foi apagado, confiar no que já foi enviado ao Wazuh; isolar a máquina e preservar o que resta se houver suspeita de comprometimento.

## 9. Limitações

- A regra pega o `wevtutil`; a limpeza por **outros meios** (PowerShell `Clear-EventLog`, API direta do EventLog) não cria um `wevtutil.exe` e não casaria.
- O casamento por `contains cl` pode dar falso positivo em nomes de log com "cl"; é o preço de ser simples.
- Como a limpeza apaga o log local, a evidência depende de o Sysmon 1 **já ter sido enviado** ao Wazuh antes — se o atacante parar o agente antes, o sinal se perde.
- A regra própria **sobrepõe** uma regra de fábrica: aqui o ganho é didático e de clareza, não de cobertura nova.
