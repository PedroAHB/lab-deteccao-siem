# Incidente simulado — investigação

Relatório da investigação de um incidente encenado no laboratório, feito **só pela visão do Wazuh** (eventos e findings), sem olhar a lista de comandos usada para montá-lo. O texto separa **fato** (o que os logs mostram), **hipótese** (interpretação) e **premissa** (suposição do laboratório).

## 1. Resumo

Em 26/12/2026, entre **01:29 e 01:46 UTC**, a `lab-windows` (10.10.10.20) registrou uma cadeia de ações típicas de comprometimento: uma **força bruta por rede** contra a conta `lab-alvo`, seguida de **execução ofuscada**, **duas formas de persistência**, a **criação de uma conta local** e, no fim, a **limpeza do log de segurança**. As detecções próprias reconstruíram 6 dos 7 passos; um passo (acesso ao LSASS) não deixou evidência nas regras próprias.

## 2. Linha do tempo (por `event.start`, UTC)

| Hora | Finding (regra) | Tipo | Interpretação |
|---|---|---|---|
| 01:29:38 | Lab 04 - Persistencia chave Run | própria | Escrita na chave Run **durante o boot** — provável falso positivo (programa de inicialização) |
| 01:30:53 | Lab 01 - Sucesso de logon pela rede | própria | Logon de rede bem-sucedido do `lab-alvo` |
| 01:30:58 | Lab 01 - Falha de logon pela rede (×8) | própria | 8 falhas de logon de rede do `lab-alvo`, mesma origem → força bruta |
| 01:33:56 | Lab 02 - PowerShell codificado | própria | PowerShell com `-EncodedCommand` |
| 01:36:21 | Lab 03 - Tarefa agendada | própria | Tarefa agendada criada (4698) |
| 01:38:42 | Lab 04 - Persistencia chave Run | própria | Valor novo em `CurrentVersion\Run` (persistência) |
| 01:41:13 | PowerShell profile written by a script | **fábrica** | Efeito colateral de ferramenta no horário do acesso ao LSASS; **nenhuma regra própria disparou** |
| 01:43:51 | Lab 06 - Conta local criada | própria | Conta local nova (4720) |
| 01:46:00 | Lab 07 - Limpeza de logs (+ fábrica: Security/Windows event log cleared) | própria + fábrica | Log de segurança apagado (Sysmon 1 do `wevtutil` + 1102/104) |

## 3. Fatos observados

- Houve **8 falhas + 1 sucesso** de logon pela rede contra `lab-alvo`, em ~5 segundos, da mesma origem (01:30).
- A partir de 01:33, a mesma máquina registrou, em sequência e a cada ~2–3 min: PowerShell codificado, criação de tarefa agendada, escrita na chave Run, criação da conta local `IncidenteT6` e limpeza do log Security.
- As ações de 01:33 em diante foram feitas pela conta **`lab-operador`** (contexto dos eventos 4698/4720 e da sessão elevada).
- O log de segurança local foi apagado às 01:46, mas as cópias já enviadas **permaneceram no Wazuh** — a limpeza não apagou a investigação.

## 4. Hipóteses (interpretação, não comprovada pelos logs)

- Um atacante **descobriu a senha** de `lab-alvo` por força bruta e, já com uma sessão de administrador, montou **persistência** (tarefa agendada + chave Run), criou uma **conta de backdoor** (`IncidenteT6`), **tentou roubar credenciais** (LSASS) e **apagou os logs** para esconder o rastro.
- A tentativa de LSASS às 01:41 é inferida pelo horário e pela ausência de evento próprio (ver lacunas); os logs das regras próprias **não a confirmam**.

## 5. Premissas do laboratório

A cadeia tem um **salto assumido**: a força bruta descobre a senha de um **usuário comum** (`lab-alvo`), o que **não** dá controle da máquina. Do passo 2 em diante os comandos rodam como `lab-operador` (administrador). **O laboratório assume que o atacante já obteve sessão e privilégio de administrador; não demonstra como.**

| Passo | Conta | Privilégio | Situação |
|---|---|---|---|
| Força bruta por SMB | `lab-alvo` | Nenhum no início, usuário comum no fim | Simulado |
| Passagem para sessão de administrador | `lab-operador` | Administrador local | **Assumido** |
| PowerShell ofuscado | `lab-operador` | Usuário comum bastaria | Simulado |
| Tarefa agendada e chave Run | `lab-operador` | Usuário comum bastaria | Simulado |
| Tentativa de acesso ao LSASS | `lab-operador` | Administrador, sessão elevada | Simulado |
| Criação de conta local | `lab-operador` | Administrador, sessão elevada | Simulado |
| Limpeza de logs | `lab-operador` | Administrador, sessão elevada | Simulado |

## 6. Impacto

Se real: host comprometido com **persistência em dois mecanismos**, uma **conta de backdoor** fora do processo de provisionamento, uma **tentativa de roubo de credenciais** e **apagamento de trilha** local. O atacante poderia voltar mesmo após troca de senha de `lab-alvo`.

## 7. Contenção

1. **Isolar** a `lab-windows` da rede.
2. **Remover a persistência:** apagar a tarefa `PersistIncidente` e o valor `IncidenteRun` em `HKCU\...\CurrentVersion\Run`.
3. **Remover o backdoor:** desabilitar e depois excluir a conta `IncidenteT6`.
4. **Trocar credenciais** de `lab-alvo` e revisar `lab-operador`; encerrar as sessões ativas.
5. **Preservar** os logs no Wazuh (a cópia local foi apagada).

## 8. Recomendações

- **Fechar a lacuna do LSASS:** implantar a regra de acesso ao LSASS (detecção 05) em hosts **sem** LSA Protection; onde há proteção, garantir que o bloqueio do Defender gere um evento rastreável.
- **Reforçar a correlação de força bruta:** o monitor não disparou nesta execução (ver lacunas); revisar sua resiliência a reinícios do SIEM e considerar alerta também sobre o log limpo (1102).
- **Reduzir ruído da chave Run:** excluir da regra 04 os gravadores conhecidos de inicialização (ex.: o próprio Edge), que geraram o falso positivo das 01:29.

## 9. O que os logs não permitem afirmar

- **Força bruta:** se o sucesso (01:30:53) foi do atacante ou de um acesso legítimo na mesma janela.
- **LSASS:** nada — não há evento próprio; não dá para confirmar nem a tentativa pelas regras próprias.
- **Conta criada:** quem estava por trás do usuário que a criou.
- **Limpeza de log:** o que havia no log apagado (as cópias já enviadas seguem no Wazuh).

## 10. Lacunas de detecção (comparação com a realidade)

Confrontando a investigação com o que de fato ocorreu:

- **Acesso ao LSASS (passo real 5) não foi detectado.** O Defender (ASR) bloqueou o `rundll32`/comsvcs antes de abrir o LSASS ("Access is denied"), então não houve Sysmon 10 nem finding próprio. Um investigador cego **perderia** a tentativa de roubo de credenciais — só aparece um efeito colateral de fábrica ("PowerShell profile written") no horário. Essa é a principal lacuna.
- **O alerta de força bruta não disparou.** Os 8 findings de falha foram registrados, mas o monitor do Alerting não gerou alerta nesta execução — causa provável: o reinício da `lab-wazuh` (feito para o snapshot pré-incidente) perturbou o agendador do Alerting na janela do ataque. Na validação limpa da detecção 1, o monitor disparou corretamente. Um fluxo que dependesse **só** do alerta teria perdido a força bruta aqui; os findings por evento, não.
- **Falso positivo:** a regra 04 disparou às 01:29:38 por uma escrita de inicialização na chave Run, antes do ataque — ruído a filtrar.
