# Incidente simulado

Relatório de um ataque encenado no laboratório e reconstruído com os dados do Wazuh. O texto separa **fato** (está nos eventos ou findings), **hipótese** (interpretação) e **premissa** (o que o laboratório assume).

**Não foi uma investigação às cegas:** quem investigou já conhecia a sequência de ataques. Os horários, contas e comandos abaixo foram conferidos no Wazuh, mas a ordem de descoberta não mede o que um analista acharia sem essa informação.

## 1. Resumo

Em 26/12/2026, entre **01:30 e 01:46 UTC** (noite de 25/12 no Brasil), a `lab-windows` sofreu uma força bruta por SMB que terminou com a senha da conta `lab-alvo` descoberta. Depois, com a conta `lab-operador`, vieram PowerShell codificado, duas formas de persistência, uma tentativa de despejo do LSASS, uma conta local nova e a limpeza do log Security.

**Os sete passos deixaram findings no Wazuh.** Seis foram vistos pelas regras próprias. A tentativa contra o LSASS foi **bloqueada pelo Defender** e vista pelas regras de fábrica.

## 2. Linha do tempo

Horários de `event.start`, em UTC.

| Hora | O que o Wazuh registrou | Regra |
|---|---|---|
| 01:29:38 | `msedge.exe` grava `MicrosoftEdgeAutoLaunch_...` na chave Run | Lab 04, **falso positivo** |
| 01:30:53 | Logon de rede `ANONYMOUS LOGON`, vindo de `10.10.10.30` | Lab 01 - Sucesso, **falso positivo** |
| 01:30:58 a 01:31:13 | 8 falhas de logon da `lab-alvo`, vindas de `10.10.10.30` | Lab 01 - Falha; `Logon failed` (fábrica) |
| 01:31:15 | Logon de rede da `lab-alvo` com **sucesso**, da mesma origem | Lab 01 - Sucesso |
| 01:33:56 | `powershell.exe -EncodedCommand RwBlAHQALQBEAGEAdABlAA==` (decodificado: `Get-Date`) | Lab 02 |
| 01:36:21 | Tarefa agendada `PersistIncidente`, que executa `calc.exe` | Lab 03; duas de fábrica |
| 01:38:42 | `powershell.exe` grava `IncidenteRun` na chave Run | Lab 04; duas de fábrica |
| 01:41:15 | Defender detecta e bloqueia `rundll32.exe comsvcs.dll, MiniDump (Get-Process lsass).id` (eventos 1116 e 1117) | `Malware file detected`, **alto** (fábrica) |
| 01:43:51 | `lab-operador` cria a conta local `IncidenteT6` | Lab 06 |
| 01:46:00 | `wevtutil.exe cl Security`, por `lab-operador` | Lab 07; duas de fábrica |

## 3. Fatos observados

- As 8 falhas ocorreram em 14,7 segundos. O sucesso veio 2,1 segundos depois da última.
- As falhas e o sucesso têm a mesma origem (`10.10.10.30`) e a mesma conta (`lab-alvo`).
- O PowerShell codificado, a tarefa, a gravação na chave Run, a conta nova e a limpeza do log foram feitos por `lab-operador`. Os dois primeiros têm o mesmo identificador de sessão (`0x1f9a29`).
- O despejo do LSASS **não aconteceu**: o Defender barrou o processo.
- O log Security foi apagado na máquina, mas os eventos já enviados continuaram no Wazuh.

## 4. Hipóteses

- A senha da `lab-alvo` foi adivinhada por força bruta. Os logs mostram a sequência, mas não quem estava digitando.
- A tarefa agendada, o valor na chave Run e a conta `IncidenteT6` serviriam para voltar à máquina.
- A limpeza do log, logo no fim, seria para esconder os passos anteriores.

## 5. Premissas do laboratório

A força bruta descobre a senha de um **usuário comum**, e isso não dá controle da máquina. Os passos seguintes rodam com `lab-operador`, na própria máquina. **O laboratório assume que o atacante já tinha sessão e privilégio de administrador; não demonstra como.**

| Passo | Conta | Privilégio | Situação |
|---|---|---|---|
| Força bruta por SMB | `lab-alvo` | Nenhum no início, usuário comum no fim | Simulado. O atacante já conhece o nome da conta |
| Passagem para sessão de administrador | `lab-operador` | Administrador local | **Assumido** |
| PowerShell codificado | `lab-operador` | Usuário comum bastaria | Simulado |
| Tarefa agendada e chave Run | `lab-operador` | Usuário comum bastaria | Simulado |
| Tentativa de acesso ao LSASS | `lab-operador` | Administrador, sessão elevada | Simulado e **bloqueado** |
| Criação de conta local | `lab-operador` | Administrador, sessão elevada | Simulado |
| Limpeza de logs | `lab-operador` | Administrador, sessão elevada | Simulado |

## 6. Impacto

- Senha da `lab-alvo` comprometida.
- Duas persistências e uma conta local nova na máquina.
- O despejo do LSASS foi bloqueado, então nenhuma credencial saiu por essa tentativa.
- Log Security local perdido; os eventos já enviados foram preservados no Wazuh.

## 7. Contenção

1. Isolar a `lab-windows` e bloquear a origem `10.10.10.30`.
2. Preservar os eventos no Wazuh antes de limpar a máquina.
3. Remover a tarefa `PersistIncidente`, o valor `IncidenteRun` e a conta `IncidenteT6`.
4. Trocar a senha da `lab-alvo` e a da `lab-operador`, que foi usada nas ações administrativas.
5. Descobrir como a sessão de administrador foi obtida. Sem isso, a contenção está incompleta.

## 8. Recomendações

- **Priorizar o finding do LSASS.** Bloqueado não quer dizer resolvido: alguém com privilégio de administrador tentou roubar credenciais.
- **Corrigir dois falsos positivos próprios:** ignorar o `ANONYMOUS LOGON` na regra de sucesso e o Edge na regra da chave Run.
- **Alertar quando a força bruta dá certo:** 5 ou mais falhas seguidas de sucesso, da mesma origem e na mesma conta.

As duas últimas geraram mudanças nas detecções [01](../deteccoes/01-forca-bruta/) e [04](../deteccoes/04-chave-run/) depois do incidente.

## 9. O que os logs não permitem afirmar

- **Se o alerta de força bruta disparou na hora.** O painel foi consultado cerca de 20 minutos depois e não mostrava alertas. Este Wazuh não guarda o histórico de alertas encerrados, então não há como saber. Na época, o monitor ainda contava só falhas. O monitor corrigido, simulado sobre os mesmos dados às 01:32 UTC, dispara.
- Quem estava por trás das contas usadas.
- Como a sessão de administrador foi obtida.
- O que havia no log apagado e ainda não tinha sido enviado.

## 10. Comparação com o que foi executado

| Passo executado | Visto no Wazuh? |
|---|---|
| Força bruta | Sim |
| PowerShell codificado | Sim |
| Tarefa agendada | Sim |
| Chave Run | Sim |
| Despejo do LSASS | Sim, só pelas regras de fábrica, e bloqueado |
| Conta local | Sim |
| Limpeza do log Security | Sim |

Nenhum passo ficou invisível. As falhas encontradas foram de **qualidade**: dois falsos positivos e um monitor que não exigia o sucesso.
