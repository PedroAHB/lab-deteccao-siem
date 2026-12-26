# 01. Força bruta com sucesso

## 1. Resumo

Detecta quando alguém erra a senha de uma conta várias vezes pela rede e **depois acerta**. Técnica MITRE ATT&CK **T1110.001** (Brute Force: Password Guessing), tática **Credential Access (TA0006)**. Termina em **alert**: duas regras geram findings de cada logon, e um monitor do Alerting junta tudo.

## 2. O ataque

O atacante testa uma lista de senhas contra uma conta que já conhece.

- **Teste:** NetExec na `lab-kali`: `nxc smb 10.10.10.20 -u lab-alvo -p senhas.txt --local-auth --smb-timeout 15`.
- **Lista:** 8 senhas erradas e a correta no fim. Passa do limite do alerta (5) sem bloquear a conta (10).
- **Conta:** `lab-alvo`, usuário comum.
- **Estado das proteções:** todas ligadas.

## 3. Evidência

| Campo no Wazuh | O que mostra | Falha (4625) | Sucesso (4624) |
|---|---|---|---|
| `source.ip` | de onde veio | `10.10.10.30` | `10.10.10.30` |
| `user.target.name` | conta atacada | `lab-alvo` | `lab-alvo` |
| `event.reason` | motivo ou tipo de logon | `User logon with misspelled or bad password...` | começa com `Network` |
| `event.start` | hora real do evento | uma por tentativa | depois das falhas |

**O logon anônimo atrapalha.** O NetExec também gera um 4624 de `ANONYMOUS LOGON` com sucesso, antes das tentativas. Quem olha só "falhas e um sucesso" pode achar que a senha foi descoberta quando não foi.

**O que prova:** que a senha certa foi usada logo depois de várias erradas, da mesma origem. **O que não prova:** quem estava digitando.

## 4. Linha de base

As regras de fábrica veem cada tentativa separada: 8 findings `Logon failed` de nível baixo e 1 `Successful user authentication` informativo. **Nenhum alerta de força bruta.** Essa é a lacuna que esta detecção cobre.

## 5. Regra própria

| Peça | O que faz |
|---|---|
| [`regra-falha.yml`](regra-falha.yml) | 4625 vindo da rede do laboratório. Nível baixo |
| [`regra-sucesso.yml`](regra-sucesso.yml) | 4624 do tipo `Network`, sem `ANONYMOUS LOGON` e contas de serviço. Nível baixo |
| [`monitor.json`](monitor.json) | A cada minuto, agrupa os findings dos últimos 10 minutos por origem, máquina e conta |

O monitor dispara quando o mesmo grupo tem **5 ou mais falhas e um sucesso depois da primeira**. Um finding isolado é fraco; a sequência é o sinal forte.

**Correção de 26/12/2026:** a primeira versão do monitor contava só as falhas e não agrupava pela origem, e a regra de sucesso aceitava o logon anônimo.

## 6. Resultados

Execuções ao vivo em 26/12/2026, com todas as proteções ligadas:

| Execução | Falhas | Logon com sucesso (UTC) | Alerta (UTC) | Tempo |
|---|---|---|---|---|
| Ataque 1 | 8 | 02:57:16 | 02:59:21 | 125,0 s |
| Ataque 2 | 8 | 03:09:39 | 03:11:21 | 101,8 s |
| Ataque 3 | 8 | 03:22:02 | 03:23:21 | 78,6 s |
| Ação legítima | 3 | 03:34:15 | nenhum | não se aplica |

**3 de 3 ataques** geraram um alerta cada, com a origem, a máquina e a conta certas. A ação legítima (3 senhas erradas e a correta) gerou findings, mas **nenhum alerta**. O logon anônimo do NetExec não apareceu em nenhuma das quatro.

O tempo conta a partir do logon com sucesso. Ele soma duas esperas de até 1 minuto: a do detector, que cria os findings, e a do monitor, que os junta. O snapshot foi restaurado uma vez, antes da primeira execução, e cada ataque esperou o alerta anterior encerrar.

**Casos-limite, sobre eventos já gravados.** Antes dos testes ao vivo, a condição do monitor foi aplicada a dois ataques anteriores e a dois recortes deles:

| Dados | Esperado | Resultado |
|---|---|---|
| Ataque das 00:53 UTC: 8 falhas e o sucesso | dispara | dispara |
| Ataque das 01:30 UTC: 8 falhas e o sucesso | dispara | dispara |
| Só as 3 últimas falhas e o sucesso | não dispara | não dispara |
| As 8 falhas, sem o sucesso | não dispara | não dispara |

O monitor também foi executado em simulação para as 01:32 UTC e apontou um único grupo: `10.10.10.30`, `lab-windows`, `lab-alvo`.

**Regra de sucesso, conferida no Log test** do Wazuh, com eventos montados no formato dos reais:

| Conta no 4624 de rede | Resultado |
|---|---|
| `lab-alvo` | dispara |
| `ANONYMOUS LOGON` | não dispara |
| `SYSTEM` | não dispara |

**Primeira versão:** uma execução ao vivo, às 00:53 UTC, gerou 1 alerta às 00:55 UTC.

## 7. Falsos positivos

- **Usuário que esquece a senha** e acerta depois de 5 ou mais erros. É o caso mais provável, e a origem ajuda: costuma ser a máquina dele.
- **Serviço ou script** com senha antiga, corrigida em seguida.

A ação legítima testada, 3 erros e um acerto, ficou abaixo do limite e não gerou alerta.

## 8. Resposta

1. **Verificar primeiro:** a origem (`source.ip`) é conhecida? A conta costuma entrar por ali?
2. **Conter:** trocar a senha da conta, encerrar as sessões dela e bloquear a origem.
3. **Escalar:** se a conta fez qualquer coisa depois do logon, tratar como comprometimento.

## 9. Limitações

- **Tentativas lentas:** menos de 5 falhas em 10 minutos não disparam.
- **Várias origens:** cada IP é contado separado, então um ataque distribuído pode passar.
- **Uma senha em muitas contas** (*password spraying*) gera poucas falhas por conta e não dispara.
- **Alertas encerrados não ficam guardados** neste Wazuh. Cerca de 10 minutos depois do ataque, o alerta some do painel; os findings continuam.
- **Ataque sem sucesso** não gera alerta, por escolha. As falhas continuam visíveis como findings.
- A regra de falha só olha a rede do laboratório (`10.10.10.0/24`). Fora dele, a faixa precisa mudar.
