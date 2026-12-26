# 01. Força bruta com sucesso (logon pela rede)

## 1. Resumo

Detecta uma **rajada de falhas de logon pela rede** contra a mesma conta — força bruta. Técnica MITRE ATT&CK **T1110.001** (Brute Force: Password Guessing), tática **Credential Access (TA0006)**. É a primeira detecção do laboratório que termina em um **alerta correlacionado** (Alerting), e não só em findings soltos: duas regras geram os findings de cada logon e um **monitor** junta 5+ falhas numa janela de 10 minutos num único alerta.

## 2. O ataque

A partir da `lab-kali` (10.10.10.30), o atacante testa senhas contra a conta `lab-alvo` da `lab-windows` por SMB:

- **Ferramenta:** NetExec — `nxc smb 10.10.10.20 -u lab-alvo -p senhas.txt --local-auth --smb-timeout 15`.
- **Lista:** `senhas.txt` com 8 senhas erradas + a correta na última linha.
- **Alvo:** `lab-alvo` é usuário **comum** (não administrador) — por isso o NetExec não mostra "Pwn3d!" no sucesso, mas o logon acontece.
- **Resultado por execução:** 8 eventos **4625** (falha) + 1 evento **4624** (sucesso) da `lab-alvo`, sem bloqueio de conta.

## 3. Evidência

Dois eventos do Security, normalizados pelo Wazuh. A **falha (4625)** e o **sucesso (4624)** pela rede:

| Campo no Wazuh | 4625 (falha) | 4624 (sucesso) |
|---|---|---|
| `event.code` | `4625` | `4624` |
| `event.reason` | `User logon with misspelled or bad password Status=0xc000006d` | `Network TargetLogonId=... ElevatedToken=%%1843` |
| `source.ip` | `10.10.10.30` (lab-kali) | `10.10.10.30` (lab-kali) |
| `user.target.name` | `lab-alvo` | `lab-alvo` |

**O que prova:** que houve muitas falhas pela rede contra a mesma conta, de uma mesma origem, seguidas de um sucesso. **O que não prova:** se o sucesso foi do atacante ou de um acesso legítimo no mesmo intervalo — o contexto (origem, horário) decide.

O `source.ip` só vem preenchido em logon **pela rede**; falhas digitadas na própria máquina (logon local) não trazem IP de origem — é assim que a regra de falha separa remoto de local. O sucesso pela rede tem `event.reason` começando com `Network` (tipo 3), o que o distingue do logon `Interactive` (local).

## 4. Linha de base

As regras de fábrica geram um finding por evento de logon (4625/4624), em nível baixo e **um por evento** — não consolidam a rajada num único alerta acionável. É isso que esta detecção acrescenta: a correlação de várias falhas da mesma conta num só alerta, com severidade alta.

## 5. Regra própria

São **duas regras** (nível baixo, cada logon é um sinal fraco) e **um monitor** (a correlação, que é o alerta forte):

- [`regra-falha.yml`](regra-falha.yml) — `Lab 01 - Falha de logon pela rede`: `event.code 4625` **e** `source.ip` na rede do lab (`10.10.10.0/24`).
- [`regra-sucesso.yml`](regra-sucesso.yml) — `Lab 01 - Sucesso de logon pela rede`: `event.code 4624` **e** `event.reason` começando com `Network`.
- [`monitor.json`](monitor.json) — monitor de Alerting `Lab 01 - Forca bruta com sucesso` (per bucket): conta as findings da regra de falha, **agrupadas por `user.target.name` e `wazuh.agent.name`**, numa janela de **10 min**, e dispara quando a contagem é **maior que 4** (ou seja, 5+). Severidade **High**, roda a cada 1 minuto.

No painel do Wazuh 5.0 as regras foram criadas pelo Visual Editor (espaço Draft) e promovidas até o Custom; depois foram **ativadas no detector** `lab-windows-proprias`. O monitor foi criado em Alerting pelo editor visual.

**O que acrescenta:** transforma dezenas de findings baixos e dispersos em **um alerta único e acionável** por conta atacada — o sinal clássico de força bruta, que a visão por evento isolado não dá.

## 6. Resultados

Execução em 25/12/2026, com as regras e o monitor ativos:

| Etapa | Observado |
|---|---|
| Ataque NetExec (8 falhas + 1 sucesso) | 8 findings `Lab 01 - Falha`, 1 finding `Lab 01 - Sucesso` |
| Monitor (janela 10 min, bucket `lab-alvo`/`lab-windows`) | **1 alerta Active**, severidade High |

A cadeia completa foi confirmada: ataque → detector cria as findings → monitor conta 5+ falhas no bucket → **um alerta**. O gráfico do monitor mostra a barra "Triggered" exatamente no horário do ataque.

## 7. Falsos positivos

O limiar é **5+ falhas** da mesma conta no mesmo host em 10 minutos. Um usuário legítimo que erra a senha 3 ou 4 vezes e depois acerta fica **abaixo** do limiar e não gera alerta — gera apenas findings baixos. Esse é o teste legítimo previsto (3 erradas + 1 certa = 4 falhas): valida-se que ele **não** dispara o monitor. Nesta sessão foi validado o caso positivo (o ataque disparou); o caso legítimo depende da janela de 10 min esvaziar entre as execuções e fica como verificação complementar.

Falsos positivos reais: scanners de vulnerabilidade, ferramentas de inventário ou backups que autenticam muitas vezes por SMB. A triagem olha a **origem** (`source.ip`) e se é um sistema conhecido.

## 8. Resposta

1. **Verificar primeiro:** de qual `source.ip` vieram as falhas, contra qual conta, e **se houve 4624 (sucesso)** logo depois — isso separa "tentativa" de "comprometimento".
2. **Conter:** bloquear o IP de origem; se houve sucesso, tratar a conta como comprometida — trocar a senha de `lab-alvo` e encerrar as sessões ativas dela.
3. **Escalar:** se a origem for interna e inesperada, ou se o sucesso vier seguido de outras ações (criação de conta, execução incomum), tratar como comprometimento e preservar os logs.

## 9. Limitações

- O monitor dispara na **rajada de falhas** (5+), não exige estritamente o **sucesso** no mesmo bucket. Isolar "falhas **seguidas de** sucesso" (condição temporal entre as duas regras) exigiria o *Extraction query editor* do Alerting, com uma consulta própria — fica como refinamento a estudar; a regra de sucesso já existe e dá o finding do 4624 para a triagem.
- O agrupamento é por `user.target.name` + `wazuh.agent.name`. O `source.ip` entra no **filtro** (rede do lab), mas não no group by, porque é do tipo `ip` e o editor visual só agrupa campos `keyword`. Num ambiente real convém agrupar também pela origem.
- `source.ip|cidr: 10.10.10.0/24` limita à sub-rede do laboratório; fora do lab, usar a faixa real ou "IP preenchido" (logon pela rede).
- Força bruta **lenta** (poucas tentativas por janela, abaixo de 5 em 10 min) passa sob o limiar — o preço de evitar ruído. Ajustar limiar e janela conforme o ambiente.
- A regra de sucesso não exclui `ANONYMOUS LOGON` nem contas de serviço; num ambiente real, acrescentar essas exclusões.
