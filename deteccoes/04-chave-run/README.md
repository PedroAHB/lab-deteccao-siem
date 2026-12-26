# 04. Persistência por chave Run

## 1. Resumo

Detecta a criação de um valor na chave **Run** do registro do Windows, usada para executar algo a cada logon. Técnica MITRE ATT&CK **T1547.001** (Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder), tática **Persistence (TA0003)**. Termina em **finding** (detector `lab-windows-proprias`, a cada 1 minuto).

## 2. O ataque

O atacante escreve um valor em `...\CurrentVersion\Run` apontando para o seu programa. A partir do próximo logon, o Windows o executa sozinho — persistência simples e muito comum.

- **Teste:** `reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v <nome> /t REG_SZ /d C:\Windows\System32\calc.exe /f`. Corresponde ao método do Atomic Red Team T1547.001, executado direto no terminal.
- **Privilégio:** `lab-operador` (administrador). A chave `HKCU` nem exige elevação; a `HKLM` exige.
- **Estado das proteções:** todas ligadas. Escrever na chave Run não é bloqueado pelo Defender.

## 3. Evidência

O evento usado é o **Sysmon 13 (RegistryValueSet)** — a gravação do valor em si, não a criação de um processo:

| Campo no Wazuh | O que mostra | Valor no teste |
|---|---|---|
| `event.code` | tipo do evento (Sysmon) | `13` |
| `event.action` | ação normalizada | `registry-value-modified` |
| `registry.path` | a chave e o valor gravados | `...\CurrentVersion\Run\LabPersist3` |
| `process.name` | quem gravou | `reg.exe` |
| `user.name` | quem executou | `lab-operador` |

**Por que o Sysmon 13 e não o processo:** casar no evento de registro pega a persistência **independentemente da ferramenta** — `reg.exe`, PowerShell ou uma chamada direta de API escrevem no mesmo lugar e todas geram o Sysmon 13. Uma regra que casasse só com `reg.exe` perderia os outros caminhos.

**O que prova:** que um valor foi criado na chave Run, por quem e com qual processo. **O que não prova:** se o programa apontado é malicioso — isso depende do destino do valor e do contexto.

## 4. Linha de base

Só com as regras de fábrica, o ataque já gera dois findings de nível médio: `Registry Run key persistence set` e `Run key or Winlogon autostart value set (Sysmon)`. O primeiro também dispara com o **Edge**, que grava sozinho na chave Run no uso normal.

## 5. Regra própria

Um Sigma que casa com `event.code: 13` **e** `registry.path` contendo `CurrentVersion\Run\`, **menos** a gravação do próprio Edge, em nível **médio**, mapeado em Persistence → T1547 → T1547.001. Arquivo: [`regra.yml`](regra.yml). No painel do Wazuh 5.0 foi criada pelo Visual Editor (Draft), promovida ao Custom e **ligada no detector** `lab-windows-proprias`.

**O que acrescenta:** um alerta próprio sobre persistência por Run, que pega **qualquer** ferramenta (não só `reg.exe`) e é **específico** da chave Run — o `\` no fim de `Run\` evita casar com vizinhas como `RunOnce` ou `RunNotification`. A exceção do Edge exige duas coisas juntas: o nome `MicrosoftEdgeAutoLaunch_` **e** o caminho completo do `msedge.exe`. Só o nome seria fraco, porque um atacante pode copiá-lo.

**Correção de 26/12/2026:** a primeira versão não tinha a exceção e disparou com o Edge durante o [incidente simulado](../../incidente/).

## 6. Resultados

**Versão atual**, em 26/12/2026, com todas as proteções ligadas. Teste do Atomic Red Team `e55be3fd-3521-4610-9d1a-e210e42dcf05`, com a limpeza dele entre as execuções:

| Execução | Início (UTC) | Quem gravou | Regra própria | Tempo |
|---|---|---|---|---|
| 1 | 02:56:18 | `reg.exe`, valor `Atomic Red Team` | detectado | 72,2 s |
| 2 | 02:58:54 | idem | detectado | 36,6 s |
| 3 | 03:01:29 | idem | detectado | 61,7 s |
| Ação legítima | 02:52:56 | o próprio Edge, após o login | não disparou | não se aplica |

**3 de 3 execuções** detectadas. Quando o Edge gravou o valor dele, a regra de fábrica `Registry Run key persistence set` disparou e a própria **não**. É esse o ganho dela.

O snapshot foi restaurado uma vez, antes da primeira execução. O tempo vai do evento até o finding aparecer, com margem de 5 segundos; o detector roda a cada minuto.

**Primeira versão**, em 24/12/2026, com todas as proteções ligadas:

| Execução | Início (UTC) | Resultado | Regra própria | Valor em Run |
|---|---|---|---|---|
| 1 | 22:39:46 | detectado | Lab 04 - Persistencia chave Run | `LabPersist1` |
| 2 | 22:40:01 | detectado | Lab 04 - Persistencia chave Run | `LabPersist2` |
| 3 | 22:40:16 | detectado | Lab 04 - Persistencia chave Run | `LabPersist3` |

**3 de 3 execuções** geraram o finding da regra própria, **na primeira versão da regra**. A ação legítima (escrita em `HKCU\Software\LabBenign`, uma chave **fora** da Run) **não** disparou.

As três foram feitas na mesma sessão do Windows, com cerca de 15 segundos entre elas. Tempo de detecção: `não medido`.

**Versão atual, conferida no Log test** do Wazuh em 26/12/2026, com eventos montados no formato dos reais:

| Quem grava | Valor na chave Run | Resultado |
|---|---|---|
| `msedge.exe` | `MicrosoftEdgeAutoLaunch_...` | não dispara |
| `msedge.exe` | outro nome | dispara |
| `powershell.exe` | `IncidenteRun` | dispara |
| `powershell.exe` | `MicrosoftEdgeAutoLaunch_...` (imitando o Edge) | dispara |

## 7. Falsos positivos

As ações legítimas testadas foram a gravação do próprio Edge na chave Run e a de um valor numa chave comum, fora da Run. Nenhuma gerou finding da regra própria.

O falso positivo real é **software legítimo que usa a chave Run** — muitos instaladores e aplicativos registram um valor em Run para iniciar com o Windows. A regra dispara nesses casos; a triagem olha **o que** o valor executa e **quem** o gravou.

## 8. Resposta

1. **Verificar primeiro:** o destino do valor (`registry.path` e o conteúdo), quem gravou (`user.name`) e o processo (`process.name`).
2. **Decidir:** se o alvo é um binário conhecido e assinado de um app instalado, provável legítimo; se aponta para um temporário, um script ou um caminho incomum, tratar como persistência.
3. **Conter:** se malicioso, remover o valor da chave Run e investigar o que ele executava e desde quando.

## 9. Limitações

- Um atacante que consiga gravar pelo próprio `msedge.exe`, com o nome usado pelo Edge, passa pela exceção.
- A regra cobre a chave **Run**; outras localizações de autostart (`RunOnce`, pasta Startup, serviços, tarefas agendadas, chaves de logon) **não** casam — são outras detecções.
- Cobre tanto `HKCU` quanto `HKLM`, pois ambas contêm `\CurrentVersion\Run\`.
- Apenas **gravar** dispara; **ler** a chave (`reg query`) não gera Sysmon 13 e não casa — comportamento correto.
- A evidência depende de o Sysmon 13 ter sido enviado ao Wazuh; registro de eventos de registro precisa estar habilitado na configuração do Sysmon (está, neste laboratório).
