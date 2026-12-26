<img src="imagens/capa.png" width="100%" alt="Laboratório de Detecção com SIEM: personagem de chapéu de detetive examina painéis de dados com uma lupa">

# Laboratório de detecção com SIEM

Como uma empresa descobre que alguém invadiu um computador? Quase tudo que acontece em uma máquina deixa registro. Um **SIEM** é o programa que junta esses registros e avisa quando algo parece um ataque.

Neste projeto eu montei um SIEM em casa, ataquei uma máquina minha de propósito e verifiquei o que ele enxergou. Onde ele não viu, escrevi a regra que faltava.

- **8 ataques**, cada um com uma página que explica o que o invasor quer, o rastro que fica e como detectar.
- **7 detecções próprias testadas**, todas com 3 de 3 ataques detectados. A oitava ficou sem teste, porque o Windows bloqueou o ataque.
- **1 invasão simulada** do começo ao fim, com relatório.

**Por onde começar?**

| Se você | Leia |
|---|---|
| Está conhecendo o assunto | Esta página, na ordem |
| Quer ver uma investigação | O [relatório do incidente](incidente/README.md) |
| Quer ver a melhor detecção | [PowerShell codificado](deteccoes/02-powershell-codificado/README.md), que o SIEM não via sozinho |
| É da área | [Detalhes técnicos](#detalhes-técnicos), no fim desta página |

## As máquinas

São três computadores virtuais, que rodam dentro do meu. Eles conversam só entre si e ficam **sem internet**, para que nenhum ataque saia dali.

```mermaid
flowchart LR
    subgraph PC["Meu computador"]
        N["Navegador<br>abre o painel do SIEM"]
        subgraph REDE["Rede isolada, sem internet"]
            K["<b>lab-kali</b><br>o invasor<br>Kali Linux"]
            W["<b>lab-windows</b><br>a vítima<br>Windows 11"]
            S["<b>lab-wazuh</b><br>o vigia<br>SIEM Wazuh"]
        end
    end
    K -->|"ataca"| W
    W -->|"envia os registros"| S
    N -.->|"consulta"| S

    classDef ataque fill:#b42318,stroke:#7a1610,color:#ffffff
    classDef vitima fill:#f5b83d,stroke:#9a6b00,color:#1f1f1f
    classDef vigia fill:#1f6f4a,stroke:#134a31,color:#ffffff
    class K ataque
    class W vitima
    class S vigia
```

| Máquina | Papel | O que tem instalado |
|---|---|---|
| `lab-kali` | Invasor | NetExec, que testa senhas pela rede |
| `lab-windows` | Vítima | Sysmon, que detalha os registros do Windows, e o agente que os envia ao SIEM |
| `lab-wazuh` | Vigia | [Wazuh](https://wazuh.com/) 5.0, o SIEM: recebe, guarda e analisa tudo |

Só a força bruta vem da `lab-kali`. Os outros ataques rodam na própria `lab-windows`, como se o invasor já tivesse entrado.

## O caminho de um ataque até o alerta

Este é um ataque real do laboratório, com os horários medidos. O invasor errou a senha oito vezes e acertou na nona.

```mermaid
sequenceDiagram
    autonumber
    participant K as lab-kali<br>invasor
    participant W as lab-windows<br>vítima
    participant S as lab-wazuh<br>SIEM
    participant A as Analista

    K->>W: 8 senhas erradas
    Note over W: 02:56:59 a 02:57:14
    K->>W: a senha certa
    Note over W: 02:57:16, o invasor entrou
    W->>S: 9 registros de login
    Note over S: As minhas regras rodam<br>a cada minuto
    S->>S: 8 falhas e 1 sucesso reconhecidos
    Note over S: visíveis às 02:58:30
    S->>S: mesma origem, mesma conta,<br>falhas e depois sucesso
    S->>A: ALERTA: a senha foi descoberta
    Note over A: 02:59:21, 125 segundos depois
```

No caminho aparecem três palavras que parecem iguais, mas não são:

| Termo | O que é | No exemplo |
|---|---|---|
| **Evento** | O registro de algo que aconteceu. Não quer dizer ataque | Uma senha errada |
| **Finding** | Um evento que casou com uma regra | A regra de falha de login reconheceu a senha errada |
| **Alert** | Um padrão formado por vários findings | Oito erros e depois o acerto |

Nenhum dos três é um incidente. Quem conclui isso é a pessoa que investiga.

## Como cada detecção foi feita

```mermaid
flowchart TD
    A(["Escolho um ataque"]) --> B["<b>1. Ataco sem regra minha</b><br>o que o SIEM já vê sozinho?"]
    B --> C["<b>2. Estudo o rastro</b><br>qual registro denuncia o ataque?"]
    C --> D["<b>3. Escrevo a regra</b>"]
    D --> E["<b>4. Ataco 3 vezes</b><br>a regra tem que disparar"]
    E --> F["<b>5. Faço algo parecido, mas normal</b><br>a regra não pode disparar"]
    F --> G{"Passou nos<br>dois testes?"}
    G -->|"Não"| D
    G -->|"Sim"| H(["Escrevo a página:<br>ataque, regra, falsos positivos<br>e como escapar dela"])

    classDef bom fill:#1f6f4a,stroke:#134a31,color:#ffffff
    classDef atencao fill:#f5b83d,stroke:#9a6b00,color:#1f1f1f
    class H bom
    class G atencao
```

O passo 5 é o que separa uma regra útil de uma barulhenta. Se o alarme toca o dia inteiro, ninguém mais olha para ele.

**Errei no caminho, e isso está documentado.** A invasão simulada e uma revisão mostraram problemas na primeira versão de três regras: uma não via a forma curta do comando, outra disparava com o navegador Edge e outra se confundia com um login anônimo. Corrigi e repeti os testes. As páginas contam o que mudou.

## As detecções

| # | Ataque | Em palavras simples | O SIEM já via? | O que a minha regra acrescenta | Teste |
|---|---|---|---|---|---|
| [01](deteccoes/01-forca-bruta/README.md) | Força bruta | Testar senhas até acertar | Só cada erro, solto | **Um alerta** quando os erros terminam em acerto | 3 de 3 |
| [02](deteccoes/02-powershell-codificado/README.md) | PowerShell codificado | Esconder um comando embaralhando o texto | **Não** | A detecção em si | 3 de 3 |
| [03](deteccoes/03-tarefa-agendada/README.md) | Tarefa agendada | Programar a volta do invasor | Sim | Nada novo, foi exercício | 3 de 3 |
| [04](deteccoes/04-chave-run/README.md) | Chave Run | Abrir junto com o Windows | Sim, mas acusava o Edge | **Ignora o Edge** verdadeiro | 3 de 3 |
| [05](deteccoes/05-acesso-lsass/README.md) | Acesso ao LSASS | Roubar senhas da memória | Sim, e o Windows bloqueou | Reserva, **sem teste** | bloqueado |
| [06](deteccoes/06-conta-local/README.md) | Conta local nova | Criar um usuário para voltar depois | Sim, como algo leve | Um aviso único e mais forte | 3 de 3 |
| [07](deteccoes/07-limpeza-logs/README.md) | Limpeza de logs | Apagar os rastros | Sim | Quase nada, um aviso com nome próprio | 3 de 3 |
| [08](deteccoes/08-defender-desativado/README.md) | Defender desativado | Desligar o antivírus | Sim | Um aviso só para isso, mais forte | 3 de 3 |

**A lição da tabela:** nem todo ataque precisa de regra nova. Em vários, o SIEM já bastava. O ganho de verdade apareceu em três: 01, 02 e 04.

### Quanto tempo leva para avisar

| Detecção | Três medições | De quando até quando |
|---|---|---|
| 01, força bruta | 125,0 s, 101,8 s e 78,6 s | Do login do invasor até o alerta |
| 02, PowerShell codificado | 54,3 s, 19,9 s e 45,9 s | Do comando até o finding |
| 04, chave Run | 72,2 s, 36,6 s e 61,7 s | Da gravação até o finding |
| 03, 06, 07 e 08 | não medido | |

O tempo varia porque as minhas regras rodam uma vez por minuto. A força bruta demora mais porque passa por duas etapas.

## A invasão simulada

Sete ataques seguidos, em 15 minutos, como faria um invasor.

```mermaid
flowchart TD
    A["<b>01:30</b> Descobre uma senha<br>testando várias"] --> P[/"O laboratório assume que ele<br>virou administrador"/]
    P --> B["<b>01:33</b> Roda um comando disfarçado"]
    B --> C["<b>01:36</b> Agenda uma tarefa<br>para voltar"]
    C --> D["<b>01:38</b> Põe um programa<br>para abrir com o Windows"]
    D --> E["<b>01:41</b> Tenta roubar senhas<br>da memória"]
    E --> F["<b>01:43</b> Cria um usuário novo"]
    F --> G["<b>01:46</b> Apaga os registros"]
    E -.-> X["Bloqueado pelo antivírus<br>e visto pelo SIEM"]
    G -.-> Y["Tarde demais: a cópia<br>já estava no SIEM"]

    classDef ataque fill:#b42318,stroke:#7a1610,color:#ffffff
    classDef bom fill:#1f6f4a,stroke:#134a31,color:#ffffff
    classDef neutro fill:#d0d5dd,stroke:#667085,color:#1f1f1f
    class A,B,C,D,E,F,G ataque
    class X,Y bom
    class P neutro
```

- **Os sete passos deixaram sinais no SIEM.**
- **Apagar os registros não apagou a história.** Eles sumiram da máquina atacada, mas já tinham sido enviados.
- O [relatório](incidente/README.md) separa o que os registros **provam** do que é só **hipótese**, e diz como conter a invasão.

## Limitações

- **É um laboratório.** São três máquinas e pouco uso normal. Em uma empresa haveria muito mais ruído.
- **A investigação não foi às cegas.** Quem investigou já conhecia os ataques.
- **Falta um pedaço da história.** O laboratório assume que o invasor virou administrador, mas não mostra como.
- **Três testes não são estatística.** Eles mostram que a regra se repete, não que ela nunca falha.
- Cada página termina com as formas de escapar daquela detecção.

## Detalhes técnicos

Para quem é da área e quer avaliar as decisões.

<details>
<summary><b>Arquitetura, coleta e isolamento</b></summary>

| Máquina | Sistema | vCPU / RAM | IP |
|---|---|---|---|
| `lab-wazuh` | Ubuntu Server 24.04, manager, indexer e dashboard 5.0.0 | 4 / 8 GB | 10.10.10.10 |
| `lab-windows` | Windows 11 Enterprise de avaliação, Sysmon 15.31, Invoke-AtomicRedTeam 2.3.0 | 2 / 6 GB | 10.10.10.20 |
| `lab-kali` | Kali 2026.2, NetExec 1.5.1 | 2 / 4 GB | 10.10.10.30 |

```mermaid
flowchart LR
    subgraph WIN["lab-windows"]
        C1["Security<br>4624, 4625, 4698, 4720, 1102"]
        C2["Sysmon<br>1, 10, 13"]
        C3["PowerShell<br>4104"]
        C4["Defender<br>1116, 1117, 5001"]
        AG["Agente"]
        C1 & C2 & C3 & C4 --> AG
    end
    subgraph SIEM["lab-wazuh"]
        M["Manager<br>normaliza"]
        E[("wazuh-events-v5-*")]
        DT["Detectores<br>de fábrica e o próprio<br>(o próprio, a cada 1 min)"]
        F[("wazuh-findings-v5-*")]
        MO["Monitor do Alerting<br>1 min"]
        AL(["Alert"])
        M --> E --> DT --> F --> MO --> AL
    end
    AG -->|"1517"| M
```

- **Rede:** `intnet` do VirtualBox, sem NAT nem bridge. Só a `lab-wazuh` tem uma segunda placa, host-only, para o painel. O script [verificar-isolamento.ps1](ambiente/verificar-isolamento.ps1) confere isso e falha fechado: informação ausente conta como falha.
- **Conteúdo congelado:** as regras de fábrica se atualizam sozinhas pela internet. A atualização foi desligada (offset 1702) para que a linha de base e os testes comparem a mesma coisa.
- **Auditoria:** os eventos 4698 e 4720 dependem de política ligada. Está tudo em [auditoria.ps1](ambiente/auditoria.ps1), com bloqueio de conta em 10 tentativas.
- **Sysmon:** configuração mínima, em [sysmon-lab.xml](ambiente/sysmon-lab.xml). Registra todo processo, o acesso ao LSASS e as chaves Run.
- **Versões exatas:** [versoes.md](ambiente/versoes.md). **Mapa de campos, do Windows para o Wazuh:** [campos.md](ambiente/campos.md).

</details>

<details>
<summary><b>Como a força bruta é correlacionada</b></summary>

No Wazuh 5.0, uma regra avalia um evento por vez. Contar falhas exige um monitor sobre os findings.

```mermaid
flowchart TD
    A["Findings dos últimos 10 min<br>só das duas regras próprias"] --> B["Agrupa por<br>source.ip + agente + conta"]
    B --> C{"5 ou mais<br>falhas?"}
    C -->|"Não"| N["Sem alerta"]
    C -->|"Sim"| D{"Algum sucesso depois<br>da primeira falha?"}
    D -->|"Não"| N
    D -->|"Sim"| S["<b>Alert</b><br>severidade 1"]

    classDef perigo fill:#b42318,stroke:#7a1610,color:#ffffff
    classDef neutro fill:#d0d5dd,stroke:#667085,color:#1f1f1f
    class S perigo
    class N neutro
```

- **Janela por `@timestamp`, ordem por `event.start`.** O primeiro é a hora de chegada e o segundo, a hora real. Vários eventos chegam juntos, então só o `event.start` ordena falhas e sucesso.
- **`ANONYMOUS LOGON` fica de fora.** O NetExec gera um 4624 anônimo de tipo 3 mesmo com senha errada. Sem a exclusão, a regra de sucesso dispara à toa.
- **8 falhas de propósito:** passam do limite do alerta (5) sem bloquear a conta (10).
- **Pontos cegos:** *password spraying*, origem distribuída e menos de 5 falhas em 10 minutos.
- Definição completa: [monitor.json](deteccoes/01-forca-bruta/monitor.json).

</details>

<details>
<summary><b>Decisões de regra e falsos negativos</b></summary>

| # | MITRE ATT&CK | Fonte | Decisão | Por onde escapa |
|---|---|---|---|---|
| 01 | T1110.001 | Security 4625 e 4624 | Correlação no Alerting | Tentativa lenta, várias origens |
| 02 | T1059.001 | Sysmon 1 | `-e`, `-ec` e `-en*`, com espaço para não casar `-ExecutionPolicy` | `/e`, `pwsh.exe`, ofuscação sem Base64 |
| 03 | T1053.005 | Security 4698 | Evento nativo, vale para qualquer ferramenta | Alterar tarefa existente (4702) |
| 04 | T1547.001 | Sysmon 13 | Exceção exige o nome do valor **e** o caminho do `msedge.exe` | `RunOnce`, pasta Startup, serviços |
| 05 | T1003.001 | Sysmon 10 | Máscara de acesso fora do conjunto normal | Sem validação: o Defender bloqueia antes |
| 06 | T1136.001 | Security 4720 | Toda conta criada | Reaproveitar conta existente |
| 07 | T1685.005 | Sysmon 1 | `wevtutil` com `cl` | `Clear-EventLog`, API direta |
| 08 | T1685 | Defender 5001 | Só o desligamento, sem o ruído do 5007 | Parar o serviço, exclusões |

Os códigos T1685 e T1685.005 substituíram T1562.001 e T1070.001 no ATT&CK.

As regras estão em Sigma, para leitura e portabilidade. O painel do Wazuh 5.0 usa um dialeto próprio, com `metadata.title` e `logsource.product`.

</details>

<details>
<summary><b>Método, medição e validade dos resultados</b></summary>

- **Linha de base primeiro:** [33 minutos de uso normal](resultados/linha-de-base.md) geraram 19 findings, e cada ataque rodou antes só com as regras de fábrica.
- **Tempo de detecção:** o finding não guarda a hora em que foi criado. O script [medir_findings.py](ambiente/medir_findings.py) consulta o indexer a cada 5 segundos e anota quando cada um aparece. A margem é de 5 segundos.
- **Condições diferentes:** 01, 02 e 04 foram refeitas com a versão final da regra, snapshot restaurado e tempo medido. As demais rodaram três vezes seguidas, com 15 a 25 segundos de intervalo e sem medir o tempo.
- **Ataque bloqueado não conta como detecção** da regra própria. É por isso que a 05 aparece à parte.
- **Ponto cego do boot:** o agente começa a ler alguns segundos depois do Windows. De 75 logons registrados na linha de base, 36 não chegaram ao SIEM, todos desse início.
- **Alertas encerrados não ficam guardados** nesta instalação. Quem olhar tarde não vê que ele disparou.
- Todas as execuções estão em [execucoes.csv](resultados/execucoes.csv). O que não foi medido aparece como `não medido`.

</details>

<details>
<summary><b>Como reproduzir</b></summary>

Exige cerca de 32 GB de memória e o VirtualBox.

1. Crie as três máquinas em uma rede interna: Ubuntu Server com o Wazuh, Windows 11 de avaliação e Kali.
2. No Windows, rode [preparar-windows.ps1](ambiente/preparar-windows.ps1) e [auditoria.ps1](ambiente/auditoria.ps1), e instale o Sysmon com [sysmon-lab.xml](ambiente/sysmon-lab.xml). Os scripts recusam rodar fora da VM.
3. Desligue a internet das três e rode [verificar-isolamento.ps1](ambiente/verificar-isolamento.ps1). Se algo falhar, não rode nenhum ataque.
4. Tire um snapshot do Windows limpo.
5. Crie as regras no painel a partir dos arquivos `.yml`, promova até o espaço Custom e **ligue cada uma no detector**. A promoção sozinha não basta.
6. Crie o monitor com o conteúdo de `monitor.json`, em `POST _plugins/_alerting/monitors`.
7. Rode o ataque descrito na página e meça com [medir_findings.py](ambiente/medir_findings.py).

</details>

## Organização

| Pasta | O que tem |
|---|---|
| [deteccoes/](deteccoes) | Uma pasta por ataque: explicação, regra e evento de exemplo |
| [incidente/](incidente) | Relatório da invasão simulada |
| [resultados/](resultados) | Planilha das execuções e o que o SIEM acusa em um dia normal |
| [ambiente/](ambiente) | Scripts de preparação, versões e mapa de campos |

## Aviso

Todos os ataques foram feitos em máquinas minhas, em rede isolada. Não use estas técnicas em sistemas sem autorização por escrito do responsável.

## Créditos

- [Wazuh](https://wazuh.com/), o SIEM.
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team), os testes de ataque.
- [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon), os registros detalhados do Windows.
- [NetExec](https://github.com/Pennyw0rth/NetExec), o teste de senhas.
- [MITRE ATT&CK](https://attack.mitre.org/), a classificação das técnicas.

## Autor

Pedro Augusto Hackner Bittencourt · [GitHub](https://github.com/PedroAHB) · [LinkedIn](https://www.linkedin.com/in/pedrohackner)
