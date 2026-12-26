# 02. PowerShell codificado

## 1. Resumo

Detecta a execução de PowerShell com **comando codificado** (`-EncodedCommand` e as formas curtas `-e`, `-ec` e `-enc`) — um comando passado em Base64 para esconder o que está sendo executado. Técnica MITRE ATT&CK **T1059.001** (Command and Scripting Interpreter: PowerShell), tática **Execution (TA0002)**. Termina em **finding** (detector `lab-windows-proprias`, a cada 1 minuto).

**É a detecção de maior valor deste conjunto:** pela linha de base, as regras de fábrica **não** disparam para esta técnica. Aqui a regra própria cobre uma lacuna real.

## 2. O ataque

O atacante roda `powershell.exe -EncodedCommand <base64>`. O Base64 esconde o comando real de quem olha a linha de comando de forma casual — uma forma simples e muito usada de ofuscar execução.

- **Teste:** `powershell -EncodedCommand <base64>`, onde o Base64 decodifica um comando benigno (`Write-Host LabEnc...`). Corresponde ao método do Atomic Red Team T1059.001, executado direto no terminal.
- **Privilégio:** `lab-operador` (administrador). Não exige elevação.
- **Estado das proteções:** todas ligadas. Rodar PowerShell codificado não é bloqueado pelo Defender.

## 3. Evidência

O evento usado é o **Sysmon 1** (criação de processo), que captura a linha de comando completa:

| Campo no Wazuh | O que mostra | Valor no teste |
|---|---|---|
| `event.code` | tipo do evento (Sysmon) | `1` |
| `process.name` | processo | `powershell.exe` |
| `process.command_line` | comando completo | `"...\powershell.exe" -EncodedCommand VwByAGkA...` |
| `user.name` | quem executou | `lab-operador` |

**O que prova:** que o PowerShell foi chamado com um comando **codificado** — por si só um sinal de ofuscação. **O que não prova, direto:** *o que* o comando faz. O conteúdo decodificado aparece no log de Script Block do PowerShell (evento 4104), não neste evento; para a triagem, decodifica-se o Base64 (ex.: `[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('<base64>'))`).

## 4. Linha de base

Na linha de base, **as regras de fábrica não detectaram** a execução de PowerShell codificado — nenhum finding foi gerado. Por isso esta é a detecção que mais justifica uma regra própria: sem ela, a técnica passa batido.

## 5. Regra própria

Um Sigma que casa com `event.code: 1` **e** `process.name: powershell.exe` **e** `process.command_line` contendo `-EncodedCommand` ou uma das formas curtas (`-e`, `-ec`, `-en...`), em nível **high**, mapeado em Execution → T1059 → T1059.001. Arquivo: [`regra.yml`](regra.yml). No painel do Wazuh 5.0 foi criada pelo Visual Editor (Draft), promovida ao Custom e **ligada no detector** `lab-windows-proprias`.

**O que acrescenta:** cobertura de uma técnica que a fábrica deixa passar. O espaço depois de `-e` é o que evita casar com `-ExecutionPolicy`, que também começa com `-e`.

**Correção de 26/12/2026:** a primeira versão procurava só `-EncodedCommand` e perdia o `-e`, que é a forma usada pelo próprio teste do Atomic Red Team na linha de base. As formas curtas foram acrescentadas depois.

## 6. Resultados

**Versão atual**, em 26/12/2026, com todas as proteções ligadas. Teste do Atomic Red Team `a538de64-1c74-46ed-aa60-b995ed302598`, que usa `powershell.exe -e <base64>`:

| Execução | Início (UTC) | Resultado | Regra de fábrica | Tempo |
|---|---|---|---|---|
| 1 | 02:57:36 | detectado | nenhuma | 54,3 s |
| 2 | 03:00:11 | detectado | nenhuma | 19,9 s |
| 3 | 03:02:46 | detectado | nenhuma | 45,9 s |
| Ação legítima | 03:04:03 | não disparou | nenhuma | não se aplica |

**3 de 3 execuções** detectadas, e só pela regra própria. A ação legítima foi `powershell.exe -ExecutionPolicy Bypass -Command Get-Date`, que também tem um parâmetro começando com `-e`.

O snapshot foi restaurado uma vez, antes da primeira execução. O tempo vai do evento até o finding aparecer, com margem de 5 segundos; o detector roda a cada minuto.

**Primeira versão**, em 25/12/2026, com todas as proteções ligadas:

| Execução | Início (UTC) | Resultado | Regra própria | Comando |
|---|---|---|---|---|
| 1 | 15:33:22 | detectado | Lab 02 - PowerShell codificado | `-EncodedCommand` (Write-Host LabEnc1) |
| 2 | 15:33:37 | detectado | Lab 02 - PowerShell codificado | `-EncodedCommand` (Write-Host LabEnc2) |
| 3 | 15:33:53 | detectado | Lab 02 - PowerShell codificado | `-EncodedCommand` (Write-Host LabEnc3) |

**3 de 3 execuções** geraram o finding da regra própria, **na primeira versão da regra**. A ação legítima (`powershell -Command Write-Host LabNormal`, PowerShell **sem** codificação) **não** disparou.

As três foram feitas na mesma sessão do Windows, com cerca de 15 segundos entre elas. Tempo de detecção: `não medido`.

**Versão atual, conferida no Log test** do Wazuh em 26/12/2026, com eventos montados no formato dos reais:

| Linha de comando | Resultado |
|---|---|
| `powershell.exe  -e ...` | dispara |
| `powershell.exe -EnC ...` | dispara |
| `powershell.exe -ec ...` | dispara |
| `powershell.exe -EncodedCommand ...` | dispara |
| `powershell.exe -ExecutionPolicy Bypass -Command Get-Date` | não dispara |
| `powershell.exe -NoProfile -File C:\lab\x.ps1` | não dispara |

## 7. Falsos positivos

As ações legítimas testadas foram comandos PowerShell **sem codificação**, inclusive um com `-ExecutionPolicy Bypass`. Nenhuma gerou finding.

Falsos positivos reais são **raros** aqui: comando codificado quase sempre indica tentativa de esconder algo. Alguns instaladores e ferramentas de automação usam `-EncodedCommand` legitimamente — nesses casos, decodificar o Base64 e olhar o processo pai resolve a triagem. É a detecção com **melhor relação sinal/ruído** deste conjunto.

## 8. Resposta

1. **Decodificar primeiro:** pegar o Base64 da `process.command_line` e decodificar para ver o comando real.
2. **Avaliar:** se o comando baixa algo, toca credenciais, desabilita proteção ou chama a rede, tratar como malicioso.
3. **Conter:** isolar a máquina, preservar o log, e investigar o processo pai e o que foi executado.

## 9. Limitações

- A lista cobre as formas com hífen. O PowerShell também aceita `/e` no lugar de `-e`, e essa forma não casa.
- O campo `process.command_line` diferencia maiúsculas, por isso cada combinação está na lista. É uma solução que funciona, mas verbosa.
- A regra sinaliza o **uso** de codificação, não o conteúdo: decodificar o Base64 é passo da triagem.
- Pega o PowerShell clássico (`powershell.exe`); o PowerShell Core (`pwsh.exe`) usa o mesmo parâmetro e exigiria incluir esse processo.
- Técnicas de ofuscação mais avançadas (concatenação, `IEX`, caracteres de escape) não usam `-EncodedCommand` e não casam — são outros padrões.
