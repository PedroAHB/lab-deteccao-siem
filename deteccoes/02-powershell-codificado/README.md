# 02. PowerShell codificado

## 1. Resumo

Detecta a execução de PowerShell com **`-EncodedCommand`** — um comando passado em Base64 para esconder o que está sendo executado. Técnica MITRE ATT&CK **T1059.001** (Command and Scripting Interpreter: PowerShell), tática **Execution (TA0002)**, com forte caráter de ofuscação (T1027). Termina em **finding** (detector `lab-windows-proprias`, a cada 1 minuto).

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

Um Sigma que casa com `event.code: 1` **e** `process.name: powershell.exe` **e** `process.command_line` contendo `-EncodedCommand`, em nível **high**, mapeado em Execution → T1059 → T1059.001. Arquivo: [`regra.yml`](regra.yml). No painel do Wazuh 5.0 foi criada pelo Visual Editor (Draft), promovida ao Custom e **ligada no detector** `lab-windows-proprias`.

**O que acrescenta:** cobertura de uma técnica que a fábrica deixa passar. Validei que o PowerShell **normal** (sem `-EncodedCommand`) não dispara — a regra mira a ofuscação, não o uso comum do PowerShell.

## 6. Resultados

Execuções em 25/12/2026, com todas as proteções ligadas:

| Execução | Início (UTC) | Resultado | Regra própria | Comando |
|---|---|---|---|---|
| 1 | 15:33:22 | detectado | Lab 02 - PowerShell codificado | `-EncodedCommand` (Write-Host LabEnc1) |
| 2 | 15:33:37 | detectado | Lab 02 - PowerShell codificado | `-EncodedCommand` (Write-Host LabEnc2) |
| 3 | 15:33:53 | detectado | Lab 02 - PowerShell codificado | `-EncodedCommand` (Write-Host LabEnc3) |

**3 de 3 execuções** geraram o finding da regra própria. A ação legítima (`powershell -Command Write-Host LabNormal`, PowerShell **sem** codificação) **não** disparou.

## 7. Falsos positivos

A ação legítima testada foi um comando PowerShell **normal**, que não gerou finding.

Falsos positivos reais são **raros** aqui: comando codificado quase sempre indica tentativa de esconder algo. Alguns instaladores e ferramentas de automação usam `-EncodedCommand` legitimamente — nesses casos, decodificar o Base64 e olhar o processo pai resolve a triagem. É a detecção com **melhor relação sinal/ruído** deste conjunto.

## 8. Resposta

1. **Decodificar primeiro:** pegar o Base64 da `process.command_line` e decodificar para ver o comando real.
2. **Avaliar:** se o comando baixa algo, toca credenciais, desabilita proteção ou chama a rede, tratar como malicioso.
3. **Conter:** isolar a máquina, preservar o log, e investigar o processo pai e o que foi executado.

## 9. Limitações

- A regra casa com a flag `-EncodedCommand` literal. O PowerShell aceita **abreviações** (`-enc`, `-ec`, `-e`) e é **indiferente a maiúsculas/minúsculas** — um atacante pode usar `-enc` ou `-EncodedCOMMAND` para escapar de um casamento exato. Uma versão de produção incluiria essas variações (lista de valores) ou casamento case-insensitive. (Aqui ficou simples de propósito, para o laboratório.)
- A regra sinaliza o **uso** de codificação, não o conteúdo: decodificar o Base64 é passo da triagem.
- Pega o PowerShell clássico (`powershell.exe`); o PowerShell Core (`pwsh.exe`) usa o mesmo parâmetro e exigiria incluir esse processo.
- Técnicas de ofuscação mais avançadas (concatenação, `IEX`, caracteres de escape) não usam `-EncodedCommand` e não casam — são outros padrões.
