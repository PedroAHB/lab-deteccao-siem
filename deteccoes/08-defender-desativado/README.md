# 08. Defender desativado

## 1. Resumo

Detecta quando a **proteção em tempo real do Windows Defender é desligada** — uma tentativa de cegar o antivírus antes de agir. Técnica MITRE ATT&CK **T1685** (Disable or Modify Tools), tática **Defense Impairment (TA0112)**. Era a T1562.001 até o MITRE reorganizar essa parte. Termina em **finding** (detector `lab-windows-proprias`, a cada 1 minuto).

## 2. O ataque

O atacante desliga a proteção em tempo real para que o Defender pare de inspecionar o que ele vai executar a seguir.

- **Teste:** `Set-MpPreference -DisableRealtimeMonitoring $true`. Corresponde ao método do Atomic Red Team (pasta T1562.001, o código antigo), executado direto no terminal.
- **Pré-requisito (condição do laboratório):** a **Proteção contra Adulteração (Tamper Protection)** foi **desligada à mão** na tela da Segurança do Windows antes do teste — sem isso, o Windows bloqueia o `Set-MpPreference`. Num ataque real, o adversário precisaria primeiro contornar essa proteção, o que é por si só um obstáculo. Fica registrado aqui porque muda a leitura do resultado.
- **Privilégio:** `lab-operador` (administrador).
- **Estado das proteções:** Tamper Protection desligada (passo acima); as demais ligadas no início. O snapshot seguinte religa tudo.

## 3. Evidência

O evento usado é o **Defender 5001**:

| Campo no Wazuh | O que mostra | Valor no teste |
|---|---|---|
| `event.code` | tipo do evento (Defender) | `5001` |
| `event.action` | ação normalizada | `real-time-protection-disabled` |
| `host.name` | onde | `lab-windows` |

**O que prova:** que a proteção em tempo real foi desligada e quando. **O que não prova:** **quem** desligou — o 5001 é um evento do serviço do Defender, sem processo ou usuário associado. Para atribuir, cruza-se com o Sysmon 1 (quem rodou `powershell`/`Set-MpPreference`) no mesmo instante.

## 4. Linha de base

Na linha de base, desligar o Defender já é detectado pelas regras de fábrica. A detecção aqui confirma essa cobertura e acrescenta um sinal próprio, **preciso**: dispara só no desligamento da proteção em tempo real (5001), e não em qualquer mudança de configuração do Defender.

## 5. Regra própria

Um Sigma que casa com `event.code: 5001`, em nível **high**, mapeado em T1685. Arquivo: [`regra.yml`](regra.yml). No painel do Wazuh 5.0 foi criada pelo Visual Editor (Draft), promovida ao Custom e **ligada no detector** `lab-windows-proprias`.

**O que acrescenta:** um alerta dedicado e de alto nível para o desligamento do antivírus. A decisão de projeto foi mirar **só o 5001** (proteção em tempo real desligada), e não o 5007 (mudança genérica de configuração), que é bem mais ruidoso. Validei que uma verificação legítima (um scan rápido) não dispara.

## 6. Resultados

Execuções em 25/12/2026, com a Tamper Protection desligada e as demais proteções ligadas no início:

| Execução | Início (UTC) | Resultado | Regra própria | Ação |
|---|---|---|---|---|
| 1 | 16:36:59 | detectado | Lab 08 - Defender desativado | `Set-MpPreference -DisableRealtimeMonitoring $true` |
| 2 | 16:37:14 | detectado | Lab 08 - Defender desativado | idem |
| 3 | 16:37:29 | detectado | Lab 08 - Defender desativado | idem |

**3 de 3 execuções** geraram o finding da regra própria. A ação legítima (`Start-MpScan -ScanType QuickScan`, um scan rápido) **não** disparou — ela não altera a proteção em tempo real.

As três foram feitas na mesma sessão do Windows, com cerca de 15 segundos entre elas e sem restaurar o snapshot. Tempo de detecção: `não medido`.

## 7. Falsos positivos

A ação legítima testada foi um **scan rápido**, que não gerou finding.

O falso positivo real é um **administrador desligando o Defender de propósito** — manutenção, solução de problemas ou instalação de outro antivírus. É raro e quase sempre vale investigar: desligar a proteção em tempo real num endpoint é um evento de alto sinal.

## 8. Resposta

1. **Tratar como forte:** desligar o antivírus raramente é legítimo; priorizar.
2. **Atribuir:** cruzar o 5001 com o Sysmon 1 no mesmo instante para ver **quem** e **com qual comando** desligou.
3. **Conter:** religar a proteção, isolar a máquina e investigar o que foi executado enquanto o Defender estava cego.

## 9. Limitações

- O evento 5001 **não traz o autor**; a atribuição depende de correlacionar com o Sysmon 1.
- A regra cobre o desligamento da **proteção em tempo real** (5001); **parar o serviço** do Defender, mexer no registro ou desligar outros componentes são outros caminhos da T1685 e não casam com o 5001.
- No laboratório, o teste só foi possível com a Tamper Protection desligada à mão. Com ela ligada (padrão), o `Set-MpPreference` é bloqueado — então, num ambiente real, a própria tentativa de contornar a Tamper Protection é um sinal adicional a monitorar.
- Mudanças de configuração sem desligar a proteção em tempo real geram o 5007, de propósito **fora** desta regra.
