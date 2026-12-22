# Confere, no PC, se as três VMs do laboratório estão isoladas. Só lê a configuração; não altera nada.
# Sai com código 0 se tudo passou e 1 se algo falhou. Informação ausente conta como FALHA.
param([string]$VBoxManage = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe')

$script:falhas = 0
function Write-Item([string]$Vm, [string]$Item, [bool]$Passou, [string]$Lido) {
    if ($Passou) { "OK     $Vm  $Item" }
    else { $script:falhas++; "FALHA  $Vm  $Item (lido: $Lido)" }
}

foreach ($vm in 'lab-wazuh', 'lab-windows', 'lab-kali') {
    $saida = & $VBoxManage showvminfo $vm --machinereadable 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $saida) {
        Write-Item $vm 'VM encontrada' $false 'não existe ou não respondeu'
        continue
    }

    $c = @{}
    foreach ($linha in $saida) {
        if ($linha -match '^"?([^"=]+)"?="?(.*?)"?$') { $c[$Matches[1]] = $Matches[2] }
    }

    Write-Item $vm 'placa 1 na rede interna lab-int' ($c['nic1'] -eq 'intnet' -and $c['intnet1'] -eq 'lab-int') "$($c['nic1']) $($c['intnet1'])"

    $esperada = if ($vm -eq 'lab-wazuh') { 'hostonly' } else { 'none' }
    Write-Item $vm "placa 2 = $esperada" ($c['nic2'] -eq $esperada) $c['nic2']

    $extras = @($c.Keys | Where-Object { $_ -match '^nic([3-9]|\d\d+)$' })
    $ligadas = @($extras | Where-Object { $c[$_] -ne 'none' } | Sort-Object | ForEach-Object { "$_=$($c[$_])" })
    Write-Item $vm 'demais placas desligadas' ($extras.Count -gt 0 -and $ligadas.Count -eq 0) ($ligadas -join ' ')

    foreach ($k in 'clipboard', 'draganddrop') {
        Write-Item $vm "$k desligado" ($c[$k] -eq 'disabled') $c[$k]
    }

    $pastas = @($c.Keys | Where-Object { $_ -like 'SharedFolder*' })
    Write-Item $vm 'sem pasta compartilhada' ($pastas.Count -eq 0) "$($pastas.Count) entradas"
}

if ($script:falhas -gt 0) { "RESULTADO: REPROVADO, $script:falhas falha(s). Nenhum ataque deve rodar."; exit 1 }
'RESULTADO: APROVADO'
exit 0
