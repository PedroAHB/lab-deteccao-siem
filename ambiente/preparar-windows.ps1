# Prepara a VM lab-windows: IP fixo na rede interna, conta lab-alvo, regra de SMB para o Kali e nome da máquina.
# Pode ser rodado de novo: o que já existe é mantido. Reinicie a VM no fim.

$ErrorActionPreference = 'Stop'

# Trava: só roda dentro de uma VM do VirtualBox, para nunca mudar a rede do PC.
$modelo = (Get-CimInstance Win32_ComputerSystem).Model
if ($modelo -ne 'VirtualBox') {
    Write-Output "RECUSADO: este computador é '$modelo', não uma VM do VirtualBox. Nada foi alterado."
    exit 1
}
$eu = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $eu.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Output 'RECUSADO: abra o PowerShell como administrador. Nada foi alterado.'
    exit 1
}

# A placa da rede interna é a única ligada que não tem gateway.
$comGateway = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).ifIndex
$internas = @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' -and $_.ifIndex -notin $comGateway })
if ($comGateway.Count -eq 0 -or $internas.Count -ne 1) {
    Write-Output "RECUSADO: esperava uma placa com internet e uma sem; achei $($internas.Count) sem. Nada foi alterado."
    exit 1
}
$placa = $internas[0]

if (-not (Get-NetIPAddress -IPAddress 10.10.10.20 -ErrorAction SilentlyContinue)) {
    Set-NetIPInterface -InterfaceIndex $placa.ifIndex -AddressFamily IPv4 -Dhcp Disabled
    New-NetIPAddress -InterfaceIndex $placa.ifIndex -IPAddress 10.10.10.20 -PrefixLength 24 | Out-Null
}

if (-not (Get-LocalUser -Name lab-alvo -ErrorAction SilentlyContinue)) {
    do {
        $senha = Read-Host -AsSecureString 'Senha nova para o lab-alvo'
        $repetida = Read-Host -AsSecureString 'Repita a senha'
        $a = (New-Object Net.NetworkCredential '', $senha).Password
        $b = (New-Object Net.NetworkCredential '', $repetida).Password
        $iguais = $a -ne '' -and $a -ceq $b
        if (-not $iguais) { Write-Output 'As senhas estão vazias ou diferentes. Tente de novo.' }
    } until ($iguais)
    # Sem validade: uma senha expirada mudaria o resultado do teste de força bruta.
    New-LocalUser -Name lab-alvo -Password $senha -PasswordNeverExpires | Out-Null
}
if (-not (Get-LocalGroupMember -Group Users | Where-Object Name -like '*\lab-alvo')) {
    Add-LocalGroupMember -Group Users -Member lab-alvo
}

$regra = 'lab: SMB do Kali'
if (-not (Get-NetFirewallRule -DisplayName $regra -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName $regra -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress 10.10.10.30 -Action Allow -Profile Any | Out-Null
}

if ($env:COMPUTERNAME -ne 'lab-windows') { Rename-Computer -NewName lab-windows -WarningAction SilentlyContinue }

# Mostra o resultado para conferência
Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -ne '127.0.0.1' | Format-Table InterfaceAlias, IPAddress, PrefixLength
Get-LocalUser | Where-Object Enabled | Format-Table Name, Enabled, PasswordExpires
Get-NetFirewallRule -DisplayName $regra | Format-Table DisplayName, Enabled, Action
Write-Output 'Pronto. Reinicie a VM para o nome lab-windows valer.'
