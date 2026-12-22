# Liga no lab-windows a auditoria que gera os eventos 4624, 4625, 4698, 4720 e 4104
# e define o bloqueio de conta em 10 tentativas, 10 minutos e 10 minutos.
# Os nomes das políticas valem para o Windows em inglês.

# Trava: este script muda políticas de segurança e só pode rodar na VM do laboratório.
if ($env:COMPUTERNAME -ne 'lab-windows') {
    Write-Output "RECUSADO: este computador é '$env:COMPUTERNAME', não 'lab-windows'. Nada foi alterado."
    exit 1
}
$eu = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $eu.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Output 'RECUSADO: abra o PowerShell como administrador. Nada foi alterado.'
    exit 1
}

function Invoke-Politica([string]$Programa, [string[]]$Argumentos) {
    & $Programa @Argumentos
    if ($LASTEXITCODE -ne 0) {
        Write-Output "FALHA: $Programa $($Argumentos -join ' ')"
        exit 1
    }
}

Invoke-Politica auditpol '/set', '/subcategory:Logon', '/success:enable', '/failure:enable'
Invoke-Politica auditpol '/set', '/subcategory:Account Lockout', '/failure:enable'
Invoke-Politica auditpol '/set', '/subcategory:Other Object Access Events', '/success:enable'
Invoke-Politica auditpol '/set', '/subcategory:User Account Management', '/success:enable'

$chave = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item $chave -Force -ErrorAction Stop | Out-Null
Set-ItemProperty $chave -Name EnableScriptBlockLogging -Value 1 -ErrorAction Stop

Invoke-Politica net 'accounts', '/lockoutthreshold:10', '/lockoutduration:10', '/lockoutwindow:10'

# Mostra o resultado para conferência
foreach ($sub in 'Logon', 'Account Lockout', 'Other Object Access Events', 'User Account Management') {
    Invoke-Politica auditpol '/get', "/subcategory:$sub"
}
Get-ItemProperty $chave | Select-Object EnableScriptBlockLogging
Invoke-Politica net 'accounts'
