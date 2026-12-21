<#
  Read-only collector for defenderaudit.
  Run on each of your own Windows endpoints as an administrator (or SYSTEM, e.g. from
  Intune / Configuration Manager / a scheduled task). It only READS Defender settings and
  status and writes one JSON file named after the computer. Nothing is changed.

  Example:  powershell -ExecutionPolicy Bypass -File collect.ps1 -OutDir \\fileserver\defender-exports
#>
param([string]$OutDir = ".")

$pref   = Get-MpPreference
$status = Get-MpComputerStatus
$obj = [ordered]@{
    hostname   = $env:COMPUTERNAME
    collected  = (Get-Date).ToUniversalTime().ToString("o")
    preference = $pref   | Select-Object * -ExcludeProperty Cim*, PSComputerName
    status     = $status | Select-Object * -ExcludeProperty Cim*, PSComputerName
}
$path = Join-Path $OutDir ("{0}.json" -f $env:COMPUTERNAME)
$obj | ConvertTo-Json -Depth 4 | Out-File -FilePath $path -Encoding utf8
Write-Output "wrote $path"
