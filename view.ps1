param(
  [string]$Filter = 'alarm',
  [ValidateRange(1,3000)][int]$Limit = 5,
  [string]$Data = 'evidence'
)
$ErrorActionPreference='Stop'
$rows=Import-Csv -Encoding UTF8 -Delimiter "`t" -LiteralPath (Join-Path $PSScriptRoot "$Data/journal.tsv")
$selected = @($rows | Where-Object {
    $Filter -eq 'all' -or ($Filter -eq 'alarm' -and $_.alarm -eq '1') -or
    ($Filter -eq 'conflict' -and $_.agreement -ne 'agree') -or $Filter -eq $_.src_port -or
    ($_.rule_ids -split ',') -contains $Filter
})
$selected | Select-Object -First $Limit | Format-List src_port,dst_ip,dst_port,alarm,p_anomaly,confidence,agreement,explanation,tree_path
Write-Output "Matches: $($selected.Count)"
