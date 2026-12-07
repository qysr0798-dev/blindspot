<#
  BLINDSPOT lab export (Windows). Run as Administrator right after a lab exercise.
  Writes flat NDJSON (one event per line) that BLINDSPOT ingests directly.

  .\export_windows_events.ps1 -Out day1_T1059.ndjson -Minutes 20
  .\export_windows_events.ps1 -Out day1_ps.ndjson -Minutes 20 -Channel "Microsoft-Windows-PowerShell/Operational"
#>
param(
  [string]$Out = "lab.ndjson",
  [int]$Minutes = 30,
  [string]$Channel = "Microsoft-Windows-Sysmon/Operational"
)
$since = (Get-Date).AddMinutes(-$Minutes)
$events = Get-WinEvent -FilterHashtable @{ LogName = $Channel; StartTime = $since } -ErrorAction SilentlyContinue
$lines = foreach ($e in $events) {
  $x = [xml]$e.ToXml()
  $o = [ordered]@{
    EventID     = $e.Id
    Channel     = $e.LogName
    Computer    = $e.MachineName
    TimeCreated = $e.TimeCreated.ToUniversalTime().ToString("o")
  }
  foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $o[$d.Name] = $d.'#text' } }
  $o | ConvertTo-Json -Compress
}
[System.IO.File]::WriteAllLines((Resolve-Path -LiteralPath ".").Path + "\" + $Out, [string[]]$lines, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "$($lines.Count) events -> $Out"
