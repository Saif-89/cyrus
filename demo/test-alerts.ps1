[CmdletBinding()]
param(
  [ValidateRange(150, 600)]
  [int]$DownSeconds = 170
)

$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $Root
$alertDelivered = $false
$appStopped = $false

try {
  $running = & docker compose ps --status running -q citadel-webmail
  if ($LASTEXITCODE -ne 0 -or -not $running) {
    throw 'Citadel is not running. Start the stack with docker compose up -d first.'
  }

  Write-Warning "This drill makes Citadel unavailable for about $DownSeconds seconds."
  Write-Host 'Open Grafana Alerting and docker compose logs -f war-horn in another terminal.'
  & docker compose stop citadel-webmail
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not stop Citadel for the alert drill.'
  }
  $appStopped = $true

  Write-Host "Waiting $DownSeconds seconds for the Citadel Target Down alert to fire..."
  Start-Sleep -Seconds $DownSeconds

  $receiverLogs = & docker logs --since "$($DownSeconds + 90)s" cyrus-war-horn 2>&1
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not read War Horn logs.'
  }
  $alertDelivered = ($receiverLogs -join "`n") -match 'Citadel Target Down'
} finally {
  try {
    if ($appStopped) {
      & docker compose start citadel-webmail
      if ($LASTEXITCODE -ne 0) {
        Write-Error 'Citadel did not restart automatically; run docker compose start citadel-webmail.'
      }
    }
  } finally {
    Pop-Location
  }
}

if (-not $alertDelivered) {
  throw 'No Citadel Target Down webhook was found in the War Horn logs. Check Grafana alert rules, Prometheus targets, and docker compose logs war-horn.'
}

Write-Host 'Alert test passed: Grafana delivered Citadel Target Down to the War Horn.' -ForegroundColor Green
Write-Host 'Check Grafana Alerting for the firing/resolved state and Loki for the structured War Horn event.'
