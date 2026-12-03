[CmdletBinding()]
param(
  [switch]$SkipZap,
  [switch]$SkipK6,
  [switch]$SkipBuild,
  [switch]$SastOnly,
  [switch]$DastOnly
)

$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$Reports = Join-Path $Root 'reports'

function Write-Stage {
  param([string]$Message)
  Write-Host "`n[$(Get-Date -Format 'HH:mm:ss')] $Message" -ForegroundColor Yellow
}

function Invoke-Docker {
  param([Parameter(Mandatory = $true)][string[]]$Arguments)
  & docker @Arguments
  if ($LASTEXITCODE -ne 0) {
    throw "docker $($Arguments -join ' ') failed with exit code $LASTEXITCODE."
  }
}

function New-RandomHex {
  param([int]$ByteCount)
  $bytes = New-Object byte[] $ByteCount
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try {
    $rng.GetBytes($bytes)
  } finally {
    $rng.Dispose()
  }
  return ([System.BitConverter]::ToString($bytes)).Replace('-', '').ToLowerInvariant()
}

function Ensure-EnvValue {
  param(
    [string]$Name,
    [string]$DefaultValue,
    [switch]$Secret
  )

  $content = Get-Content -LiteralPath $envPath -Raw
  $pattern = "(?m)^$([regex]::Escape($Name))=(.*)$"
  $match = [regex]::Match($content, $pattern)
  if (-not $match.Success) {
    $value = if ($Secret) { New-RandomHex 32 } else { $DefaultValue }
    $content = $content.TrimEnd() + "`n$Name=$value`n"
  } elseif ($Secret -and ($match.Groups[1].Value -match '^\s*$|^CHANGE_ME')) {
    $value = New-RandomHex 32
    $content = [regex]::Replace($content, $pattern, "$Name=$value", 1)
  }
  [System.IO.File]::WriteAllText(
    $envPath,
    $content,
    [System.Text.UTF8Encoding]::new($false)
  )
}

function Wait-ForHttp {
  param(
    [string]$Name,
    [string]$Uri,
    [int]$TimeoutSeconds = 150
  )

  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  while ((Get-Date) -lt $deadline) {
    try {
      $null = Invoke-WebRequest -Uri $Uri -UseBasicParsing -TimeoutSec 3
      Write-Host "  [OK] $Name is ready"
      return
    } catch {
      Start-Sleep -Seconds 2
    }
  }
  throw "$Name did not become ready at $Uri within $TimeoutSeconds seconds."
}

Push-Location $Root
try {
  if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw 'Docker CLI is required. Start Docker Desktop and retry.'
  }
  if ($SastOnly -and $DastOnly) {
    throw 'Choose either -SastOnly or -DastOnly, not both.'
  }
  if ($DastOnly -and $SkipZap) {
    throw '-DastOnly cannot be combined with -SkipZap.'
  }

  if (-not $SastOnly) {
    $envPath = Join-Path $Root '.env'
    if (-not (Test-Path -LiteralPath $envPath)) {
      Write-Stage 'Creating .env with generated secrets'
      $envText = Get-Content -LiteralPath (Join-Path $Root '.env.example') -Raw
      $envText = $envText.Replace('CHANGE_ME_POSTGRES_PASSWORD', (New-RandomHex 24))
      $envText = $envText.Replace('CHANGE_ME_JWT_SECRET', (New-RandomHex 32))
      $envText = $envText.Replace('CHANGE_ME_GRAFANA_PASSWORD', (New-RandomHex 16))
      $envText = $envText.Replace('CHANGE_ME_SECURITY_ADMIN_PASSWORD', (New-RandomHex 24))
      $envText = $envText.Replace('CHANGE_ME_SCAN_API_TOKEN', (New-RandomHex 32))
      $envText = $envText.Replace('CHANGE_ME_WAR_HORN_STATUS_TOKEN', (New-RandomHex 32))
      [System.IO.File]::WriteAllText(
        $envPath,
        $envText,
        [System.Text.UTF8Encoding]::new($false)
      )
    }
    Ensure-EnvValue -Name 'CYRUS_SECURITY_ADMIN_EMAIL' -DefaultValue 'commandersec@cyrus.local'
    Ensure-EnvValue -Name 'CYRUS_SECURITY_ADMIN_PASSWORD' -Secret
    Ensure-EnvValue -Name 'CYRUS_SCAN_API_TOKEN' -Secret
    Ensure-EnvValue -Name 'WAR_HORN_STATUS_TOKEN' -Secret
    Ensure-EnvValue -Name 'WAR_HORN_HOST_PORT' -DefaultValue '8091'

    Write-Stage 'Validating Docker Compose configuration'
    Invoke-Docker -Arguments @('compose', 'config', '--quiet')

    if (-not $SkipBuild) {
      Write-Stage 'Building The Citadel and isolated scan center'
      Invoke-Docker -Arguments @('compose', 'build', 'citadel-webmail', 'scan-center')
    }

    Write-Stage 'Starting CYRUS and The Watchtower'
    Invoke-Docker -Arguments @('compose', 'up', '-d')
    Wait-ForHttp -Name 'Citadel' -Uri 'http://localhost:3000/health'
    Wait-ForHttp -Name 'Prometheus' -Uri 'http://localhost:9090/-/ready'
    Wait-ForHttp -Name 'Pushgateway' -Uri 'http://localhost:9091/metrics'
    Wait-ForHttp -Name 'Grafana' -Uri 'http://localhost:3001/api/health'
  }

  if (-not (Test-Path -LiteralPath $Reports)) {
    New-Item -ItemType Directory -Path $Reports | Out-Null
  }
  if ($SastOnly) {
    $reportNames = @('semgrep.json')
  } elseif ($DastOnly) {
    $reportNames = @('zap.json', 'zap-report.html', 'zap-report.md')
  } else {
    $reportNames = @(
      'semgrep.json', 'gitleaks.json', 'trivy-fs.json',
      'trivy-image.json', 'zap.json', 'zap-report.html',
      'zap-report.md', 'k6-summary.json', 'security-gate.json'
    )
  }
  foreach ($reportName in $reportNames) {
    Remove-Item -LiteralPath (Join-Path $Reports $reportName) -Force -ErrorAction SilentlyContinue
  }

  $rootMount = "type=bind,source=$Root,target=/src"
  if (-not $DastOnly) {
    Write-Stage 'Forge Inspection: Semgrep SAST'
    Invoke-Docker -Arguments @(
      'run', '--rm', '--mount', $rootMount, '--workdir', '/src',
      'semgrep/semgrep:1.90.0', 'semgrep', 'scan',
      '--config', 'security/semgrep-rules.yml',
      '--json', '--output', 'reports/semgrep.json',
      '--metrics=off', '--quiet',
      '--exclude', 'reports', '--exclude', '.git', '.'
    )
  }

  if ($SastOnly) {
    Write-Host "`nSAST report: $(Join-Path $Reports 'semgrep.json')"
    return
  }

  if (-not $DastOnly) {
    Write-Stage 'Spy Catcher: Gitleaks secret scan'
    Invoke-Docker -Arguments @(
      'run', '--rm',
      '--mount', "type=bind,source=$Root,target=/repo",
      '--workdir', '/repo',
      'zricethezav/gitleaks:v8.18.4', 'detect',
      '--source', '.', '--config', 'security/.gitleaks.toml',
      '--report-format', 'json', '--report-path', 'reports/gitleaks.json',
      '--no-git', '--redact', '--exit-code', '0'
    )
  }

  if (-not $DastOnly) {
    Write-Stage 'Supply Line Audit: Trivy filesystem scan'
    Invoke-Docker -Arguments @(
      'run', '--rm',
      '--mount', $rootMount,
      '--mount', 'type=volume,source=cyrus-trivy-cache,target=/root/.cache/trivy',
      '--workdir', '/src',
      'aquasec/trivy:0.55.0', 'fs',
      '--format', 'json', '--output', 'reports/trivy-fs.json',
      '--scanners', 'vuln,secret,misconfig',
      '--severity', 'CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN',
      '--ignore-unfixed', '--skip-dirs', 'reports', '--skip-dirs', '.git',
      '--skip-dirs', 'node_modules', '--skip-files', '.env',
      '--skip-files', '.env.example', '--quiet', '.'
    )
  }

  if (-not $DastOnly) {
    Write-Stage 'Supply Line Audit: Trivy container image scan'
    $imageTar = Join-Path $env:TEMP "cyrus-citadel-$PID.tar"
    try {
      Invoke-Docker -Arguments @('save', 'cyrus-citadel:1.0.0', '--output', $imageTar)
      Invoke-Docker -Arguments @(
        'run', '--rm',
        '--mount', "type=bind,source=$imageTar,target=/image.tar,readonly",
        '--mount', $rootMount,
        '--mount', 'type=volume,source=cyrus-trivy-cache,target=/root/.cache/trivy',
        'aquasec/trivy:0.55.0', 'image',
        '--input', '/image.tar', '--format', 'json',
        '--output', '/src/reports/trivy-image.json',
        '--scanners', 'vuln,secret',
        '--severity', 'CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN',
        '--ignore-unfixed', '--quiet'
      )
    } finally {
      Remove-Item -LiteralPath $imageTar -Force -ErrorAction SilentlyContinue
    }
  }

  $requiredScanners = 'semgrep,gitleaks,trivy'
  if ($SkipZap) {
    Write-Host '  [SKIP] OWASP ZAP was skipped by request'
  } else {
    Write-Stage 'Mock Siege: OWASP ZAP DAST baseline scan'
    $zapArgs = @(
      'run', '--rm', '--network', 'cyrus-net', '--memory', '2g',
      '--mount', "type=bind,source=$Reports,target=/zap/wrk",
      'ghcr.io/zaproxy/zaproxy:stable', 'zap-baseline.py',
      '-t', 'http://citadel-webmail:3000',
      '-J', 'zap.json', '-r', 'zap-report.html', '-w', 'zap-report.md', '-I'
    )
    & docker @zapArgs
    $zapExitCode = $LASTEXITCODE
    if (-not (Test-Path -LiteralPath (Join-Path $Reports 'zap.json'))) {
      throw "OWASP ZAP did not produce reports/zap.json (exit code $zapExitCode)."
    }
    if ($zapExitCode -ne 0) {
      Write-Warning "ZAP exited with $zapExitCode; the report will be evaluated by The Iron Gate."
    }
    $requiredScanners = "$requiredScanners,zap"
  }

  if ($DastOnly) {
    Write-Host "`nZAP reports: $(Join-Path $Reports 'zap.json') and $(Join-Path $Reports 'zap-report.html')"
    return
  }

  if ($SkipK6) {
    Write-Host '  [SKIP] k6 load testing was skipped by request'
  } else {
    Write-Stage 'Horde Assault: k6 load and stress test'
    Invoke-Docker -Arguments @(
      'run', '--rm', '--network', 'cyrus-net',
      '--mount', "type=bind,source=$(Join-Path $Root 'siege-tests'),target=/scripts,readonly",
      '--mount', "type=bind,source=$Reports,target=/reports",
      '-e', 'BASE_URL=http://citadel-webmail:3000',
      '-e', 'K6_SUMMARY_PATH=/reports/k6-summary.json',
      '-e', 'K6_PROMETHEUS_RW_SERVER_URL=http://prometheus:9090/api/v1/write',
      '-e', 'K6_PROMETHEUS_RW_TREND_STATS=p(95),p(99),avg',
      'grafana/k6:0.54.0', 'run',
      '--out', 'experimental-prometheus-rw', '/scripts/horde-assault-k6.js'
    )
  }

  Write-Stage 'The Iron Gate: normalize findings and publish security metrics'
  $gateArgs = @(
    'run', '--rm', '--network', 'cyrus-net',
    '--mount', $rootMount, '--workdir', '/src',
    'python:3.12-alpine', 'python', 'security/gatekeeper.py',
    '--reports-dir', 'reports',
    '--pushgateway', 'http://pushgateway:9091',
    '--require', $requiredScanners,
    '--output', 'reports/security-gate.json',
    '--defer-gate'
  )
  & docker @gateArgs
  $gateExitCode = $LASTEXITCODE
  if ($gateExitCode -ne 0) {
    throw "The Iron Gate report failed with exit code $gateExitCode."
  }

  Write-Stage 'Open Policy Agent: test and evaluate the Rego release policy'
  Invoke-Docker -Arguments @(
    'run', '--rm', '--mount', $rootMount, '--workdir', '/src',
    'openpolicyagent/opa:1.0.0', 'test', 'security/policies', '-v'
  )
  $opaArgs = @(
    'run', '--rm', '--mount', $rootMount, '--workdir', '/src',
    'openpolicyagent/opa:1.0.0', 'eval',
    '--format', 'raw',
    '--input', 'reports/security-gate.json',
    '--data', 'security/policies/cyrus.rego',
    'data.cyrus.iron_gate.allow'
  )
  $opaDecision = (& docker @opaArgs | Out-String).Trim()
  if ($LASTEXITCODE -ne 0) {
    throw "Open Policy Agent evaluation failed with exit code $LASTEXITCODE."
  }
  if ($opaDecision -ne 'true') {
    $denyArgs = @(
      'run', '--rm', '--mount', $rootMount, '--workdir', '/src',
      'openpolicyagent/opa:1.0.0', 'eval',
      '--format', 'pretty',
      '--input', 'reports/security-gate.json',
      '--data', 'security/policies/cyrus.rego',
      'data.cyrus.iron_gate.deny'
    )
    $opaReasons = (& docker @denyArgs | Out-String).Trim()
    $opaPolicyReasons = $opaReasons
    $opaStatus = 'deny'
  } else {
    $opaPolicyReasons = @()
    $opaStatus = 'allow'
  }
  $opaResult = @{
    engine = 'Open Policy Agent'
    policy = 'security/policies/cyrus.rego'
    decision = $opaStatus
    reasons = $opaPolicyReasons
    evaluated_at = [DateTime]::UtcNow.ToString('o')
  }
  $opaResultJson = ConvertTo-Json -InputObject $opaResult -Depth 5
  [System.IO.File]::WriteAllText(
    (Join-Path $Reports 'opa-result.json'),
    $opaResultJson + [Environment]::NewLine,
    [System.Text.UTF8Encoding]::new($false)
  )
  $gateSummaryPath = Join-Path $Reports 'security-gate.json'
  $gateSummary = Get-Content -LiteralPath $gateSummaryPath -Raw | ConvertFrom-Json
  $gateSummary | Add-Member -NotePropertyName opa -NotePropertyValue $opaResult -Force
  $gateSummary.gate = if ($opaStatus -eq 'allow') { 'FORTRESS SECURE' } else { 'GATE BREACHED' }
  $gateSummary.gate_ok = $opaStatus -eq 'allow'
  [System.IO.File]::WriteAllText(
    $gateSummaryPath,
    ((ConvertTo-Json -InputObject $gateSummary -Depth 30) + [Environment]::NewLine),
    [System.Text.UTF8Encoding]::new($false)
  )
  if ($opaStatus -eq 'deny') {
    throw "Open Policy Agent blocked the run: $opaReasons"
  }

  Write-Host "`nReports: $Reports"
  Write-Host 'Grafana: http://localhost:3001/d/cyrus-watchtower'
  Write-Host 'The Iron Gate and OPA policy passed.'
} finally {
  Pop-Location
}
