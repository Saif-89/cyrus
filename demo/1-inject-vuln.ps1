[CmdletBinding()]
param(
  [ValidateSet('inject', 'revert', 'status')]
  [string]$Mode = 'inject',
  [switch]$NoRebuild
)

$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$ServerFile = Join-Path $Root 'citadel-webmail\src\server.js'
$StartMarker = '// CYRUS_SEARCH_IMPL_START'
$EndMarker = '// CYRUS_SEARCH_IMPL_END'

if (-not (Test-Path -LiteralPath $ServerFile)) {
  throw "Citadel server file not found: $ServerFile"
}

$text = [System.IO.File]::ReadAllText($ServerFile)
$startIndex = $text.IndexOf($StartMarker, [System.StringComparison]::Ordinal)
$endIndex = $text.IndexOf($EndMarker, [System.StringComparison]::Ordinal)
if ($startIndex -lt 0 -or $endIndex -lt 0 -or $endIndex -le $startIndex) {
  throw 'CYRUS search markers are missing or out of order in server.js.'
}

$implementationStart = $startIndex + $StartMarker.Length
$currentBlock = $text.Substring($implementationStart, $endIndex - $implementationStart)
$isInjected = $currentBlock.Contains('let sql = "SELECT')

if ($Mode -eq 'status') {
  if ($isInjected) {
    Write-Host 'Scout Archives implementation: VULNERABLE (demo drill active)' -ForegroundColor Red
  } else {
    Write-Host 'Scout Archives implementation: SAFE (parameterized)' -ForegroundColor Green
  }
  return
}

$safeBlock = @'
async function searchEmails(userId, query) {
  const stop = dbQueryDuration.startTimer({ operation: 'search' });
  try {
    const { rows } = await pool.query(
      `SELECT id, folder, from_name, from_email, to_email, subject, body, is_read, created_at
         FROM emails
        WHERE user_id = $1
          AND (subject ILIKE $2 OR body ILIKE $2)
        ORDER BY created_at DESC
        LIMIT 50`,
      [userId, `%${query}%`]
    );
    return rows;
  } finally {
    stop();
  }
}
'@

$vulnerableBlock = @'
async function searchEmails(userId, query) {
  const stop = dbQueryDuration.startTimer({ operation: 'search' });
  try {
    let sql = "SELECT id, folder, from_name, from_email, to_email, subject, body, is_read, created_at FROM emails WHERE user_id = " + userId;
    sql = sql + " AND (subject ILIKE '%" + query + "%' OR body ILIKE '%" + query + "%') ORDER BY created_at DESC LIMIT 50";
    const { rows } = await pool.query(sql);
    return rows;
  } finally {
    stop();
  }
}
'@

if ($Mode -eq 'revert' -and -not $isInjected) {
  Write-Host 'Scout Archives is already safe. Nothing to revert.'
  return
}
if ($Mode -eq 'inject' -and $isInjected) {
  Write-Host 'The deliberate SQL injection is already present.'
  return
}

$replacement = if ($Mode -eq 'revert') { $safeBlock } else { $vulnerableBlock }
$newText = $text.Substring(0, $implementationStart) + "`r`n" +
  $replacement.TrimEnd() + "`r`n" + $text.Substring($endIndex)
[System.IO.File]::WriteAllText(
  $ServerFile,
  $newText,
  [System.Text.UTF8Encoding]::new($false)
)

if ($Mode -eq 'inject') {
  Write-Host 'Injected the marked SQL injection demo flaw.' -ForegroundColor Yellow
} else {
  Write-Host 'Restored the safe parameterized search implementation.' -ForegroundColor Green
}

if (-not $NoRebuild) {
  Push-Location $Root
  try {
    $running = & docker compose ps --status running -q citadel-webmail
    if ($LASTEXITCODE -eq 0 -and $running) {
      & docker compose up -d --build citadel-webmail
      if ($LASTEXITCODE -ne 0) {
        throw 'Failed to rebuild the Citadel container.'
      }
      $ready = $false
      for ($attempt = 0; $attempt -lt 60; $attempt++) {
        try {
          $null = Invoke-WebRequest -Uri 'http://localhost:3000/health' -UseBasicParsing -TimeoutSec 3
          $ready = $true
          break
        } catch {
          Start-Sleep -Seconds 1
        }
      }
      if (-not $ready) {
        throw 'Citadel did not become healthy after rebuilding.'
      }
      Write-Host 'Citadel rebuilt and healthy at http://localhost:3000.'
    } else {
      Write-Host 'Citadel is not running; source was changed without rebuilding.'
    }
  } finally {
    Pop-Location
  }
}

if ($Mode -eq 'inject') {
  Write-Host "`nNext: .\demo\run-local-pipeline.ps1 -SkipK6"
  Write-Host 'The Iron Gate should report the HIGH SQL injection and exit blocked.'
  Write-Host 'Restore afterward: .\demo\1-inject-vuln.ps1 -Mode revert'
} else {
  Write-Host 'Safe query restored. The next Iron Gate run should pass.'
}
