# Read-only host telemetry API for OpsPilot. Run elevated only if local policy requires it.
# Supply an API key through the OPSPILOT_API_KEY process environment variable.
[CmdletBinding()]
param([int]$Port = 8080, [ValidateSet('https','http')][string]$Scheme = 'https')

$ErrorActionPreference = 'Stop'
$apiKey = [Environment]::GetEnvironmentVariable('OPSPILOT_API_KEY', 'Process')
if ([string]::IsNullOrWhiteSpace($apiKey)) { throw 'OPSPILOT_API_KEY must be configured.' }

function Send-Json($Context, [int]$Status, $Object) {
  $bytes = [Text.Encoding]::UTF8.GetBytes(($Object | ConvertTo-Json -Depth 5 -Compress))
  $Context.Response.StatusCode = $Status
  $Context.Response.ContentType = 'application/json; charset=utf-8'
  $Context.Response.Headers['Cache-Control'] = 'no-store'
  $Context.Response.ContentLength64 = $bytes.Length
  $Context.Response.OutputStream.Write($bytes, 0, $bytes.Length)
  $Context.Response.Close()
}

$listener = [Net.HttpListener]::new()
$listener.Prefixes.Add("${Scheme}://+:$Port/")
$listener.Start()
Write-Host "OpsPilot read-only Windows Health API listening on port $Port"
while ($listener.IsListening) {
  $context = $listener.GetContext()
  try {
    if ($context.Request.HttpMethod -ne 'GET') { Send-Json $context 405 @{ error = 'Method not allowed' }; continue }
    $supplied = [Text.Encoding]::UTF8.GetBytes([string]$context.Request.Headers['X-OpsPilot-Key'])
    $expected = [Text.Encoding]::UTF8.GetBytes($apiKey)
    $authorized = $supplied.Length -eq $expected.Length -and [Security.Cryptography.CryptographicOperations]::FixedTimeEquals($supplied, $expected)
    if (-not $authorized) { Send-Json $context 401 @{ error = 'Unauthorized' }; continue }
    $path = $context.Request.Url.AbsolutePath
    if ($path -eq '/health') {
      $os = Get-CimInstance Win32_OperatingSystem
      $computer = Get-CimInstance Win32_ComputerSystem
      $logicalDisks = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
        [ordered]@{ drive = $_.DeviceID; sizeBytes = [int64]$_.Size; freeBytes = [int64]$_.FreeSpace; freePercent = if ($_.Size) { [math]::Round(100 * $_.FreeSpace / $_.Size, 2) } else { $null } }
      })
      Send-Json $context 200 ([ordered]@{ host = $env:COMPUTERNAME; retrievedAt = [DateTime]::UtcNow.ToString('o'); os = $os.Caption; lastBoot = $os.LastBootUpTime; memoryTotalBytes = [int64]$computer.TotalPhysicalMemory; disks = $logicalDisks })
    } elseif ($path -match '^/service/([A-Za-z0-9_.-]{1,128})$') {
      $s = Get-Service -Name $Matches[1] -ErrorAction Stop
      Send-Json $context 200 ([ordered]@{ name = $s.Name; displayName = $s.DisplayName; status = $s.Status.ToString(); startType = $s.StartType.ToString() })
    } elseif ($path -match '^/disk/([A-Za-z])$') {
      $d = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($Matches[1].ToUpper()):'" -ErrorAction Stop
      Send-Json $context 200 ([ordered]@{ drive = $d.DeviceID; sizeBytes = [int64]$d.Size; freeBytes = [int64]$d.FreeSpace; freePercent = if ($d.Size) { [math]::Round(100 * $d.FreeSpace / $d.Size, 2) } else { $null } })
    } elseif ($path -match '^/events/(System|Application)$') {
      $limit = 10
      if ($context.Request.QueryString['limit'] -match '^\d{1,2}$') { $limit = [math]::Min(25, [math]::Max(1, [int]$context.Request.QueryString['limit'])) }
      $events = @(Get-WinEvent -LogName $Matches[1] -MaxEvents $limit -ErrorAction SilentlyContinue | ForEach-Object { [ordered]@{ time = $_.TimeCreated.ToUniversalTime().ToString('o'); id = $_.Id; level = $_.LevelDisplayName; provider = $_.ProviderName; message = $_.Message } })
      Send-Json $context 200 ([ordered]@{ log = $Matches[1]; count = $events.Count; events = $events })
    } else { Send-Json $context 404 @{ error = 'Not found' } }
  } catch { Send-Json $context 500 @{ error = 'Diagnostic query failed' } }
}
