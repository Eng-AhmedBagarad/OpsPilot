[CmdletBinding()]
param([switch]$Cleanup)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$envFile = Join-Path $root '.env.e2e2'
$compose = @('compose','--env-file',$envFile,'-f','docker-compose.yaml','-f','docker-compose.e2e.yaml','--profile','app','--profile','windows')

function Invoke-Docker([string[]]$Arguments) {
  & docker @Arguments
  if ($LASTEXITCODE -ne 0) { throw "Docker command failed (exit $LASTEXITCODE)." }
}
function New-Token([int]$Bytes) {
  $buffer = [byte[]]::new($Bytes)
  $generator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try { $generator.GetBytes($buffer) } finally { $generator.Dispose() }
  return ([BitConverter]::ToString($buffer).Replace('-','')).ToLowerInvariant()
}
function Protect-TestEnv([string]$Path) {
  $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
  $acl = [System.Security.AccessControl.FileSecurity]::new()
  $acl.SetAccessRuleProtection($true,$false)
  foreach ($account in @($identity,'NT AUTHORITY\SYSTEM','BUILTIN\Administrators')) {
    $rule = [System.Security.AccessControl.FileSystemAccessRule]::new($account,'FullControl','Allow')
    $acl.AddAccessRule($rule)
  }
  Set-Acl -LiteralPath $Path -AclObject $acl
}
function Read-TestEnv([string]$Path) {
  $map = @{}
  $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
  $reader = [System.IO.StreamReader]::new($stream)
  try {
    while (($line = $reader.ReadLine()) -ne $null) {
      if ($line -match '^([A-Z0-9_]+)=(.*)$') { $map[$Matches[1]] = $Matches[2] }
    }
  } finally {
    $reader.Dispose()
    $stream.Dispose()
  }
  return $map
}
function Assert-IsolatedStack {
  $ids = & docker ps -aq --filter 'label=com.docker.compose.project=opspilot-e2e'
  if ($LASTEXITCODE -ne 0) { throw 'Unable to inspect the isolated Docker project.' }
  if (-not $ids) { return }
  foreach ($id in $ids) {
    $name = (& docker inspect --format '{{.Name}}' $id).Trim().TrimStart('/')
    $labelsJson = & docker inspect --format '{{json .Config.Labels}}' $id
    if ($LASTEXITCODE -ne 0 -or -not $labelsJson) { throw 'Unable to verify E2E container labels; refusing cleanup.' }
    $labels = $labelsJson | ConvertFrom-Json
    $project = $labels.'com.docker.compose.project'
    if ($project -ne 'opspilot-e2e' -or $name -notlike 'opspilot-e2e-*') { throw 'Refusing cleanup because a container does not match the unique E2E project identity.' }
  }
  $volumes = & docker volume ls -q --filter 'label=com.docker.compose.project=opspilot-e2e'
  foreach ($volume in $volumes) { if ($volume -notlike 'opspilot-e2e-*') { throw 'Refusing cleanup because a volume does not match the isolated E2E prefix.' } }
}

if ($Cleanup) {
  Assert-IsolatedStack
  if (Test-Path -LiteralPath $envFile) {
    Invoke-Docker ($compose + @('down','--volumes','--remove-orphans'))
    Remove-Item -LiteralPath $envFile -Force
  } else { Write-Output 'E2E environment file is already absent.' }
  Write-Output 'Verified isolated E2E containers and volumes were removed.'
  exit 0
}

if (-not (Test-Path -LiteralPath $envFile)) {
  $dbUser = 'e2e_' + (New-Token 5)
  $dbPassword = New-Token 24
  $rows = @(
    "POSTGRES_DB=opspilot_e2e",
    "POSTGRES_USER=$dbUser",
    "POSTGRES_PASSWORD=$dbPassword",
    "OPSPILOT_DB_USER=$dbUser",
    "OPSPILOT_DB_PASSWORD=$dbPassword",
    "OPSPILOT_BRIDGE_DB_USER=$dbUser",
    "OPSPILOT_BRIDGE_DB_PASSWORD=$dbPassword",
    "OPSPILOT_SESSION_SECRET=$(New-Token 48)",
    "OPSPILOT_CREDENTIAL_KEY=$(New-Token 32)",
    "OPSPILOT_API_KEY=$(New-Token 32)",
    "OPSPILOT_APPROVER_KEY=$(New-Token 32)",
    "OPSPILOT_N8N_WEBHOOK_SECRET=$(New-Token 32)",
    "OPSPILOT_AUTOMATION_SHARED_SECRET=$(New-Token 32)",
    'OPSPILOT_N8N_WEBHOOK_URL=http://n8n:5678/webhook/opspilot-events',
    'OPSPILOT_APP_HOST_PORT=13000',
    'OPSPILOT_BRIDGE_HOST_PORT=18787',
    'OPSPILOT_N8N_HOST_PORT=15678',
    'N8N_HOST=localhost',
    'N8N_PROTOCOL=http',
    'N8N_WEBHOOK_URL=http://localhost:15678/',
    'N8N_EDITOR_BASE_URL=http://localhost:15678/',
    'N8N_SECURE_COOKIE=false'
  )
  [System.IO.File]::WriteAllLines($envFile,$rows,[System.Text.UTF8Encoding]::new($false))
}
$testEnv = Read-TestEnv $envFile
foreach ($required in @('POSTGRES_DB','POSTGRES_USER','POSTGRES_PASSWORD','OPSPILOT_SESSION_SECRET','OPSPILOT_CREDENTIAL_KEY','OPSPILOT_API_KEY','OPSPILOT_APPROVER_KEY','OPSPILOT_N8N_WEBHOOK_SECRET','OPSPILOT_AUTOMATION_SHARED_SECRET')) {
  if (-not $testEnv.ContainsKey($required) -or [string]::IsNullOrWhiteSpace($testEnv[$required])) { throw "Required E2E setting $required is missing." }
}
if ($testEnv.POSTGRES_DB -ne 'opspilot_e2e' -or $testEnv.POSTGRES_USER -notlike 'e2e_*') { throw 'Refusing to run: E2E database identity is not isolated.' }
foreach ($name in $testEnv.Keys) { [Environment]::SetEnvironmentVariable($name,$testEnv[$name],'Process') }

Invoke-Docker ($compose + @('config','--quiet'))
Invoke-Docker ($compose + @('up','--detach','--build'))

$containerNames=@('opspilot-e2e-postgres','opspilot-e2e-app','opspilot-e2e-bridge','opspilot-e2e-n8n','opspilot-e2e-automation')
$deadline=(Get-Date).AddMinutes(7)
do {
  $ready=$true
  foreach($name in $containerNames){
    $state=(& docker inspect --format '{{.State.Status}}' $name 2>$null).Trim()
    $health=(& docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' $name 2>$null).Trim()
    if($state -in @('exited','dead') -or $health -eq 'unhealthy'){throw "Disposable service $name failed its container health check."}
    if($state -ne 'running' -or $health -ne 'healthy'){$ready=$false}
  }
  if($ready){break}
  Start-Sleep -Seconds 3
}while((Get-Date)-lt $deadline)
if(-not $ready){throw 'All isolated E2E services did not become healthy before timeout.'}
Invoke-Docker ($compose + @('--profile','test','run','--build','--rm','e2e-tests'))
Invoke-Docker ($compose + @('--profile','test','run','--build','--rm','automation-tests'))
New-Item -ItemType Directory -Force -Path (Join-Path $root 'docs/evidence') | Out-Null
Invoke-Docker ($compose + @('--profile','test','run','--build','--rm','browser-tests'))
Write-Output 'Isolated backend, browser, and n8n webhook suites completed. Browser screenshots and reports are in docs/evidence. Use -Cleanup to remove only disposable E2E containers and volumes.'
