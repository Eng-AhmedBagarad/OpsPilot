[CmdletBinding()]
param(
  [switch]$ApplyCutover,
  [switch]$Rollback,
  [string]$BackupFile
)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
Set-Location $root
$envFile=Join-Path $root '.env'
$composeFile=Join-Path $root 'docker-compose.yaml'
$backupDir=Join-Path $root 'database\backups'
$stamp=Get-Date -Format 'yyyyMMdd-HHmmss'
$composeArgs=@('compose','--project-directory',$root,'--env-file',$envFile,'-f',$composeFile)

function Invoke-Docker([string[]]$Arguments) {
  & docker @Arguments
  if($LASTEXITCODE -ne 0){throw "Docker command failed (exit $LASTEXITCODE)."}
}
function Read-DotEnv([string]$Path) {
  $map=@{}
  foreach($line in Get-Content -LiteralPath $Path){if($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$'){$map[$Matches[1]]=$Matches[2].Trim('"').Trim("'")}}
  return $map
}
function Test-Healthy([string]$Uri,[int]$Attempts=30) {
  for($i=0;$i -lt $Attempts;$i++){try{$r=Invoke-RestMethod -Uri $Uri -TimeoutSec 3;if($r.status -eq 'healthy' -or $r.database -eq 'ready'){return $true}}catch{};Start-Sleep -Seconds 2}
  return $false
}

if($Rollback){
  if(-not(Test-Path $envFile)){throw 'Rollback requires the existing protected .env file.'}
  $snapshot=Get-ChildItem -LiteralPath $backupDir -Filter 'docker-compose-precutover-*.yaml' -File | Sort-Object LastWriteTime -Descending | Select-Object -First 1
  if(-not $snapshot){throw 'No pre-cutover Compose snapshot is available.'}
  $rollbackArgs=@('compose','--project-directory',$root,'--env-file',$envFile,'-f',$snapshot.FullName,'up','-d','--profile','app','--profile','windows')
  Invoke-Docker $rollbackArgs
  if(-not(Test-Healthy 'http://127.0.0.1:3000/health')){throw 'Rollback services did not pass the application health check.'}
  Write-Output 'Previous Compose configuration is restored and the application health check passed.'
  exit 0
}

if(-not(Test-Path -LiteralPath $envFile)){throw 'Required .env is absent; supply operator-owned production credentials locally before cutover.'}
$vars=Read-DotEnv $envFile
$required=@('POSTGRES_DB','POSTGRES_USER','POSTGRES_PASSWORD','OPSPILOT_DB_USER','OPSPILOT_DB_PASSWORD','OPSPILOT_BRIDGE_DB_USER','OPSPILOT_BRIDGE_DB_PASSWORD','OPSPILOT_SESSION_SECRET','OPSPILOT_CREDENTIAL_KEY','OPSPILOT_API_KEY','OPSPILOT_APPROVER_KEY')
foreach($key in $required){if(-not $vars.ContainsKey($key) -or [string]::IsNullOrWhiteSpace($vars[$key]) -or $vars[$key] -match 'REPLACE_|CHANGE_ME|^example$'){throw "Required production setting $key is missing or still a placeholder."}}
if($vars.OPSPILOT_SESSION_SECRET.Length -lt 32 -or $vars.OPSPILOT_API_KEY.Length -lt 32 -or $vars.OPSPILOT_APPROVER_KEY.Length -lt 32){throw 'A required application secret does not meet the minimum length.'}
if($vars.OPSPILOT_API_KEY -eq $vars.OPSPILOT_APPROVER_KEY){throw 'Bridge API and approver keys must be distinct.'}
if(-not $BackupFile){$candidate=Get-ChildItem -LiteralPath $backupDir -Filter '*.dump' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1;if($candidate){$BackupFile=$candidate.FullName}}
if(-not $BackupFile -or -not(Test-Path -LiteralPath $BackupFile)){throw 'A verified PostgreSQL custom-format backup is required before cutover.'}
$resolvedBackup=(Resolve-Path -LiteralPath $BackupFile).Path
if(-not $resolvedBackup.StartsWith((Resolve-Path $backupDir).Path,[StringComparison]::OrdinalIgnoreCase)){throw 'The backup must reside in the protected project backups directory.'}
$backupName=Split-Path -Leaf $resolvedBackup
$pgImage=(& docker compose --env-file $envFile -f $composeFile config --images | Where-Object {$_ -match '^postgres@sha256:'} | Select-Object -First 1)
if(-not $pgImage){throw 'The pinned PostgreSQL image could not be resolved for backup validation.'}
$relativeBackup='/' + $backupName
Invoke-Docker @('run','--rm','--volume',"${backupDir}:/backup:ro",$pgImage,'pg_restore','--list',"/backup/$backupName")
Invoke-Docker @('compose','--env-file',$envFile,'-f',$composeFile,'config','--quiet')

# Confirm existing service identities/mounts before a controlled recreation.
$running=& docker ps --format '{{.Names}}'
$known=@($running | Where-Object {$_ -in @('opspilot-postgres','opspilot-n8n','opspilot-app','opspilot-bridge')})
foreach($name in $known){
  $mounts=(& docker inspect --format '{{range .Mounts}}{{println .Source "->" .Destination}}{{end}}' $name)
  if($name -eq 'opspilot-postgres' -and ($mounts -notmatch 'database[\\/]postgres_data\s+->\s+/var/lib/postgresql/data')){throw 'Live PostgreSQL data mount differs from the reviewed persistent volume; cutover is refused.'}
  if($name -eq 'opspilot-n8n' -and ($mounts -notmatch 'n8n[\\/]n8n_data\s+->\s+/home/node/.n8n')){throw 'Live n8n state mount differs from the reviewed persistent volume; cutover is refused.'}
}

if(-not $ApplyCutover){
  Write-Output 'Preflight passed. No services were restarted. Re-run with -ApplyCutover from an elevated operator session to perform the reviewed in-place Compose recreation.'
  exit 0
}

New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
Copy-Item -LiteralPath $composeFile -Destination (Join-Path $backupDir "docker-compose-precutover-$stamp.yaml")
Invoke-Docker ($composeArgs+@('up','-d','--profile','app','--profile','windows'))
if(-not(Test-Healthy 'http://127.0.0.1:3000/health')){throw 'Application health failed after cutover. Restore the saved Compose snapshot with -Rollback.'}
if(-not(Test-Healthy 'http://127.0.0.1:8787/health')){throw 'Bridge health failed after cutover. Restore the saved Compose snapshot with -Rollback.'}
$bindings=(& docker ps --format '{{.Names}} {{.Ports}}' | Where-Object {$_ -match '^opspilot-(postgres|n8n|app|bridge)\s'})
if($bindings -match '0\.0\.0\.0:(5432|5678|3000|8787)'){throw 'A service is still published on a wildcard host interface; restore the saved Compose snapshot and investigate.'}
Write-Output 'OpsPilot cutover passed application and Bridge health checks; persistent data mounts were preserved.'
