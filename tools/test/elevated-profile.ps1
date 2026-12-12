param([guid] $ElevatedProfile = [guid]::Empty)

$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = [Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$msh = (Resolve-Path -LiteralPath "$PSScriptRoot\..\..\target\debug\msh.exe").Path
$base = [Environment]::GetFolderPath('LocalApplicationData')
$id = if ($ElevatedProfile -eq [guid]::Empty) { [guid]::NewGuid() } else { $ElevatedProfile }
$profileDir = Join-Path $base "msh-elevation-$id"
$oldState = $env:MSH_STATE_DIR
$oldSsh = $env:MSH_SSH_DIR
try {
    $env:MSH_SSH_DIR = $profileDir
    $env:MSH_STATE_DIR = Join-Path $profileDir 'msh'
    if ($ElevatedProfile -ne [guid]::Empty) {
        if (!$admin -or !(Test-Path -LiteralPath $profileDir -PathType Container)) {
            throw 'Elevation with the same Windows account is required'
        }
        & $msh --non-interactive h add fixture fixture.example --no-passphrase
        if ($LASTEXITCODE) { throw 'Elevated host creation failed' }
        & $msh config enable
        if ($LASTEXITCODE) { throw 'Elevated integration failed' }
        return
    }
    if ($admin) { throw 'Start the test from a non-elevated terminal' }
    $null = New-Item -ItemType Directory -Path $profileDir
    try {
        $process = Start-Process -FilePath (Get-Process -Id $PID).Path -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList @(
            '-NoProfile', '-File', ('"{0}"' -f $PSCommandPath), '-ElevatedProfile', $id.ToString())
        if ($process.ExitCode) { throw "Elevated setup failed ($($process.ExitCode))" }
        foreach ($item in Get-ChildItem -LiteralPath $profileDir -Recurse -Force) {
            $owner = (Get-Acl -LiteralPath $item.FullName).GetOwner([Security.Principal.SecurityIdentifier])
            if ($owner.Value -ne $identity.User.Value) { throw "Wrong owner on $($item.FullName)" }
        }
        & $msh h show fixture
        if ($LASTEXITCODE) { throw 'Standard user read failed' }
        & $msh config disable
        if ($LASTEXITCODE) { throw 'Standard user write failed' }
        'Elevated creation and standard user access passed'
    } finally {
        if ((Resolve-Path -LiteralPath $profileDir).Path -eq (Join-Path $base "msh-elevation-$id")) {
            Remove-Item -LiteralPath $profileDir -Force -Recurse
        }
    }
} finally {
    $env:MSH_STATE_DIR = $oldState
    $env:MSH_SSH_DIR = $oldSsh
}
