param(
    [Parameter(Mandatory = $true)]
    [string] $Archive,
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^SHA256:[A-Za-z0-9+/]{43}$')]
    [string] $ServerFingerprint
)

$ErrorActionPreference = 'Stop'
$work = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) ('msh-native-' + [guid]::NewGuid())
$null = New-Item -ItemType Directory -Path $work
$oldSshDirectory = $env:MSH_SSH_DIR
$oldStateDirectory = $env:MSH_STATE_DIR

function Invoke-Msh {
    & $mshPath @args
    if ($LASTEXITCODE -ne 0) { throw "msh failed with exit code $LASTEXITCODE" }
}

try {
    Expand-Archive -LiteralPath $Archive -DestinationPath $work
    $mshPath = Join-Path $work 'msh.exe'
    $env:MSH_SSH_DIR = Join-Path $work 'ssh профиль'
    $env:MSH_STATE_DIR = Join-Path $env:MSH_SSH_DIR 'msh'
    $null = New-Item -ItemType Directory -Path $env:MSH_SSH_DIR
    $sshConfig = Join-Path $env:MSH_SSH_DIR 'config'
    $knownHostsPath = (Join-Path $env:MSH_SSH_DIR 'known_hosts').Replace('\', '/')
    [System.IO.File]::WriteAllText(
        $sshConfig,
        "Host *`n    UserKnownHostsFile `"$knownHostsPath`"`n    StrictHostKeyChecking yes`n    HashKnownHosts yes`n    IdentityAgent none`n    IdentitiesOnly yes`n"
    )

    $fixtureId = Invoke-Msh k add --no-passphrase
    $testKey = Join-Path $env:MSH_STATE_DIR "keys/$fixtureId/id_ed25519"
    $oldKey = (Join-Path $env:MSH_SSH_DIR 'existing key').Replace('\', '/')
    Copy-Item -LiteralPath $testKey -Destination $oldKey
    [System.IO.File]::AppendAllText($sshConfig, "Host manual-fixture`n    HostName 127.0.0.1`n    IdentityFile `"$oldKey`"`n")
    $userConfigBytes = [Convert]::ToBase64String([IO.File]::ReadAllBytes($sshConfig))
    $manualBefore = & ssh -G -T -F $sshConfig manual-fixture
    if ($LASTEXITCODE -ne 0) { throw 'Existing alias configuration could not be loaded' }

    Invoke-Msh --non-interactive h add native 127.0.0.1 fixture 32222 --no-passphrase
    Invoke-Msh h trust native --fingerprint $ServerFingerprint --yes
    $stored = Get-Content -LiteralPath $knownHostsPath
    if ($stored -notmatch '^\|1\|' -or $stored -match '\[127\.0\.0\.1\]:32222') {
        throw 'known_hosts did not retain host hashing'
    }
    if (-not (Invoke-Msh h show native | Select-String -SimpleMatch $ServerFingerprint)) {
        throw 'host show did not find the hashed fingerprint'
    }
    Write-Host 'When asked for the disposable account password, enter msh-native-fixture.'
    Invoke-Msh k install native
    $nativeId = ((Invoke-Msh k show native | Select-String '^ID: ').Line -split ' ')[1]
    Invoke-Msh h test native --key $nativeId
    Invoke-Msh config enable
    $manualAfter = & ssh -G -T -F $sshConfig manual-fixture
    if ($LASTEXITCODE -ne 0 -or (Compare-Object $manualBefore $manualAfter)) {
        throw 'Integration changed the existing alias configuration'
    }
    $account = & ssh -F $sshConfig -T native id -un
    if ($LASTEXITCODE -ne 0 -or $account -ne 'fixture') {
        throw 'The generated OpenSSH alias did not connect to fixture'
    }
    Push-Location -LiteralPath $work
    try {
        [System.IO.File]::WriteAllText((Join-Path $work 'upload.txt'), 'msh-native-transfer')
        & scp -F $sshConfig upload.txt native:upload.txt
        if ($LASTEXITCODE -ne 0) { throw 'SCP through the generated alias failed' }
        [System.IO.File]::WriteAllText((Join-Path $work 'sftp.batch'), "get upload.txt download.txt`n")
        & sftp -F $sshConfig -b sftp.batch native
        if ($LASTEXITCODE -ne 0 -or
            [System.IO.File]::ReadAllText((Join-Path $work 'download.txt')) -ne 'msh-native-transfer') {
            throw 'SFTP through the generated alias did not retrieve the test file'
        }
    }
    finally {
        Pop-Location
    }
    Invoke-Msh config disable
    if ([Convert]::ToBase64String([IO.File]::ReadAllBytes($sshConfig)) -ne $userConfigBytes) {
        throw 'Integration did not restore the original user config'
    }
    Invoke-Msh h test native --key $nativeId

    $privateKey = Join-Path $env:MSH_STATE_DIR "keys/$nativeId/id_ed25519"
    & icacls.exe $privateKey
    if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the generated key ACL' }
    Write-Host 'Check that the test key ACL permits only the owner and any permitted system identities.'

    $generatedConfig = Join-Path $env:MSH_STATE_DIR 'config'
    & icacls.exe $generatedConfig /grant '*S-1-5-32-545:(W)' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not create an unsafe ACL on the disposable config' }
    try {
        & $mshPath h ls
        if ($LASTEXITCODE -eq 0) { throw 'msh accepted a config writable by other users' }
    }
    finally {
        & icacls.exe $generatedConfig /remove:g '*S-1-5-32-545' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Could not restore the disposable config ACL' }
    }
    Invoke-Msh h ls

    $junction = Join-Path $work 'redirected profile'
    $statePath = $env:MSH_STATE_DIR
    $null = New-Item -ItemType Junction -Path $junction -Target $env:MSH_SSH_DIR
    try {
        $env:MSH_STATE_DIR = Join-Path $junction 'msh'
        & $mshPath h ls
        if ($LASTEXITCODE -eq 0) { throw 'msh accepted a redirected parent directory' }
    }
    finally {
        $env:MSH_STATE_DIR = $statePath
        [IO.Directory]::Delete($junction)
    }

    Write-Host 'In the remote shell, run the following, then exit:'
    Write-Host 'printf "msh-native-clipboard" | msh-copy; msh-paste'
    Write-Host 'Accept the installation prompt. The copy should succeed and the paste should be refused.'
    Invoke-Msh connect native
    if ((Get-Clipboard -Raw) -ne 'msh-native-clipboard') { throw 'Clipboard text did not survive the SSH session' }

    Write-Host 'In the trusted shell, run msh-paste. Verify that it prints msh-native-clipboard, then exit.'
    Invoke-Msh connect fixture@native --trust
    Invoke-Msh h remote remove native --yes
    Write-Host "Native checks complete. Temporary test profile: $work"
}
finally {
    $env:MSH_SSH_DIR = $oldSshDirectory
    $env:MSH_STATE_DIR = $oldStateDirectory
}
