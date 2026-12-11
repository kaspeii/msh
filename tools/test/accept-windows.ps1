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
    & tar -xzf $Archive -C $work
    if ($LASTEXITCODE -ne 0) { throw 'Could not extract the release archive' }
    $mshPath = Join-Path $work 'msh-windows-x86_64/msh.exe'
    $env:MSH_SSH_DIR = Join-Path $work 'ssh profile'
    $env:MSH_STATE_DIR = Join-Path $env:MSH_SSH_DIR 'msh'

    Invoke-Msh h add native 127.0.0.1 fixture 32222 --no-passphrase
    Invoke-Msh h trust native --fingerprint $ServerFingerprint --yes
    Write-Host 'When asked for the disposable account password, enter msh-native-fixture.'
    Invoke-Msh k install native
    Invoke-Msh h test native --key native
    $knownHostsPath = (Join-Path $env:MSH_SSH_DIR 'known_hosts').Replace('\', '/')
    [System.IO.File]::WriteAllText(
        (Join-Path $env:MSH_SSH_DIR 'config'),
        "Host *`n    UserKnownHostsFile `"$knownHostsPath`"`n    StrictHostKeyChecking yes`n"
    )
    Invoke-Msh config enable
    $sshConfig = Join-Path $env:MSH_SSH_DIR 'config'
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
    Invoke-Msh h test native --key native

    $privateKey = Join-Path $env:MSH_STATE_DIR 'keys/native/id_ed25519'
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
