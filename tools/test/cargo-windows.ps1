$ErrorActionPreference = 'Stop'

# Test startup files with the original token, including group ownership when elevated.
cargo test --locked --bin msh completion::profile::profile_round_trip_and_conflicts
if ($LASTEXITCODE) { exit $LASTEXITCODE }

# Elevated Windows runners can assign Administrators ownership to new files.
# Set the default owner used by this test process and the children running msh.
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class MshTestToken {
    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool SetTokenInformation(
        SafeAccessTokenHandle token, int informationClass, ref IntPtr owner, int size);
}
"@

$access = [System.Security.Principal.TokenAccessLevels]'Query, AdjustDefault'
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent($access)
try {
    $sid = [byte[]]::new($identity.User.BinaryLength)
    $identity.User.GetBinaryForm($sid, 0)
    $pointer = [Runtime.InteropServices.Marshal]::AllocHGlobal($sid.Length)
    try {
        [Runtime.InteropServices.Marshal]::Copy($sid, 0, $pointer, $sid.Length)
        # TOKEN_OWNER contains one PSID pointer. TokenOwner is information class 4.
        if (-not [MshTestToken]::SetTokenInformation($identity.AccessToken, 4, [ref]$pointer, [IntPtr]::Size)) {
            throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
        }
    } finally {
        [Runtime.InteropServices.Marshal]::FreeHGlobal($pointer)
    }
} finally {
    $identity.Dispose()
}

cargo test --locked --all-targets --no-fail-fast
exit $LASTEXITCODE
