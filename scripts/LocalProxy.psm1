# One explicit application client. Never changes HttpClient.DefaultProxy,
# proxy environment variables, system PAC or other PowerShell cmdlets.
function New-LocalProxyHttpClient {
    [CmdletBinding()]
    param([Security.SecureString] $ApplicationPassword)
    if(!$IsWindows -or [Environment]::Version.Major -lt 10){throw 'Requires Windows and .NET 10 or later'}
    foreach($lib in 'Core','Runtime'){
        $file=(Resolve-Path -LiteralPath "$PSScriptRoot/$lib.dll" -ErrorAction Stop).Path
        $loaded=[Reflection.Assembly]::LoadFrom($file)
        if($loaded.Location -ne $file -or $loaded.GetName().Version.ToString() -ne '1.0.0.0'){
            throw 'Use a fresh PowerShell session and one matching installation'
        }
    }
    $interactive=$null -eq $ApplicationPassword
    if($interactive){
        if([Console]::IsInputRedirected){throw 'Enter the application password in a local interactive terminal'}
        $ApplicationPassword=Read-Host -Prompt '本次应用入口密码' -AsSecureString
    }
    try {
        [DshProxy.Runtime.SessionClient]::Open($ApplicationPassword)
    } finally {
        if($interactive){$ApplicationPassword.Dispose()}
    }
}
Export-ModuleMember -Function New-LocalProxyHttpClient
