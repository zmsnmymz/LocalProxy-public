#requires -Version 7.4
# Three service slots, synthetic callbacks only. No installed state or network.
param([Parameter(Mandatory)][string]$NewDirectory)
$ErrorActionPreference='Stop'
Import-Module "$PSScriptRoot\LocalProxyHost.psm1" -Force
if(!( [IO.Path]::IsPathFullyQualified($NewDirectory)) -or (Test-Path -LiteralPath $NewDirectory)){throw 'expected fresh absolute directory'}
$null=New-Item -ItemType Directory -Path $NewDirectory
function Check($actual,$expected) {
    if($actual -cne $expected){throw "expected $expected, got $actual"}
    $script:count++
}
$count=0
foreach($mode in 'arrived','half','expired','newlogin','guard'){
    $frame=@{Context=@{Identity='fixture';LoginId='login-1';NewLogin=$true;Trusted=$true;PathsOk=$true
        SingleWriter=$true;AllGated=$true;MainAllowed=$true;PoolAllowed=$true;High='Limited'
        Login='Limited';Supervisor='Limited';Startup='Shared';Flight='Idle'}
        Main=@{Guard='Absent';Lock='Free'};Pool=@{Guard='Absent';Lock='Free'}}
    foreach($name in 'Proxy','Pac','Forward'){$frame[$name]=@{Service='Absent';Id='';Reply='None'}}
    $calls=[Collections.Generic.List[string]]::new()
    $conf=@{Root="$NewDirectory\$mode\state";WitnessDirectory="$NewDirectory\$mode\witness"
        Capture={$frame.Context.AsOfMs=[Environment]::TickCount64;$frame}
        StartMain={param($expected,$ctx)
            $calls.Add('Main')
            if($calls.Count -gt 1 -or $mode -in 'arrived','guard','half'){$frame.Proxy=@{Service='Owned';Id='proxy-1';Reply='Ok'}}
            if($calls.Count -gt 1 -or $mode -in 'arrived','guard'){$frame.Pac=@{Service='Owned';Id='pac-1';Reply='Ok'}}
            return $calls.Count -gt 1}
        RepairMain={param($expected,$ctx)
            if($ctx.Missing -cne 'Pac' -or $ctx.Instances.Proxy -cne 'proxy-1'){throw 'wrong repair'}
            $calls.Add('Repair');$frame.Pac=@{Service='Owned';Id='pac-2';Reply='Ok'};$true}
        StartPool={param($expected,$ctx)
            $calls.Add('Pool');$frame.Forward=@{Service='Owned';Id='forward-1';Reply='Ok'};$true}}
    Check (Invoke-LocalProxyHost @conf -Action Initialize).Reason 'inventory_only'
    $conf.Action='Trigger';$conf.Origin='Shared';$conf.ReconcileStart=$true
    Check (Invoke-LocalProxyHost @conf).Reason 'unconfirmed_action'
    $conf.Origin='Supervisor'
    if($mode -eq 'guard'){
        $frame.Main.Guard='Owned'
        Check (Invoke-LocalProxyHost @conf).Reason 'legacy_owner'
        Check $calls.Count 1
        $frame.Main.Guard='Absent'
    }
    if($mode -in 'expired','half','newlogin'){
        $file="$($conf.Root)\intent.json"
        $pin=(Get-FileHash -LiteralPath $file).Hash
        1..47 | ForEach-Object {Check (Invoke-LocalProxyHost @conf).Reason 'unconfirmed_action'}
        Check $calls.Count 1
        Check (Get-FileHash -LiteralPath $file).Hash $pin
        if($mode -eq 'newlogin'){$frame.Context.LoginId='login-2'}
        else{$frame.Context.NewLogin=$false;$conf.RecoverMissing=$true}
    }
    $r=Invoke-LocalProxyHost @conf
    Check $r.Reason 'verified'
    Check "$($r.Proxy)/$($r.Pac)/$($r.Forward)" 'Ready/Ready/Ready'
    $expected=if($mode -eq 'half'){'Main,Repair,Pool'}elseif($mode -in 'expired','newlogin'){'Main,Main,Pool'}else{'Main,Pool'}
    Check ($calls -join ',') $expected
    Check (Invoke-LocalProxyHost @conf).Actions 0
    Check ($calls -join ',') $expected
}
"PASS $count | host recovery"
