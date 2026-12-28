#requires -Version 7.4
# Only synthetic state and in-process callbacks. No service, process or task operations.
param([Parameter(Mandatory)][string]$Module,[Parameter(Mandatory)][string]$NewDirectory)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Resolve-FixedPath([string]$Value){
    if(!$IsWindows -or $Value -notmatch '^[a-z]:[\\/]' -or $Value.Substring(2) -match '[:*?]'){throw 'local fixed drive required'}
    $path=[IO.Path]::GetFullPath($Value)
    if([IO.DriveInfo]::new($path.Substring(0,3)).DriveType -ne 'Fixed'){throw 'fixed drive required'}
    for($p=$path;$p;$p=[IO.Path]::GetDirectoryName($p)){
        if((Test-Path -LiteralPath $p) -and ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint)){throw 'linked path'}
    }
    $path
}
$dir=Resolve-FixedPath $NewDirectory
$path=Resolve-FixedPath $Module
if((Test-Path -LiteralPath $dir) -or !(Test-Path -LiteralPath $path -PathType Leaf)){throw 'expected module and fresh directory'}
[void](New-Item -Path $dir -ItemType Directory)
Import-Module -Name $path -Force
$rows=[Collections.Generic.List[object]]::new()
function Assert-Case([string]$Name,[bool]$Pass,[string]$Actual){
    $rows.Add([pscustomobject]@{name=$Name;passed=$Pass;actual=$Actual})
    if(!$Pass){throw "failed $Name ($Actual)"}
}
function Read-Intent {
    [IO.File]::ReadAllText("$base\r\intent.json") | ConvertFrom-Json -AsHashtable
}
function Get-PairStamp {
    (Get-FileHash -LiteralPath "$base\r\intent.json").Hash + (Get-FileHash -LiteralPath "$base\w\intent.sha256").Hash
}
function Test-RecoveryCase([string]$Name){
    $base=Join-Path $dir $Name
    $f=@{Identity='test-owner';LoginId='session-a';NewLogin=$true;Trusted=$true;PathsOk=$true;SingleWriter=$true
         AllGated=$true;MainAllowed=$true;PoolAllowed=$true;High='Limited';Login='Limited';Supervisor='Limited'
         Startup='Shared';Flight='Idle';Main='Missing';MainLock='Free';MainId='';Pool='Missing';PoolLock='Free';PoolId=''}
    $b=@{fail='';age=0;events=[Collections.Generic.List[string]]::new();mutate='';reads=0}
    $params=@{
        Root="$base\r";WitnessDirectory="$base\w";AllowMainRepair=$true
        ReadState={
            $b.reads++
            $snap=$f.Clone()
            $snap.AsOfMs=[Environment]::TickCount64-$b.age
            if($b.reads -eq 2 -and $b.mutate){$snap.LoginId=$b.mutate}
            $snap
        }
        Apply={
            param($operation,$role,$id,$ctx)
            $event="$operation/$role"
            $b.events.Add($event)
            if($b.fail -ceq $event){return $false}
            if($operation -eq 'Stop'){
                $f[$role]='Missing';$f[$role+'Id']='';$f[$role+'Lock']='Free'
            }else{
                $f[$role]='Ready';$f[$role+'Id']='new-'+$ctx.Serial;$f[$role+'Lock']='Held'
            }
            $true
        }
        Verify={param($phase)
            ($phase -eq 'Running' -and $f.Main -eq 'Ready' -and $f.Pool -eq 'Ready') -or
            ($phase -eq 'Paused' -and $f.Main -eq 'Missing' -and $f.Pool -eq 'Missing')
        }
    }
    $trigger=@{Action='Trigger';Origin='Supervisor';ReconcileStart=$true}
    if($Name -in 'paused','stop-pending','repair'){
        $f.Main=if($Name -eq 'repair'){'Partial'}else{'Ready'}
        $f.MainLock='Held';$f.MainId='first-main'
        $f.Pool='Ready';$f.PoolLock='Held';$f.PoolId='first-pool'
    }
    if($Name -in 'late','rescue','shared'){$f.NewLogin=$false}
    $init=Invoke-LocalLifecycle @params -Action Initialize
    if($init.Reason -ne 'inventory_only'){throw "setup $Name $($init.Reason)"}
    $want=$null
    $manual=$true
    if($Name -in 'paused','stop-pending'){
        if($Name -eq 'stop-pending'){$b.fail='Stop/Pool'}
        $p=Invoke-LocalLifecycle @params -Action Pause
        Assert-Case "$Name/pause" (($Name -eq 'paused' -and $p.State -ceq 'Paused') -or
            ($Name -eq 'stop-pending' -and (Read-Intent).Pending -ceq 'Stop/Pool')) $p.Reason
    }elseif($Name -in 'late','rescue','shared'){
        if($Name -eq 'late'){$manual=$false}
        if($Name -eq 'rescue'){$want='Start/Main,Start/Pool'}
        if($Name -eq 'shared'){$trigger.Origin='Shared'}
    }else{
        $b.fail=switch($Name){'pool'{'Start/Pool'} 'repair'{'Repair/Main'} default{'Start/Main'}}
        if($Name -eq 'legacy'){$trigger.Remove('ReconcileStart')}
        $failed=Invoke-LocalLifecycle @params @trigger
        $rec=Read-Intent
        Assert-Case "$Name/pending" ($failed.State -ceq 'Blocked' -and $failed.Reason -ceq 'unconfirmed_action' -and
            $rec.Pending -ceq $b.fail -and $b.events[-1] -ceq $b.fail) $failed.Reason
        if($Name -ne 'legacy'){
            Assert-Case "$Name/login-tag" ($rec.PendingLogin -cmatch '^[0-9A-F]{64}$') 'session binding'
        }
        $trigger.ReconcileStart=$true
        switch($Name){
            'main' {$manual=$false;$f.Main='Ready';$f.MainLock='Held';$f.MainId='survivor';$want='Start/Pool'}
            'pool' {$manual=$false;$f.Pool='Ready';$f.PoolLock='Held';$f.PoolId='survivor';$want=''}
            'repair' {$manual=$false;$f.Main='Ready';$f.MainId='repaired';$want=''}
            'same' {$manual=$false}
            'default' {$manual=$false;$trigger.Remove('ReconcileStart')}
            'next' {$manual=$false;$f.LoginId='session-b';$want='Start/Main,Start/Pool'}
            'legacy' {$f.NewLogin=$false;$want='Start/Main,Start/Pool'}
            'explicit' {$f.NewLogin=$false;$want='Start/Main,Start/Pool'}
            'drift' {$b.mutate='session-c'}
            'broken' {$f.Main='Broken';$f.MainLock='Held';$f.MainId='broken'}
            'unknown' {$f.Pool='Unknown'}
            'flight' {$f.Flight='Pending'}
            'owner' {$f.Identity='other-owner'}
            'single' {$f.SingleWriter=$false}
            'ungated' {$f.AllGated=$false}
            'untrusted' {$f.Trusted=$false}
            'paths' {$f.PathsOk=$false}
            'stale' {$b.age=5000}
            'denied' {$f.PoolAllowed=$false}
            'disabled' {$f.Login='Disabled'}
            'corrupt' {[IO.File]::WriteAllText("$base\w\intent.sha256",('0'*64))}
            'truncated' {[IO.File]::WriteAllText("$base\w\intent.sha256",'')}
        }
    }
    $b.events.Clear();$b.fail='';$b.reads=0
    $before=Get-PairStamp
    $r=Invoke-LocalLifecycle @params @trigger -RecoverMissing:$manual
    $actual=$b.events -join ','
    $detail="$($r.State)/$($r.Reason) [$actual]"
    if($null -eq $want){
        Assert-Case "$Name/denied" ($r.State -cin 'Blocked','Wait' -and !$r.Actions -and !$actual) $detail
        Assert-Case "$Name/retained" ((Get-PairStamp) -ceq $before) 'original state and witness'
        return
    }
    Assert-Case "$Name/effects" ($r.State -ceq 'Running' -and $r.Reason -ceq 'verified' -and
        $actual -ceq $want -and $r.Actions -eq $b.events.Count) $detail
    $done=Read-Intent
    Assert-Case "$Name/confirmed" (!$done.Pending -and $done.Current.Main -and $done.Current.Pool -and
        (Get-FileHash -LiteralPath "$base\r\intent.json").Hash -ceq [IO.File]::ReadAllText("$base\w\intent.sha256")) 'pair and roles'
    $b.events.Clear()
    $again=Invoke-LocalLifecycle @params @trigger
    Assert-Case "$Name/no-repeat" ($again.State -ceq 'Running' -and !$again.Actions -and !$b.events.Count) $again.Reason
}
try{
    foreach($name in 'main','pool','repair','same','default','next','late','rescue','legacy','explicit',
        'paused','stop-pending','shared','drift','broken','unknown','flight','owner','single','ungated',
        'untrusted','paths','stale','denied','disabled','corrupt','truncated'){
        Test-RecoveryCase $name
    }
}finally{
    $rows|Export-Csv -LiteralPath "$dir\checks.csv" -Encoding utf8
}
"PASS $($rows.Count)"
