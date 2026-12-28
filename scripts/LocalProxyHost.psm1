#requires -Version 7.4
# Trusted caller owns process acquisition, routes and the actual service actions.
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'LocalLifecycle.psm1') -Scope Local -ErrorAction Stop

function Assert-HostKeys($Row,[string[]]$Names) {
    if(($Row -isnot [hashtable] -and $Row -isnot [Collections.Specialized.OrderedDictionary]) -or
       $Row.psbase.Count -ne $Names.Count){throw 'invalid_frame'}
    foreach($key in $Row.psbase.Keys){
        if($key -isnot [string] -or [array]::IndexOf($Names,$key) -lt 0){throw 'invalid_frame'}
    }
}

function Get-HostFrame($Box) {
    # Don't return an earlier green reading when the latest capture failed.
    $Box.Last=$null
    $Box.Why='capture_failed'
    $x=& $Box.Capture
    $Box.Why='invalid_frame'
    Assert-HostKeys $x Context,Main,Pool,Proxy,Pac,Forward
    $ctx=$x.Context
    $flags='NewLogin','Trusted','PathsOk','SingleWriter','AllGated','MainAllowed','PoolAllowed'
    Assert-HostKeys $ctx ($flags+@('AsOfMs','Identity','LoginId','High','Startup','Login','Supervisor','Flight'))
    $e=@{}
    foreach($key in $ctx.psbase.Keys){
        $value=$ctx[$key]
        if($key -cin $flags){if($value -isnot [bool]){throw 'invalid_frame'}}
        elseif($key -cne 'AsOfMs' -and ($value -isnot [string] -or !$value -or $value.Length -gt 256 -or
            $value -match '\p{C}' -or $value.Trim() -cne $value)){throw 'invalid_frame'}
        $e[$key]=$value
    }
    $now=[Environment]::TickCount64
    if(($e.AsOfMs -isnot [int] -and $e.AsOfMs -isnot [long]) -or $e.AsOfMs -lt 0 -or
        $e.AsOfMs -gt $now -or $now-$e.AsOfMs -ge 5000){$Box.Why='stale';throw 'stale'}
    if(!$e.Trusted -or !$e.PathsOk -or $e.Identity -in 'Unknown','None','?','Missing' -or
        $e.LoginId -in 'Unknown','None','?','Missing'){$Box.Why='untrusted';throw 'untrusted'}
    $state=@{}
    $ids=@{}
    foreach($name in 'Proxy','Pac','Forward'){
        $d=$x[$name]
        Assert-HostKeys $d Service,Id,Reply
        if($d.Service -isnot [string] -or $d.Service -cnotin 'Owned','Absent','Present','Unknown' -or
           $d.Reply -isnot [string] -or $d.Reply -cnotin 'Ok','Failed','Unknown','None' -or
           $d.Id -isnot [string] -or $d.Id.Length -gt 256 -or $d.Id -match '\p{C}' -or $d.Id.Trim() -cne $d.Id -or
           $d.Id -in 'Unknown','None','?','Missing' -or ($d.Service -ceq 'Owned') -ne [bool]$d.Id){throw 'invalid_frame'}
        $ids[$name]=$d.Id
        $state[$name]='Unknown'
        if($d.Service -ceq 'Absent' -and $d.Reply -ceq 'None'){$state[$name]='Missing'}
        if($d.Service -ceq 'Owned'){
            if($d.Reply -ceq 'Ok'){$state[$name]='Ready'}
            elseif($d.Reply -ceq 'Failed'){$state[$name]='Broken'}
        }
    }
    if($ids.Forward -and $ids.Forward -cin $ids.Proxy,$ids.Pac){$Box.Why='overlapping_instances';throw 'overlapping_instances'}
    $clear=$true
    foreach($role in 'Main','Pool'){
        $g=$x[$role]
        Assert-HostKeys $g Guard,Lock
        if($g.Guard -isnot [string] -or $g.Guard -cnotin 'Owned','Absent','Unknown' -or
           $g.Lock -isnot [string] -or $g.Lock -cnotin 'Owned','Free','Unknown'){throw 'invalid_frame'}
        $state[$role+'Guard']=$g.Guard
        if($g.Guard -cne 'Absent' -or $g.Lock -cne 'Free'){$clear=$false}
    }
    # No fictitious guard. The lifecycle lock below describes the role's
    # occupied service slots. The separate legacy-owner checks above veto writes.
    $state.Main=if($state.Proxy -ceq $state.Pac){$state.Proxy}
        elseif('Broken' -cin $state.Proxy,$state.Pac){'Broken'}else{'Unknown'}
    $state.Pool=$state.Forward
    $partial=($state.Proxy -ceq 'Ready' -and $state.Pac -ceq 'Missing') -or
             ($state.Pac -ceq 'Ready' -and $state.Proxy -ceq 'Missing')
    $Box.Last=@{State=$state;Ids=$ids;Clear=$clear;Inputs=$e}
    $Box.Why=''
    if($Box.Inspect){return}
    if(!$clear){$Box.Why='legacy_owner';throw 'legacy_owner'}
    foreach($key in $Box.Retain.Keys){
        if(!$Box.Retain[$key].Equals($ids[$key],[StringComparison]::Ordinal)){
            $Box.Why='survivor_changed';throw 'survivor_changed'
        }
    }
    foreach($role in 'Main','Pool'){
        $e[$role]=$state[$role]
        if($role -ceq 'Main' -and $partial -and $Box.Repair){$e.Main='Partial'}
        $held=$e[$role] -cin 'Ready','Partial'
        $e[$role+'Lock']=if($held){'Held'}else{'Free'}
        $e[$role+'Id']=''
        if($held){
            $tuple=if($role -ceq 'Main'){"M`0$($ids.Proxy)`0$($ids.Pac)"}else{"P`0$($ids.Forward)"}
            $e[$role+'Id']=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($tuple)))
        }
    }
    if($Box.Init -and (!$e.AllGated -or (!$partial -and $e.Main -notin 'Missing','Ready') -or $e.Pool -notin 'Missing','Ready')){
        $Box.Why='baseline_unverified';throw 'baseline_unverified'
    }
    if($Box.First){
        $Box.First=$false
        $Box.CanMain=if($e.Main -ceq 'Partial'){$true}else{[bool]$Box.Ops[$Box.Verb+'Main']}
    }
    # Fail before any reservation if a required capability was not supplied.
    $e.MainAllowed=$e.MainAllowed -and $Box.CanMain
    $e.PoolAllowed=$e.PoolAllowed -and [bool]$Box.Ops[$Box.Verb+'Pool']
    $e
}

function Invoke-LocalProxyHost {
    [CmdletBinding(PositionalBinding=$false)]
    param(
        [Parameter(Mandatory)][ValidateSet('Inspect','Initialize','Status','Trigger','Pause','Resume','CancelPause')][string]$Action,
        [Parameter(Mandatory)][scriptblock]$Capture,
        [string]$Root,[string]$WitnessDirectory,
        [ValidateSet('Manual','Shared','Supervisor')][string]$Origin='Manual',[string]$RequestId='',
        [scriptblock]$StartMain,[scriptblock]$StartPool,[scriptblock]$StopMain,[scriptblock]$StopPool,[scriptblock]$RepairMain,
        [switch]$ReconcileStart,[switch]$RecoverMissing
    )
    $ErrorActionPreference='Stop'
    $box=@{Capture=$Capture;Read=${function:Get-HostFrame};Last=$null;Why='';Retain=@{};First=$true
        Ops=@{StartMain=$StartMain;StartPool=$StartPool;StopMain=$StopMain;StopPool=$StopPool;RepairMain=$RepairMain}
        Verb=$(if($Action -eq 'Pause'){'Stop'}else{'Start'})
        Repair=($Action -eq 'Trigger' -and [bool]$RepairMain);Init=($Action -eq 'Initialize');Inspect=($Action -eq 'Inspect')}
    $answer=[pscustomobject]@{State='Blocked';Reason='missing_directories';Phase='Unknown';RequestId='';Suppress=$true;Actions=0}
    if($box.Inspect){
        try{
            Get-HostFrame $box
            $answer.State='Inspect'
            $answer.Reason=if($box.Last.Clear){'observation_only'}else{'legacy_owner'}
        }catch{$answer.Reason=$box.Why}
    }elseif($Root -and $WitnessDirectory){
        $read={& $box.Read $box}.GetNewClosure()
        $apply={
            param($operation,$role,$expectedId,$context)
            $do=$box.Ops[$operation+$role]
            if(!$do){throw 'missing_delegate'}
            $ids=$box.Last.Ids
            $instances=if($role -ceq 'Main'){@{Proxy=$ids.Proxy;Pac=$ids.Pac}}else{@{Forward=$ids.Forward}}
            $missing=''
            if($operation -ceq 'Repair'){
                $missing=if($ids.Proxy){'Pac'}else{'Proxy'}
                $keep=if($ids.Proxy){'Proxy'}else{'Pac'}
                $box.Retain[$keep]=$ids[$keep]
            }
            $context | Add-Member -NotePropertyMembers @{Instances=$instances;Missing=$missing}
            & $do $expectedId $context
        }.GetNewClosure()
        $verify={
            param($phase)
            $previous=$box.Last.Inputs
            $fresh=& $box.Read $box
            foreach($field in $previous.Keys){
                if($field -cne 'AsOfMs' -and $fresh[$field] -cne $previous[$field]){return $false}
            }
            $fresh.Flight -ceq 'Idle' -and $fresh.AllGated -and $fresh.SingleWriter -and
                ($phase -ceq 'Running' -or ($fresh.Main -ceq 'Missing' -and $fresh.Pool -ceq 'Missing'))
        }.GetNewClosure()
        $options=@{Root=$Root;WitnessDirectory=$WitnessDirectory;Action=$Action;Origin=$Origin;RequestId=$RequestId
            ReadState=$read;Apply=$apply;Verify=$verify;AllowMainRepair=$box.Repair
            ReconcileStart=$ReconcileStart;RecoverMissing=$RecoverMissing}
        $answer=Invoke-LocalLifecycle @options
        if($answer.Reason -ceq 'evidence_failed' -and $box.Why){$answer.Reason=$box.Why}
    }
    foreach($key in 'Main','Pool','Proxy','Pac','Forward','MainGuard','PoolGuard'){
        $label=if($box.Last){$box.Last.State[$key]}else{'Unknown'}
        $answer | Add-Member -NotePropertyName $key -NotePropertyValue $label
    }
    $answer
}

Export-ModuleMember -Function Invoke-LocalProxyHost
