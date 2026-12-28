#requires -Version 7.4
# One call from an existing trusted caller. No scheduled tasks, discovery or background work.
Set-StrictMode -Version Latest

function Get-Stamp([string]$Text) {
    if(!$Text){return ''}
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Text)))
}

function Get-LocalFolder([string]$Value) {
    if($Value -notmatch '^[A-Za-z]:[\\/]' -or $Value.Substring(2) -match '[:*?]'){throw 'bad_folder'}
    $path=[IO.Path]::GetFullPath($Value).TrimEnd('\','/')
    if($path.Length -lt 4 -or [IO.DriveInfo]::new($path.Substring(0,3)).DriveType -ne 'Fixed'){throw 'bad_folder'}
    for($p=$path;$p;$p=[IO.Path]::GetDirectoryName($p)){
        if([IO.File]::Exists($p) -or ([IO.Directory]::Exists($p) -and
            ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint))){throw 'unsafe_folder'}
    }
    $path
}


# The lock must still be the same open handle, and both files must be the
# exact pair we last read or successfully wrote. No repair on disagreement.
function Assert-IntentPair {
    if(![object]::ReferenceEquals($lock,$saved.Writer) -or !$lock.CanWrite -or
       $lock.SafeFileHandle.IsClosed -or $lock.SafeFileHandle.IsInvalid){throw 'writer_lost'}
    foreach($p in $base,$witness,$lockPath,$statePath,$headPath){
        if([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint){throw 'linked'}
    }
    if(([IO.FileInfo]::new($statePath)).Length -gt 65536 -or ([IO.FileInfo]::new($headPath)).Length -ne 64 -or
       !$saved.Json.Equals($utf.GetString([IO.File]::ReadAllBytes($statePath)),[StringComparison]::Ordinal) -or
       !(Get-Stamp $saved.Json).Equals($utf.GetString([IO.File]::ReadAllBytes($headPath)),[StringComparison]::Ordinal)){
        throw 'intent_drift'
    }
}

function Save-Intent {
    if($saved.Json){Assert-IntentPair}
    elseif([IO.File]::Exists($statePath) -or [IO.File]::Exists($headPath)){throw 'not_empty'}
    $rec.Serial++
    $json=ConvertTo-Json -InputObject $rec -Depth 5 -Compress
    if($json.Length -gt 65536){throw 'record_limit'}
    # A partial write or a torn pair blocks the next call. Never replay a callback on I/O failure.
    foreach($file in $statePath,$headPath){
        $text=if($file -ceq $statePath){$json}else{Get-Stamp $json}
        $temp="$file.$([guid]::NewGuid().ToString('N')).tmp"
        $stream=[IO.File]::Open($temp,'CreateNew','Write','None')
        try{$stream.Write($utf.GetBytes($text));$stream.Flush($true)}finally{$stream.Dispose()}
        [IO.File]::Move($temp,$file,$true)
        if([IO.File]::ReadAllText($file,$utf) -cne $text){throw 'write_mismatch'}
    }
    $saved.Json=$json
    Assert-IntentPair
}

function Read-Evidence {
    try{$e=& $ReadState}catch{throw 'evidence_failed'}
    if($e -isnot [hashtable] -and $e -isnot [Collections.Specialized.OrderedDictionary]){throw 'bad_evidence'}
    $flags='NewLogin','Trusted','PathsOk','SingleWriter','AllGated','MainAllowed','PoolAllowed'
    $names='Identity','LoginId','High','Login','Supervisor','Startup','Flight','Main','MainLock','MainId','Pool','PoolLock','PoolId'
    $keys=@($e.psbase.Keys)
    if($keys.Count -ne 21 -or $keys -cnotcontains 'AsOfMs'){throw 'bad_shape'}
    foreach($key in $flags){if($keys -cnotcontains $key -or $e[$key] -isnot [bool]){throw 'bad_flag'}}
    foreach($key in $names){
        if($keys -cnotcontains $key -or $e[$key] -isnot [string] -or $e[$key].Length -gt 256 -or
           $e[$key] -match '\p{C}' -or $e[$key].Trim() -cne $e[$key]){throw 'bad_label'}
    }
    foreach($tag in 'Identity','LoginId','MainId','PoolId'){
        if($e[$tag] -in 'Unknown','None','?','Missing'){throw 'invalid_identity'}
    }
    if(!$e.Trusted -or !$e.PathsOk -or !$e.SingleWriter -or !$e.Identity -or !$e.LoginId -or
       $e.High -cnotin 'Limited','Disabled','Absent' -or $e.Startup -cnotin 'Shared','Absent' -or
       $e.Login -cnotin 'Limited','Disabled' -or $e.Supervisor -cnotin 'Limited','Disabled' -or
       $e.Flight -cnotin 'Idle','Pending'){throw 'untrusted'}
    if($rec -and $rec.Owner -cne (Get-Stamp $e.Identity)){throw 'identity_changed'}
    $t=$e.AsOfMs
    $now=[Environment]::TickCount64
    if(($t -isnot [int] -and $t -isnot [long]) -or $t -lt 0 -or $t -gt $now -or $now-$t -ge 5000){throw 'stale'}
    $copy=@{}
    foreach($key in $keys){$copy[$key]=$e[$key]}
    $copy
}

function Get-Roles($snap) {
    $pair=[ordered]@{}
    foreach($role in 'Main','Pool'){
        $id=$snap[$role+'Id']
        if($snap[$role] -ceq 'Ready' -and $snap[$role+'Lock'] -ceq 'Held' -and $id){$pair[$role]=Get-Stamp $id}
        elseif($role -ceq 'Main' -and $AllowMainRepair -and $Action -eq 'Trigger' -and
               $snap.Main -ceq 'Partial' -and $snap.MainLock -ceq 'Held' -and $id){$pair.Main=Get-Stamp ('partial/'+$id)}
        elseif($snap[$role] -ceq 'Missing' -and $snap[$role+'Lock'] -ceq 'Free' -and !$id){$pair[$role]=''}
        else{throw 'role_unverified'}
    }
    if($pair.Main -and $pair.Main -ceq $pair.Pool){throw 'overlapping_instances'}
    $pair
}

function Assert-Current($snap,$expected) {
    if($snap.LoginId -cne $first.LoginId -or !$snap.AllGated -or $snap.Flight -cne 'Idle'){throw 'entry_drift'}
    foreach($key in 'High','Login','Startup','Supervisor','MainAllowed','PoolAllowed','NewLogin'){
        if($snap[$key] -cne $first[$key]){throw 'entry_drift'}
    }
    $actual=Get-Roles $snap
    foreach($role in 'Main','Pool'){
        if($actual[$role] -cne $expected[$role]){throw 'role_drift'}
    }
}

function Add-Login {
    if($rec.Logins.Count -ge 960){throw 'inventory_full'}
    $rec.Logins+=@($login)
}

function Get-Outcome($state,$why) {
    [pscustomobject]@{
        State=$state;Reason=$why;Phase=$(if($rec){$rec.Phase}else{'Unknown'})
        RequestId=$(if($rec){$rec.Request}else{''})
        Suppress=(!$rec -or $rec.Phase -cne 'Running' -or !!$rec.Pending -or $state -in 'Wait','Blocked')
        Actions=$actions
    }
}

function Invoke-LocalLifecycle {
    [CmdletBinding(PositionalBinding=$false)]
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$WitnessDirectory,
        [Parameter(Mandatory)][ValidateSet('Initialize','Status','Trigger','Pause','Resume','CancelPause')][string]$Action,
        [ValidateSet('Manual','Shared','Supervisor')][string]$Origin='Manual',
        [string]$RequestId='',
        [Parameter(Mandatory)][scriptblock]$ReadState,
        [scriptblock]$Apply,
        [scriptblock]$Verify,
        [switch]$AllowMainRepair,
        [switch]$ReconcileStart,
        [switch]$RecoverMissing
    )
    $ErrorActionPreference='Stop'
    $rec=$lock=$null
    $actions=0
    try{
        if(($Action -eq 'Trigger') -ne ($Origin -ne 'Manual')){throw 'origin_mismatch'}
        if(($ReconcileStart -and $Action -ne 'Trigger') -or
           ($RecoverMissing -and (!$ReconcileStart -or $Origin -ne 'Supervisor'))){throw 'recovery_origin'}
        $base=Get-LocalFolder $Root
        $witness=Get-LocalFolder $WitnessDirectory
        if(($base+'\').StartsWith($witness+'\',[StringComparison]::OrdinalIgnoreCase) -or
           ($witness+'\').StartsWith($base+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'nested'}
        $statePath="$base\intent.json"
        $headPath="$witness\intent.sha256"
        $lockPath="$base\writer.lock"
        $utf=[Text.UTF8Encoding]::new($false,$true)
        $init=$Action -eq 'Initialize'
        foreach($folder in $base,$witness){
            if($init){[void][IO.Directory]::CreateDirectory($folder)}
            elseif(![IO.Directory]::Exists($folder)){throw 'uninitialized'}
        }
        foreach($file in $lockPath,$statePath,$headPath){
            if([IO.File]::Exists($file) -and ([IO.File]::GetAttributes($file) -band [IO.FileAttributes]::ReparsePoint)){throw 'linked'}
        }
        $access=if($init){'OpenOrCreate'}else{'Open'}
        try{$lock=[IO.File]::Open($lockPath,$access,'ReadWrite','None')}
        catch [IO.IOException]{if([IO.File]::Exists($lockPath)){return Get-Outcome Wait writer_busy};throw 'uninitialized'}
        $saved=@{Writer=$lock;Json=$null}
        if($init){
            if(@([IO.Directory]::EnumerateFileSystemEntries($base)|Where-Object {$_ -ine $lockPath}).Count -or
               @([IO.Directory]::EnumerateFileSystemEntries($witness)).Count){throw 'not_empty'}
            $e=Read-Evidence
            if($e.Flight -ne 'Idle'){throw 'in_flight'}
            $rec=[ordered]@{Version=1;Serial=0;Owner=(Get-Stamp $e.Identity);Phase='Running';Pending=''
                Request='';Session='';Changed=$false;Before=@{};Current=@{};Logins=@()}
            if(!$e.NewLogin -or $e.Main -cne 'Missing' -or $e.Pool -cne 'Missing'){$rec.Logins=@((Get-Stamp $e.LoginId))}
            Save-Intent
            return Get-Outcome Running inventory_only
        }
        if(([IO.FileInfo]::new($statePath)).Length -gt 65536 -or ([IO.FileInfo]::new($headPath)).Length -ne 64){throw 'bad_length'}
        $json=$utf.GetString([IO.File]::ReadAllBytes($statePath))
        if((Get-Stamp $json) -cne [IO.File]::ReadAllText($headPath,$utf)){throw 'stale_or_corrupt'}
        $r=ConvertFrom-Json -InputObject $json -AsHashtable -Depth 5
        if($r.Version -ne 1 -or $r.Serial -isnot [long] -or $r.Serial -lt 1 -or
           $r.Phase -cnotin 'Running','Paused','Pausing','Resuming' -or $r.Changed -isnot [bool] -or
           $r.Pending -isnot [string] -or $r.Logins -isnot [array] -or $r.Request -isnot [string] -or
           $r.Owner -cnotmatch '^[0-9A-F]{64}$'){throw 'invalid_intent'}
        $saved.Json=$json
        $rec=$r
        $unresolved=!!$rec.Pending
        if($unresolved -and (!$ReconcileStart -or $rec.Phase -cne 'Running' -or
           $rec.Pending -cnotin 'Start/Main','Start/Pool','Repair/Main')){throw 'unconfirmed_action'}
        $first=Read-Evidence
        Assert-IntentPair
        if($first.Flight -ceq 'Pending'){return Get-Outcome Wait pending}
        if($Action -eq 'CancelPause'){
            if($rec.Phase -cne 'Pausing' -or $rec.Changed -or !$RequestId -or $rec.Request -cne $RequestId){throw 'cancel_denied'}
            $rec.Phase='Running'
            $rec.Request=''
            $rec.Session=''
            $rec.Before=$rec.Current=@{}
            Save-Intent
            return Get-Outcome Running cancelled_only
        }
        if($Action -eq 'Trigger' -and $rec.Phase -cne 'Running'){
            if(!$first.AllGated -or ($rec.Phase -eq 'Paused' -and ($first.Main -cne 'Missing' -or $first.Pool -cne 'Missing'))){throw 'pause_conflict'}
            return Get-Outcome Blocked suppressed
        }
        $pair=Get-Roles $first
        if($Action -eq 'Status'){
            if(!$first.AllGated){return Get-Outcome Blocked $(if($rec.Phase -eq 'Running'){'entry_conflict'}else{'pause_conflict'})}
            if($rec.Phase -eq 'Paused' -and ($pair.Main -or $pair.Pool)){throw 'pause_conflict'}
            return Get-Outcome $rec.Phase record_only
        }
        $login=Get-Stamp $first.LoginId
        if($unresolved -or $RecoverMissing){
            # Only a cooperating, exclusive host can opt in. No rollback of the
            # login ledger, no time-based expiry and no replay of a stop.
            if($rec.Phase -cne 'Running' -or $rec.Request -or $rec.Session -or
               !$first.AllGated -or !$first.MainAllowed -or !$first.PoolAllowed -or
               $first.Login -cne 'Limited' -or $first.Supervisor -cne 'Limited' -or
               !$Apply -or !$Verify){throw 'recovery_denied'}
            if($unresolved){
                $tag=$rec['PendingLogin']
                if($null -ne $tag -and ($tag -isnot [string] -or $tag -cnotmatch '^[0-9A-F]{64}$' -or
                   $tag -cnotin $rec.Logins)){throw 'invalid_reservation'}
                $target=$rec.Pending.Split('/')[1]
                $successor=$tag -and $tag -cne $login -and $first.NewLogin -and $login -cnotin $rec.Logins
                if(!$RecoverMissing -and !$successor -and $first[$target] -cne 'Ready'){
                    throw 'unconfirmed_action'
                }
            }
            Assert-Current (Read-Evidence) $pair
            Assert-IntentPair
            if($unresolved){
                # Capture the verified inventory, not the previous desired state.
                # Missing roles still follow the normal per-role reservation flow.
                $rec.Current=$pair
                $rec.Pending=''
                $rec.Remove('PendingLogin')
                Save-Intent
            }
        }
        $cold=$false
        # A witnessed running role rules out a later cold start for this login.
        if($login -cnotin $rec.Logins -and (!$first.NewLogin -or $pair.Main -or $pair.Pool)){
            Add-Login
            Save-Intent
        }
        if(!$Apply -or !$Verify){throw 'missing_callbacks'}
        if($Action -eq 'Pause' -and $rec.Phase -eq 'Running'){
            $rec.Session=Get-Stamp $first.LoginId
            $rec.Request=[guid]::NewGuid().ToString('N')
            $rec.Phase='Pausing'
            $rec.Changed=$false
            $rec.Current=$pair
            $rec.Before=[ordered]@{Main=$pair.Main;Pool=$pair.Pool}
            Save-Intent
        }
        if(!$first.AllGated){
            if($rec.Phase -eq 'Pausing'){return Get-Outcome Pausing pause_conflict}
            throw 'entry_conflict'
        }
        $plan=@()
        $op='Start'
        $finish='Running'
        if($rec.Phase -in 'Pausing','Resuming' -and $rec.Session -cne $login){throw 'session_changed'}
        if($Action -eq 'Trigger'){
            if($first.Login -cne 'Limited' -or $first.Supervisor -cne 'Limited'){throw 'limited_pair_required'}
            if($first.Main -ceq 'Partial'){
                # Explicit host opt-in. Same writer, pause gate and durable pending
                # as Start. Never describe a running half as an absent role.
                $plan=@('Main')
                $op='Repair'
                if($ReconcileStart -and $Origin -eq 'Supervisor' -and !$pair.Pool){$plan+='Pool'}
            }elseif(!$pair.Main -and !$pair.Pool){
                if(!$RecoverMissing -and (!$first.NewLogin -or $login -cin $rec.Logins)){throw 'both_missing'}
                $cold=$login -cnotin $rec.Logins
                $plan='Main','Pool'
            }elseif(!$pair.Main){$plan=@('Main')}
            elseif(!$pair.Pool){
                if($Origin -eq 'Shared'){return Get-Outcome Wait supervisor_required}
                $plan=@('Pool')
            }
            $rec.Current=$pair
        }elseif($Action -eq 'Pause'){
            if($rec.Phase -eq 'Resuming'){throw 'unfinished_resume'}
            Assert-Current $first $rec.Current
            $op='Stop'
            $finish='Paused'
            foreach($role in 'Pool','Main'){if($pair[$role]){$plan+=$role}}
        }else{
            if($rec.Phase -eq 'Pausing'){throw 'unfinished_pause'}
            if($rec.Phase -ne 'Running'){
                Assert-Current $first $rec.Current
                foreach($role in 'Main','Pool'){if($rec.Before[$role] -and !$pair[$role]){$plan+=$role}}
            }else{
                if(!$pair.Main -or !$pair.Pool){throw 'no_pause_to_restore'}
                $rec.Current=$pair
            }
        }
        foreach($role in $plan){
            if(!$first[$role+'Allowed'] -or $first.Login -cne 'Limited' -or $first.Supervisor -cne 'Limited'){throw 'role_not_allowed'}
        }
        if($Action -eq 'Resume' -and $rec.Phase -eq 'Paused'){
            $rec.Session=$login
            $rec.Phase='Resuming'
            Save-Intent
        }
        foreach($role in $plan){
            # A pending repair can leave the forwarder absent as well. Only
            # start it after the surviving main instance and repair were verified.
            if($op -eq 'Repair' -and $role -eq 'Pool'){$op='Start'}
            Assert-Current (Read-Evidence) $rec.Current
            # Only reserve a cold start once all preconditions are known. The reservation
            # and first pending action share a write. Never undo after entering Apply.
            $reserve=$cold -and !$actions
            if($reserve){Add-Login}
            $rec.Pending="$op/$role"
            if($ReconcileStart){$rec['PendingLogin']=$login}
            Save-Intent
            try{
                $snap=Read-Evidence
                Assert-Current $snap $rec.Current
            }catch{
                # Apply has not been entered. Retire only this attempt, preserving
                # any prior confirmed effects and their consumed login.
                if($reserve){$rec.Logins=@($rec.Logins | Where-Object {$_ -cne $login})}
                $rec.Pending=''
                if($ReconcileStart){$rec.Remove('PendingLogin')}
                Save-Intent
                throw
            }
            Assert-IntentPair
            $context=[pscustomobject]@{Identity=$snap.Identity;LoginId=$snap.LoginId;Role=$role;Operation=$op
                Phase=$rec.Phase;Serial=$rec.Serial;RequestId=$rec.Request}
            $actions++
            try{$ok=& $Apply $op $role $snap[$role+'Id'] $context}catch{throw 'unconfirmed_action'}
            if($ok -isnot [bool] -or !$ok){throw 'unconfirmed_action'}
            $after=Read-Evidence
            $actual=Get-Roles $after
            if(($op -ne 'Stop') -ne [bool]$actual[$role] -or ($op -eq 'Repair' -and $after.Main -cne 'Ready')){throw 'effect_missing'}
            $rec.Current[$role]=$actual[$role]
            Assert-Current $after $rec.Current
            $rec.Pending=''
            if($ReconcileStart){$rec.Remove('PendingLogin')}
            $rec.Changed=$true
            Save-Intent
        }
        Assert-Current (Read-Evidence) $rec.Current
        try{$ok=& $Verify $finish}catch{$ok=$false}
        Assert-Current (Read-Evidence) $rec.Current
        # A successful check can be read-only. There may be no next Save-Intent.
        Assert-IntentPair
        if($ok -isnot [bool] -or !$ok){
            if($rec.Phase -in 'Pausing','Resuming'){return Get-Outcome $rec.Phase verification_missing}
            throw 'verification_failed'
        }
        $why=if($finish -eq 'Running' -and (!$rec.Current.Main -or !$rec.Current.Pool)){'restored_subset'}else{'verified'}
        if($rec.Phase -ne $finish){
            $rec.Phase=$finish
            if($finish -eq 'Running'){$rec.Request=$rec.Session='';$rec.Changed=$false;$rec.Current=$rec.Before=@{}}
            Save-Intent
        }
        Get-Outcome $finish $why
    }catch{
        $reason=$_.Exception.Message
        if($reason -cnotmatch '^[a-z_]{2,38}$'){$reason='io_or_callback_failure'}
        Get-Outcome Blocked $reason
    }finally{if($lock){$lock.Dispose()}}
}


# Pure projection. Clock, observations and permissions are independent caller inputs.
function Get-LocalRoleHealth {
    [CmdletBinding(PositionalBinding=$false)]
    param([object]$Evidence,[object]$NowMs)
    $r=[pscustomobject]@{State='Unknown';Role='Unknown';Reason='invalid_evidence'}
    if(($Evidence -isnot [hashtable] -and $Evidence -isnot [Collections.Specialized.OrderedDictionary]) -or
        $Evidence.psbase.Count -ne 5){return $r}
    $e=@{}
    $fields=[string[]]('AsOfMs','Guard','Lock','Service','Reply')
    foreach($key in $Evidence.psbase.Keys){
        if($key -isnot [string] -or [array]::IndexOf($fields,$key) -lt 0){return $r}
        $value=$Evidence[$key]
        if($key -cne 'AsOfMs' -and ($value -isnot [string] -or $value -cnotmatch '\A[A-Za-z]{2,7}\z')){return $r}
        $e[$key]=$value
    }
    foreach($t in $e.AsOfMs,$NowMs){
        if(($t -isnot [int] -and $t -isnot [long]) -or $t -lt 0){return $r}
    }
    if($e.AsOfMs -gt $NowMs){$r.Reason='future';return $r}
    if($NowMs-$e.AsOfMs -ge 5000){$r.Reason='stale';return $r}
    if($e.Guard -cnotin 'Owned','Absent','Unknown' -or $e.Lock -cnotin 'Owned','Free','Unknown' -or
       $e.Service -cnotin 'Owned','Present','Absent','Unknown' -or $e.Reply -cnotin 'Ok','Failed','None','Unknown'){return $r}

    $r.Reason='unverified'
    if($e.Guard -ceq 'Absent' -and $e.Lock -ceq 'Free'){
        if($e.Service -cin 'Owned','Present'){
            $r.State='ServiceOnly';$r.Reason='service_without_guard'
        }elseif($e.Service -ceq 'Absent' -and $e.Reply -ceq 'None'){
            $r.State=$r.Role='Missing';$r.Reason='both_absent'
        }
    }elseif($e.Guard -ceq 'Owned' -and $e.Lock -ceq 'Owned'){
        if($e.Service -ceq 'Owned' -and $e.Reply -ceq 'Ok'){
            $r.State='LocalReady';$r.Role='Ready';$r.Reason='local_reply'
        }elseif($e.Service -ceq 'Owned' -and $e.Reply -ceq 'Failed'){
            $r.State=$r.Role='Broken';$r.Reason='business_failed'
        }elseif($e.Service -ceq 'Absent' -and $e.Reply -cne 'Ok'){
            $r.State='GuardOnly';$r.Reason='guard_without_service'
            if($e.Reply -ceq 'Failed'){$r.Role='Broken'}
        }
    }
    $r
}

Export-ModuleMember -Function Invoke-LocalLifecycle,Get-LocalRoleHealth
