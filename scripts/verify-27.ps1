#requires -Version 7.4
# Run with pwsh -NoProfile -NonInteractive. All launches and service controls are one-shot.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Module,
    [Parameter(Mandatory)][string]$NewDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(!$IsWindows -or [IO.Path]::GetFileName([Environment]::ProcessPath) -ine 'pwsh.exe'){throw 'Use pwsh on Windows'}
function Get-LocalFixturePath([string]$Path){
    if($Path -notmatch '^[a-zA-Z]:[\\/]' -or $Path.Substring(2) -match '[:*?]'){throw 'Use an absolute local path'}
    $abs=[IO.Path]::GetFullPath($Path).TrimEnd('\','/')
    if($abs.Length -lt 4 -or [IO.DriveInfo]::new([IO.Path]::GetPathRoot($abs)).DriveType -ne [IO.DriveType]::Fixed){throw 'Use a fixed local drive'}
    for($p=$abs;$p;$p=[IO.Path]::GetDirectoryName($p)){
        if(([IO.Directory]::Exists($p) -or [IO.File]::Exists($p)) -and
            ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint)){throw 'Linked paths are not supported'}
    }
    return $abs
}
$expectedModule='8AB30449870590148EB947AFB76BFB4B5FBE05D69C4EAB24562BC24B1F1C39DD'
$expectedChild='59A54EFB20E21692CFD74B465E398A99CD6DCC4AA4E58D155EF0BC48C8611D56'
$source=Get-LocalFixturePath $Module
$childSource=Get-LocalFixturePath (Join-Path $PSScriptRoot 'lifecycle/ReceiptChild.ps1')
$report=Get-LocalFixturePath $NewDirectory
if((Get-FileHash -LiteralPath $source).Hash -cne $expectedModule -or
   (Get-FileHash -LiteralPath $childSource).Hash -cne $expectedChild){throw 'Unexpected fixture input'}
if(Test-Path -LiteralPath $report){throw 'NewDirectory must be unused'}
$disk=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($report))
$startFree=$disk.AvailableFreeSpace
[void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($report))
[void](New-Item -ItemType Directory -Path $report -ErrorAction Stop)
$scratch=Join-Path $report ('trial-'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($scratch)
$localModule=Join-Path $scratch 'LocalLifecycle.psm1'
$childCopy=Join-Path $scratch 'ReceiptChild.ps1'
$origin=Join-Path $scratch 'state'
$anchor=Join-Path $scratch 'witness'
$clock=[Diagnostics.Stopwatch]::StartNew()
$checks=[Collections.Generic.List[object]]::new()
$receipts=[Collections.Generic.List[object]]::new()
$triggers=[Collections.Generic.List[object]]::new()
$control=[Collections.Generic.List[object]]::new()
$exits=[Collections.Generic.List[object]]::new()
$ctx=@{
    slots=@{};ledger=[Collections.Generic.List[object]]::new()
    child=$childCopy;hostImage=[Environment]::ProcessPath;dir=$scratch
    system=[Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
}
function Confirm-Lab([string]$Test,[bool]$Ok){
    $checks.Add([pscustomobject]@{test=$Test;ok=$Ok;atMs=$clock.ElapsedMilliseconds})
    if(!$Ok){throw "assertion $Test"}
}
function Assert-Deadline {
    if($clock.ElapsedMilliseconds -gt 90000){throw 'trial deadline exceeded'}
}
function Read-ChildPipe($Record) {
    $line=$Record.process.StandardOutput.ReadLineAsync()
    if(!$line.Wait(7500) -or $null -eq $line.Result){throw 'child channel ended'}
    return $line.Result
}

function Start-FixtureRole([string]$role) {
    Assert-Deadline
    $Lab=$ctx
    $slot=$Lab.slots[$role]
    if($slot -and !$slot.ended){throw 'duplicate launch'}
    if($Lab.ledger.Count -ge 20){throw 'spawn budget'}
    $spec=[Diagnostics.ProcessStartInfo]::new()
    $spec.FileName=$Lab.hostImage
    $spec.WorkingDirectory=$Lab.dir
    $spec.UseShellExecute=$false
    $spec.CreateNoWindow=$true
    $spec.WindowStyle=[Diagnostics.ProcessWindowStyle]::Hidden
    $spec.RedirectStandardInput=$true
    $spec.RedirectStandardOutput=$true
    $spec.RedirectStandardError=$true
    $spec.StandardInputEncoding=[Text.UTF8Encoding]::new($false)
    $spec.StandardOutputEncoding=[Text.UTF8Encoding]::new($false)
    $spec.Environment.Clear()
    foreach($name in 'SystemRoot','windir'){$spec.Environment[$name]=$Lab.system}
    foreach($name in 'TEMP','TMP','HOME','USERPROFILE','LOCALAPPDATA','APPDATA','DOTNET_CLI_HOME'){$spec.Environment[$name]=$Lab.dir}
    $spec.Environment['POWERSHELL_TELEMETRY_OPTOUT']='1'
    $spec.Environment['POWERSHELL_UPDATECHECK']='Off'
    $spec.Environment['PSModuleAnalysisCachePath']='NUL'
    foreach($arg in '-NoLogo','-NoProfile','-NonInteractive','-File',$Lab.child){$spec.ArgumentList.Add($arg)}
    $rec=@{number=($Lab.ledger.Count+1);role=$role;process=[Diagnostics.Process]::new();started=$false;
        born=[long]0;key=[Security.Cryptography.RandomNumberGenerator]::GetBytes(32);port=0;seq=0;bound=$false;ended=$false}
    $rec.process.StartInfo=$spec
    $Lab.ledger.Add($rec)
    if(!$rec.process.Start()){throw 'spawn failed'}
    $rec.started=$true
    $rec.born=$rec.process.StartTime.ToFileTimeUtc()
    $Lab.slots[$role]=$rec
    $item=$rec
    $item.process.StandardInput.WriteLine("$($item.role) $($item.number) $([Convert]::ToHexString($item.key))")
    $item.process.StandardInput.Flush()
    $hello=Read-ChildPipe $item
    if($hello -cnotmatch '^BOUND (main|pool|other) ([0-9]+) ([0-9]+) ([0-9]+)$'){throw 'unrecognized bind receipt'}
    $item.port=[int]$Matches[4]
    Confirm-Lab "bound-$($item.number)" ($Matches[1] -ceq $item.role -and [int]$Matches[2] -eq $item.number -and
        [int]$Matches[3] -eq $item.process.Id -and $item.port -ge 20000 -and $item.port -le 65535 -and !$item.process.HasExited)
    $item.bound=$true
}

function Stop-FixtureRole([string]$Role,[string]$Why,[switch]$Abnormal) {
    $rec=$ctx.slots[$Role]
    if($null -eq $rec -or $rec.ended -or $rec.role -eq 'other'){throw 'not a managed fixture'}
    $p=$rec.process
    if($p.HasExited -or $p.StartTime.ToFileTimeUtc() -ne $rec.born){throw 'unexpected process change'}
    $instruction=if($Abnormal){'ABORT'}else{'STOP'}
    $expected=if($Abnormal){23}else{0}
    $p.StandardInput.WriteLine($instruction)
    $p.StandardInput.Flush()
    if(!$p.WaitForExit(4500)){throw 'fixture stop timeout'}
    $rec.ended=$true
    $exits.Add([pscustomobject]@{role=$Role;instance=$rec.number;reason=$Why;code=$p.ExitCode;forced=$false})
    Confirm-Lab "$Why-exit-$Role" ($p.ExitCode -eq $expected)
}
function Set-FixtureFault([string]$Role,[bool]$Down){
    $rec=$ctx.slots[$Role]
    if($rec.process.HasExited -or $rec.role -eq 'other'){throw 'invalid fault target'}
    $mode=if($Down){'FAIL'}else{'RECOVER'}
    $expected=if($Down){'DOWN'}else{'READY'}
    $rec.process.StandardInput.WriteLine($mode)
    $rec.process.StandardInput.Flush()
    Confirm-Lab "inject-$Role-$mode" ((Read-ChildPipe $rec) -ceq "STATE $expected")
}

function Read-RoleReceipt([string]$Label,[string]$Role,[string]$Endpoint=$Role){
    Assert-Deadline
    $owner=$ctx.slots[$Role]
    $receiver=$ctx.slots[$Endpoint]
    $alive=$null -ne $owner -and !$owner.process.HasExited
    $serial=if($null -eq $owner){0}else{$owner.number}
    $tcp=$false;$valid=$false;$health='ABSENT';$count=0
    if($alive){
        if(!$receiver.bound -or $receiver.process.HasExited -or $receiver.process.StartTime.ToFileTimeUtc() -ne $receiver.born){
            throw 'unowned receiver'
        }
        $nonce=[Security.Cryptography.RandomNumberGenerator]::GetBytes(24)
        $socket=[Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
        try{
            $open=$socket.ConnectAsync([Net.IPAddress]::Loopback,[int]$receiver.port)
            if(!$open.Wait(1800)){throw 'loopback timeout'}
            $wire=$socket.GetStream()
            $tcp=$true
            $wire.ReadTimeout=1800
            $wire.WriteTimeout=1800
            $wire.Write($nonce,0,$nonce.Length)
            $line=[Text.StringBuilder]::new()
            do{
                $byte=$wire.ReadByte()
                if($byte -eq 10){break}
                if($byte -lt 32 -or $byte -gt 126 -or $line.Length -ge 170){throw 'invalid reply'}
                [void]$line.Append([char]$byte)
            }while($true)
            $fields=$line.ToString().Split('/')
            if($fields.Count -ne 6 -or $fields[3] -cnotin 'READY','DOWN'){throw 'invalid frame'}
            $count=[int]$fields[2]
            $code=$fields[3]
            $payload=($fields[0..4] -join '/')
            $calculated=[Security.Cryptography.HMACSHA256]::HashData($receiver.key,[Text.Encoding]::ASCII.GetBytes($payload))
            if($fields[5] -cne [Convert]::ToHexString($calculated) -or $fields[4] -cne [Convert]::ToHexString($nonce) -or
                $fields[0] -cne $receiver.role -or [int]$fields[1] -ne $receiver.number -or $count -ne $receiver.seq+1 -or
                $receiver.process.HasExited){throw 'invalid receiver evidence'}
            $receiver.seq=$count
            $expected=[Security.Cryptography.HMACSHA256]::HashData($owner.key,[Text.Encoding]::ASCII.GetBytes($payload))
            $valid=$fields[0] -ceq $Role -and [int]$fields[1] -eq $owner.number -and
                $fields[5] -ceq [Convert]::ToHexString($expected) -and !$owner.process.HasExited -and $owner.process.StartTime.ToFileTimeUtc() -eq $owner.born
            $health=if($valid){$code}else{'WRONG_OWNER'}
        }finally{$socket.Dispose()}
    }
    $receipts.Add([pscustomobject]@{sample=$Label;role=$Role;instance=$serial;alive=$alive;tcp=$tcp;receiver=$Endpoint;
        seq=$count;authenticated=$valid;business=$health})
    return $health
}
function Confirm-Pair([string]$Label,[string]$Main,[string]$Pool) {
    $one=Read-RoleReceipt $Label main
    $two=Read-RoleReceipt $Label pool
    $outer=Read-RoleReceipt $Label other
    Confirm-Lab "$Label-main" ($one -ceq $Main)
    Confirm-Lab "$Label-pool" ($two -ceq $Pool)
    Confirm-Lab "$Label-unrelated" ($outer -ceq 'READY' -and $ctx.slots.other.number -eq 1)
}



function New-Sample {
    @{Identity='synthetic-owner';LoginId='login-1';NewLogin=$true;Trusted=$true;PathsOk=$true;SingleWriter=$true
      AllGated=$true;MainAllowed=$true;PoolAllowed=$true;High='Limited';Login='Limited';Supervisor='Limited'
      Startup='Shared';Flight='Idle';Main='Missing';MainLock='Free';MainId='';Pool='Missing';PoolLock='Free';PoolId=''}
}
function Test-Contract {
    $e=New-Sample
    $flow=@{count=0;offset=0;mode='normal'}
    $p=@{Root="$scratch\pure";WitnessDirectory="$scratch\pure-witness"
        ReadState={$e.AsOfMs=[Environment]::TickCount64-$flow.offset;$e}
        Apply={param($op,$role,$id,$context)
            $flow.count++
            if($flow.mode -eq 'lost'){throw 'no acknowledgement'}
            if($flow.mode -eq 'text'){return 'true'}
            if($op -eq 'Start'){
                $e[$role]='Ready';$e[$role+'Lock']='Held';$e[$role+'Id']="$role-$($context.Serial)"
            }else{$e[$role]='Missing';$e[$role+'Lock']='Free';$e[$role+'Id']=''}
            if($flow.mode -eq 'next'){$e.LoginId='other-session'}
            $true
        }
        Verify={return [bool]($flow.mode -ne 'unverified')}
    }
    $q=& $driver @p -Action Initialize
    Confirm-Lab 'inventory' ($q.Reason -ceq 'inventory_only')
    $normal=$e.Clone()
    foreach($key in 'NewLogin','Trusted','PathsOk','SingleWriter','AllGated','MainAllowed','PoolAllowed'){
        foreach($bad in 'true',1,$null,$false){
            $e=$normal.Clone();$e[$key]=$bad
            # A real login needs a distinct verified login identifier for this attempt.
            $e.LoginId='fixture-'+$checks.Count
            $q=& $driver @p -Action Trigger -Origin Shared
            Confirm-Lab "guard-$key-$($checks.Count)" ($q.State -eq 'Blocked' -and !$flow.count)
        }
    }
    foreach($patch in @(
        @{High='Highest'},@{Login='Disabled'},@{Supervisor='Disabled'},@{Startup='Unknown'},@{Flight='Failed'},
        @{Identity='other'},@{Identity=''},@{LoginId='Unknown'},@{Main='Broken'},@{Pool='Unknown'},
        @{MainLock='Held'},@{PoolLock='Held'},@{MainId='pid'},@{PoolId='pid'},@{Field='extra'})){
        $e=$normal.Clone()
        foreach($key in $patch.Keys){$e[$key]=$patch[$key]}
        $q=& $driver @p -Action Trigger -Origin Supervisor
        Confirm-Lab "invalid-$($checks.Count)" ($q.State -ceq 'Blocked' -and !$flow.count)
    }
    $e=$normal.Clone()
    foreach($age in -100,5000,5001){
        $flow.offset=$age
        $q=& $driver @p -Action Trigger -Origin Shared
        Confirm-Lab "sample-$age" ($q.State -ceq 'Blocked' -and !$flow.count)
    }
    $flow.offset=0
    $e.Flight='Pending'
    $q=& $driver @p -Action Trigger -Origin Shared
    Confirm-Lab 'pending' ($q.State -eq 'Wait' -and !$flow.count)
    $e.Flight='Idle'
    $e.LoginId='confirmed-new'
    $q=& $driver @p -Action Trigger -Origin Shared
    Confirm-Lab 'new-session' ($q.State -eq 'Running' -and $flow.count -eq 2)
    $e=$normal.Clone();$e.LoginId='confirmed-new'
    $q=& $driver @p -Action Trigger -Origin Shared
    Confirm-Lab 'consumed-login' ($q.Reason -eq 'both_missing' -and $flow.count -eq 2)
    $e.LoginId='login-2'
    $q=& $driver @p -Action Trigger -Origin Supervisor
    Confirm-Lab 'genuine-next-login' ($q.State -eq 'Running' -and $flow.count -eq 4)
    $path=Join-Path $p.Root 'intent.json'
    $previous=[IO.File]::ReadAllBytes($path)
    $flow.mode='unverified'
    $q=& $driver @p -Action Pause
    Confirm-Lab 'missing-stop-proof' ($q.State -eq 'Pausing' -and $q.Reason -eq 'verification_missing' -and $flow.count -eq 6)
    $x=& $driver @p -Action CancelPause -RequestId $q.RequestId
    Confirm-Lab 'no-cancel-after-action' ($x.State -eq 'Blocked' -and $flow.count -eq 6)
    $flow.mode='normal'
    $q=& $driver @p -Action Pause
    Confirm-Lab 'stop-recheck' ($q.State -eq 'Paused' -and $flow.count -eq 6)
    $flow.mode='unverified'
    $q=& $driver @p -Action Resume
    Confirm-Lab 'missing-start-proof' ($q.State -eq 'Resuming' -and $flow.count -eq 8)
    $flow.mode='normal'
    $q=& $driver @p -Action Resume
    Confirm-Lab 'start-recheck' ($q.State -eq 'Running' -and $flow.count -eq 8)
    [IO.File]::WriteAllBytes($path,$previous)
    $q=& $driver @p -Action Pause
    Confirm-Lab 'rollback' ($q.State -eq 'Blocked' -and $flow.count -eq 8)
    foreach($prereq in 'MainAllowed','PoolAllowed','Apply','Verify','Login','Supervisor','AllGated'){
        $e=New-Sample
        $p.Root="$scratch\defer-$prereq";$p.WitnessDirectory="$scratch\head-$prereq"
        $n=$flow.count
        $null=& $driver @p -Action Initialize
        $defer=$p.Clone()
        if($prereq -in 'Apply','Verify'){$defer.Remove($prereq)}
        elseif($prereq -in 'Login','Supervisor'){$e[$prereq]='Disabled'}
        else{$e[$prereq]=$false}
        $q=& $driver @defer -Action Trigger -Origin Shared
        Confirm-Lab "defer-$prereq" ($q.State -eq 'Blocked' -and $flow.count -eq $n)
        $e=New-Sample
        $q=& $driver @p -Action Trigger -Origin Supervisor
        Confirm-Lab "retry-$prereq" ($q.State -eq 'Running' -and $flow.count -eq ($n+2))
        $e=New-Sample
        $q=& $driver @p -Action Trigger -Origin Shared
        Confirm-Lab "once-$prereq" ($q.Reason -ceq 'both_missing' -and $flow.count -eq ($n+2))
    }

    # Drift just before the first callback can relinquish this call's untouched reservation.
    $e=New-Sample
    $p.Root="$scratch\last";$p.WitnessDirectory="$scratch\last-w"
    $n=$flow.count
    $null=& $driver @p -Action Initialize
    $late=$p.Clone()
    $flow.index=0
    $late.ReadState={
        $flow.index++
        $e.AsOfMs=[Environment]::TickCount64
        $e.PoolAllowed=$flow.index -ne 3
        $e
    }
    $q=& $driver @late -Action Trigger -Origin Shared
    Confirm-Lab 'last-moment-drift' ($q.State -eq 'Blocked' -and $flow.count -eq $n -and $flow.index -eq 3)
    $e=New-Sample
    $q=& $driver @p -Action Trigger -Origin Supervisor
    Confirm-Lab 'last-moment-released' ($q.State -eq 'Running' -and $flow.count -eq ($n+2))
    foreach($point in 'init','trigger'){
        $e=New-Sample
        $p.Root="$scratch\seen-$point";$p.WitnessDirectory="$scratch\seen-w-$point"
        $n=$flow.count
        if($point -eq 'trigger'){$null=& $driver @p -Action Initialize}
        $e.MainId='a';$e.Main='Ready';$e.MainLock='Held'
        $e.PoolId='b';$e.Pool='Ready';$e.PoolLock='Held'
        if($point -eq 'init'){$null=& $driver @p -Action Initialize}
        else{$null=& $driver @p -Action Trigger -Origin Shared}
        $e=New-Sample
        $q=& $driver @p -Action Trigger -Origin Shared
        Confirm-Lab "normal-seen-$point" ($q.Reason -ceq 'both_missing' -and $flow.count -eq $n)
    }
    foreach($case in 'lost','text','next'){
        $flow.mode=$case
        $e=New-Sample
        $p.Root="$scratch\run-$case";$p.WitnessDirectory="$scratch\proof-$case"
        $n=$flow.count
        $null=& $driver @p -Action Initialize
        $q=& $driver @p -Action Trigger -Origin Shared
        Confirm-Lab "pending-$case" ($q.State -eq 'Blocked' -and $flow.count -eq ($n+1))
        $q=& $driver @p -Action Trigger -Origin Supervisor
        Confirm-Lab "reentry-$case" ($q.Reason -ceq 'unconfirmed_action' -and $flow.count -eq ($n+1))
    }
}
function Test-ConcurrentLogin {
    $e=New-Sample
    $e.AsOfMs=[Environment]::TickCount64
    $init=@{Root="$scratch\race";WitnessDirectory="$scratch\race-witness"}
    $null=& $driver @init -Action Initialize -ReadState {$e}
    $barrier=[Threading.Barrier]::new(3)
    $events=[Collections.Concurrent.ConcurrentQueue[string]]::new()
    $job={
        param($path,$params,$row,$route,$barrier,$events)
        $ErrorActionPreference='Stop'
        Import-Module $path -Force
        if(!$barrier.SignalAndWait(6000)){throw 'barrier'}
        Invoke-LocalLifecycle @params -Action Trigger -Origin $route -ReadState {
            $row.AsOfMs=[Environment]::TickCount64
            $row
        } -Apply {
            param($op,$role,$id,$context)
            $events.Enqueue("$op/$role")
            $row[$role]='Ready';$row[$role+'Id']=$role;$row[$role+'Lock']='Held'
            $true
        } -Verify {$true}
    }
    $runs=@()
    try{
        foreach($entry in 'Shared','Shared','Supervisor'){
            $ps=[PowerShell]::Create()
            $null=$ps.AddScript($job.ToString()).AddArgument($localModule).AddArgument($init).AddArgument($e).AddArgument($entry).AddArgument($barrier).AddArgument($events)
            $runs+=@{ps=$ps;handle=$ps.BeginInvoke();entry=$entry}
        }
        foreach($run in $runs){
            if(!$run.handle.AsyncWaitHandle.WaitOne(12000)){throw 'runspace timeout'}
            $result=@($run.ps.EndInvoke($run.handle))
            Confirm-Lab "race-call-$($triggers.Count)" (!$run.ps.HadErrors -and $result.Count -eq 1 -and $result[0].State -in 'Wait','Running')
            $triggers.Add([pscustomobject]@{origin=$run.entry;state=$result[0].State;actions=$result[0].Actions})
        }
        Confirm-Lab 'race-once' (($events.ToArray() -join ',') -ceq 'Start/Main,Start/Pool')
    }finally{
        foreach($run in $runs){if(!$run.handle.IsCompleted){$run.ps.Stop()};$run.ps.Dispose()}
        $barrier.Dispose()
    }
}


function Invoke-Call([string]$label,[string]$step,[string]$expected,[int]$count,[string]$entry='Manual',[string]$request=''){
    $read={
        $sample=$e.Clone()
        $sample.AsOfMs=[Environment]::TickCount64
        foreach($role in 'Main','Pool'){
            $key=$role.ToLowerInvariant()
            $business=Read-RoleReceipt $label $key
            if($business -eq 'ABSENT'){continue}
            $sample[$role]=if($business -ceq 'READY'){'Ready'}else{'Broken'}
            $sample[$role+'Lock']='Held'
            $sample[$role+'Id']='instance-'+$ctx.slots[$key].number
        }
        $sample
    }
    $events=[Collections.Generic.List[string]]::new()
    $apply={
        param($op,$role,$id,$meta)
        if($role -cnotin 'Main','Pool' -or $op -cnotin 'Start','Stop'){throw 'unexpected action'}
        $key=$role.ToLowerInvariant()
        $events.Add("$op/$role")
        Confirm-Lab "$label-context-$key" ($meta.Identity -ceq $e.Identity -and $meta.LoginId -ceq $e.LoginId -and
            $meta.Serial -gt $ctx.last -and $meta.Operation -ceq $op -and $meta.Role -ceq $role)
        $ctx.last=$meta.Serial
        if($op -ceq 'Start'){
            if($id -cne ''){throw 'unexpected id'}
            Start-FixtureRole $key
        }else{
            if($id -cne ('instance-'+$ctx.slots[$key].number)){throw 'unexpected owner'}
            Stop-FixtureRole $key $label
        }
        $true
    }
    $verify={
        param($phase)
        $one=Read-RoleReceipt $label main
        $two=Read-RoleReceipt $label pool
        if($phase -ceq 'Paused'){return $one -ceq 'ABSENT' -and $two -ceq 'ABSENT'}
        $phase -ceq 'Running' -and $one -ceq 'READY' -and $two -ceq $ctx.wantPool
    }
    $q=& $driver -Root $origin -WitnessDirectory $anchor -Action $step -Origin $entry -RequestId $request -ReadState $read -Apply $apply -Verify $verify
    $control.Add([pscustomobject]@{label=$label;action=$step;origin=$entry;state=$q.State;reason=$q.Reason;phase=$q.Phase;actions=($events -join ',')})
    Confirm-Lab "$label-result" ($q.State -ceq $expected -and $q.Actions -eq $count -and $events.Count -eq $count)
    if($count -eq 2){
        $order=if($step -eq 'Pause'){'Stop/Pool,Stop/Main'}else{'Start/Main,Start/Pool'}
        Confirm-Lab "$label-order" (($events -join ',') -ceq $order)
    }
    Confirm-Lab "$label-control" ((Read-RoleReceipt $label other) -eq 'READY' -and $ctx.slots.other.number -eq 1)
    $ctx.answer=$q
}

function Clear-OwnTrial {
    if((Get-LocalFixturePath $scratch) -cne $scratch -or !(Split-Path -Leaf $scratch).StartsWith('trial-') -or
        [IO.Path]::GetDirectoryName($scratch) -cne $report){throw 'cleanup boundary'}
    $entries=[Collections.Generic.List[object]]::new()
    $dirs=[Collections.Generic.Stack[string]]::new()
    $dirs.Push($scratch)
    while($dirs.Count){
        $d=$dirs.Pop()
        foreach($entry in Get-ChildItem -LiteralPath $d -Force){
            if(!$entry.FullName.StartsWith($scratch+'\',[StringComparison]::Ordinal) -or
                ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $entry.LinkType -eq 'HardLink'){throw 'unexpected link'}
            if($entry.PSIsContainer){$dirs.Push($entry.FullName)}
            $entries.Add($entry)
        }
    }
    $bytes=[long]0
    foreach($entry in ($entries|Sort-Object {$_.FullName.Length} -Descending)){
        if($entry.PSIsContainer){[IO.Directory]::Delete($entry.FullName,$false)}
        else{$bytes+=$entry.Length;[IO.File]::Delete($entry.FullName)}
    }
    [IO.Directory]::Delete($scratch,$false)
    return $bytes
}

$failure=''
$loaded=$null
$exitOK=$true
$forcedStops=0
$released=[long]0
try{
    [IO.File]::Copy($source,$localModule,$false)
    [IO.File]::Copy($childSource,$childCopy,$false)
    if((Get-FileHash -LiteralPath $localModule).Hash -cne $expectedModule -or (Get-FileHash -LiteralPath $childCopy).Hash -cne $expectedChild){throw 'copy mismatch'}
    $loaded=Import-Module -Name $localModule -PassThru -Scope Local -Force -ErrorAction Stop
    $driver=$loaded.ExportedCommands['Invoke-LocalLifecycle']
    if(!$driver -or $loaded.Path -ine $localModule){throw 'invalid contract'}
    [void][IO.Directory]::CreateDirectory($origin)
    [void][IO.Directory]::CreateDirectory($anchor)


    Test-Contract
    Test-ConcurrentLogin
    $e=New-Sample
    $ctx.last=0
    $ctx.wantPool='READY'
    Start-FixtureRole other
    Invoke-Call init Initialize Running 0
    Invoke-Call cold Trigger Running 2 Shared
    Confirm-Pair cold READY READY
    Invoke-Call duplicate Trigger Running 0 Shared
    Invoke-Call supervisor Trigger Running 0 Supervisor
    $e.NewLogin=$false
    $beforeMain=$ctx.slots.main.number
    $beforePool=$ctx.slots.pool.number
    $e.AllGated=$false
    Invoke-Call uncovered Pause Pausing 0
    $pendingId=$ctx.answer.RequestId
    Confirm-Lab 'pause-incomplete' ($ctx.answer.Reason -ceq 'pause_conflict' -and $ctx.answer.Suppress -and !!$pendingId)
    Invoke-Call blocked Trigger Blocked 0 Shared
    Invoke-Call wrong CancelPause Blocked 0 Manual 'not-this-request'
    Invoke-Call cancel CancelPause Running 0 Manual $pendingId
    Confirm-Lab 'no-effects' ($ctx.slots.main.number -eq $beforeMain -and $ctx.slots.pool.number -eq $beforePool)
    Invoke-Call repeat-cancel CancelPause Blocked 0 Manual $pendingId
    $e.AllGated=$true
    Invoke-Call again Trigger Running 0 Shared
    Confirm-Pair continued READY READY
    Set-FixtureFault pool $true
    Invoke-Call broken-pool Trigger Blocked 0 Supervisor
    Confirm-Pair pool-business READY DOWN
    Set-FixtureFault pool $false
    Set-FixtureFault main $true
    Invoke-Call broken-main Trigger Blocked 0 Shared
    Confirm-Pair main-business DOWN READY
    Set-FixtureFault main $false
    Confirm-Lab 'unrelated-owner' ((Read-RoleReceipt other-reply main other) -eq 'WRONG_OWNER')
    Stop-FixtureRole main lost-main -Abnormal
    Invoke-Call restore-main Trigger Running 1 Shared
    Confirm-Lab 'pool-kept' ($ctx.slots.pool.number -eq $beforePool)
    $stable=$ctx.slots.main.number
    Stop-FixtureRole pool lost-pool -Abnormal
    Invoke-Call restore-pool Trigger Running 1 Supervisor
    Confirm-Lab 'main-kept' ($ctx.slots.main.number -eq $stable)
    Invoke-Call pause Pause Paused 2
    Confirm-Pair pause ABSENT ABSENT
    Invoke-Call late-login Trigger Blocked 0 Shared
    Invoke-Call late-supervisor Trigger Blocked 0 Supervisor
    Invoke-Call repeat-pause Pause Paused 0
    Invoke-Call resume Resume Running 2
    Invoke-Call repeat-resume Resume Running 0
    Confirm-Pair restored READY READY
    Stop-FixtureRole pool earlier-absence -Abnormal
    $e.PoolAllowed=$false
    $ctx.wantPool='ABSENT'
    Invoke-Call one-stop Pause Paused 1
    Invoke-Call one-start Resume Running 1
    Confirm-Lab 'only-original' ($ctx.answer.Reason -ceq 'restored_subset')
    Confirm-Pair original READY ABSENT
    Stop-FixtureRole main earlier-absence -Abnormal
    Invoke-Call no-replay Trigger Blocked 0 Shared
    $e.PoolAllowed=$true
    $e.NewLogin=$true
    $e.LoginId='login-2'
    $ctx.wantPool='READY'
    Invoke-Call second-cold Trigger Running 2 Supervisor
    Confirm-Pair final READY READY
    Confirm-Lab 'budget' ($ctx.ledger.Count -eq 10)

    Assert-Deadline
}catch{
    $failure="$($_.Exception.GetType().Name) at line $($_.InvocationInfo.ScriptLineNumber)"
    if($_.Exception.Message -like 'assertion *'){$failure=$_.Exception.Message}
}finally{
    # Each record is the exact Process instance returned when starting one of our children.
    # This is the only point where the unrelated same-name control child is shut down.
    foreach($rec in $ctx.ledger){
        if($rec.started -and !$rec.ended){
            try{
                if($rec.process.HasExited){$exitOK=$false}
                else{$rec.process.StandardInput.WriteLine('STOP');$rec.process.StandardInput.Close()}
            }catch{$exitOK=$false}
        }
    }
    foreach($rec in $ctx.ledger){
        $p=$rec.process
        $forced=$false
        try{
            if($rec.started -and !$rec.ended){
                if(!$p.WaitForExit(3500)){
                    $forced=$true
                    $forcedStops++
                    if(!$p.HasExited -and $p.StartTime.ToFileTimeUtc() -eq $rec.born){$p.Kill($false)}
                    if(!$p.WaitForExit(2500)){throw 'still alive'}
                }
                $rec.ended=$p.HasExited
                $exits.Add([pscustomobject]@{role=$rec.role;instance=$rec.number;reason='cleanup';code=$p.ExitCode;forced=$forced})
                if($p.ExitCode -ne 0){$exitOK=$false}
            }
        }catch{$exitOK=$false}
        finally{
            $p.Dispose()
            [Array]::Clear($rec.key,0,$rec.key.Length)
        }
    }
    if($loaded){Remove-Module -ModuleInfo $loaded -ErrorAction SilentlyContinue}
    $checks|Export-Csv -LiteralPath "$report/assertions.csv" -Encoding utf8BOM
    $receipts|Export-Csv -LiteralPath "$report/receipts.csv" -Encoding utf8BOM
    $triggers|Export-Csv -LiteralPath "$report/triggers.csv" -Encoding utf8BOM
    $control|Export-Csv -LiteralPath "$report/control.csv" -Encoding utf8BOM
    $exits|Export-Csv -LiteralPath "$report/exits.csv" -Encoding utf8BOM
    $freeBefore=$disk.AvailableFreeSpace
    $remaining=@($ctx.ledger|Where-Object {$_.started -and !$_.ended}).Count
    if(!$remaining){$released=Clear-OwnTrial}
    $freeAfter=$disk.AvailableFreeSpace
    $clean=$remaining -eq 0 -and !(Test-Path -LiteralPath $scratch)
    $good=$failure -eq '' -and $exitOK -and $forcedStops -eq 0 -and $clean
    [pscustomobject]@{
        passed=$good;failure=$failure;scope='manual triggers, synthetic local-only workloads'
        moduleSha256=$expectedModule;childSha256=$expectedChild;scriptSha256=(Get-FileHash -LiteralPath $PSCommandPath).Hash
        assertions=$checks.Count;receipts=$receipts.Count;triggers=$triggers.Count;controlSteps=$control.Count
        children=$ctx.ledger.Count;exits=$exits.Count;remaining=$remaining;forced=$forcedStops;clean=$clean
        elapsedMs=$clock.ElapsedMilliseconds;startFree=$startFree;freeBeforeCleanup=$freeBefore
        freeAfterCleanup=$freeAfter;removedBytes=$released
    }|ConvertTo-Json|Set-Content -LiteralPath "$report/summary.json" -Encoding utf8
}
if(!$good){Write-Output "FAIL $failure | children=$($ctx.ledger.Count) remaining=$remaining clean=$clean";exit 1}
"PASS manual local triggers | $($checks.Count) assertions | $($receipts.Count) observations | $($exits.Count) children exited | no real tasks"
exit 0
