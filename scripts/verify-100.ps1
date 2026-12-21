#requires -Version 7.4
# Only synthetic children with retained handles. No desktop, installed bus, production state or remote requests.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Package,[Parameter(Mandatory)][string]$Python,
      [Parameter(Mandatory)][string]$NewDirectory)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function LocalPath([string]$p) {
    if(!$IsWindows -or $p -notmatch '^[a-z]:[\\/]' -or $p.Substring(2) -match '[:*?]'){throw 'absolute local paths required'}
    $path=[IO.Path]::GetFullPath($p)
    if([IO.DriveInfo]::new($path.Substring(0,3)).DriveType -ne 'Fixed'){throw 'local volume required'}
    for($f=$path;$f;$f=[IO.Path]::GetDirectoryName($f)){
        if((Test-Path -LiteralPath $f) -and ([IO.File]::GetAttributes($f) -band [IO.FileAttributes]::ReparsePoint)){throw 'linked path'}
    }
    $path
}
$pkg=LocalPath $Package
$pythonPath=LocalPath $Python
$dir=LocalPath $NewDirectory
if((Test-Path -LiteralPath $dir) -or (Get-Item "$pkg/DshProxy.Cli.exe").VersionInfo.ProductVersion -cne '1.0.0'){throw 'Requires new directory and 1.0.0'}
[void][IO.Directory]::CreateDirectory("$dir/temp")
Import-Module "$pkg/scripts/LocalProxyHost.psm1" -Force
$checks=[Collections.Generic.List[object]]::new()
$events=[Collections.Generic.List[object]]::new()
$receipts=[Collections.Generic.List[object]]::new()
$live=@{}
$counter=@{Opened=0;Closed=0}
function Check([string]$name,[bool]$ok){
    $checks.Add([pscustomobject]@{Name=$name;Passed=$ok})
    if(!$ok){throw "Check failed $name"}
}
function Read-Line($p){
    $task=$p.StandardOutput.ReadLineAsync()
    if(!$task.Wait(12000)){throw 'no child response'}
    $line=$task.Result
    if(!$line){throw 'child failed'}
    $line
}
function Start-Fixture([string]$k) {
    if($live.ContainsKey($k) -or $k -cnotin 'Proxy','Pac','Forward'){throw 'overlap'}
    $psi=[Diagnostics.ProcessStartInfo]::new($pythonPath)
    $psi.UseShellExecute=$false
    $psi.CreateNoWindow=$true
    $psi.WorkingDirectory="$dir/temp"
    $psi.RedirectStandardInput=$psi.RedirectStandardOutput=$psi.RedirectStandardError=$true
    foreach($arg in '-I','-B','-S','-u',"$PSScriptRoot/lifecycle/ServiceProof.py",$pkg,$k){$psi.ArgumentList.Add($arg)}
    $p=[Diagnostics.Process]::Start($psi)
    $live[$k]=@{Process=$p;Sequence=0;Id=''}
    $counter.Opened++
    if((Read-Line $p) -cne $k -or $p.HasExited -or $p.MainModule.FileName -ine $pythonPath){throw 'unverified child'}
    $live[$k].Id="$($p.Id)-$($p.StartTime.ToFileTimeUtc())"
}
function Stop-Fixture([string]$k){
    $p=$live[$k].Process
    try{
        if(!$p.HasExited){$p.StandardInput.WriteLine('exit');$p.StandardInput.Close()}
        if(!$p.WaitForExit(5000) -or $p.ExitCode -ne 0){throw 'fixture termination'}
    }finally{
        if(!$p.HasExited){$p.Kill();$p.WaitForExit()}
        $p.Dispose()
        $live.Remove($k)
        $counter.Closed++
    }
}
function Read-Fixture([string]$k,[string]$command='capture'){
    if(!$live.ContainsKey($k)){return @{Service='Absent';Id='';Reply='None'}}
    $entry=$live[$k]
    $p=$entry.Process
    if($p.HasExited -or "$($p.Id)-$($p.StartTime.ToFileTimeUtc())" -cne $entry.Id){throw 'wrong owner'}
    $p.StandardInput.WriteLine($command)
    $row=(Read-Line $p)|ConvertFrom-Json
    $entry.Sequence++
    if($row.role -cne $k -or $row.number -ne $entry.Sequence -or $row.reply -cne 'Ok' -or $p.HasExited){throw 'bad receipt'}
    $receipts.Add($row)
    @{Service='Owned';Id=$entry.Id;Reply=$row.reply}
}
function New-Frame {
    @{Context=@{AsOfMs=[Environment]::TickCount64;Identity='fixture-agent';LoginId='login-1';NewLogin=$true;Trusted=$true
        PathsOk=$true;SingleWriter=$true;AllGated=$true;MainAllowed=$true;PoolAllowed=$true;High='Limited'
        Login='Limited';Supervisor='Limited';Startup='Shared';Flight='Idle'}
      Main=@{Guard='Absent';Lock='Free'};Pool=@{Guard='Absent';Lock='Free'}
      Proxy=@{Service='Owned';Id='proxy-a';Reply='Ok'};Pac=@{Service='Owned';Id='pac-a';Reply='Ok'}
      Forward=@{Service='Owned';Id='forward-a';Reply='Ok'}}
}
function New-Args([string]$name,[scriptblock]$reader){
    @{Root="$dir/temp/$name/s";WitnessDirectory="$dir/temp/$name/w";Capture=$reader}
}
$readLive={
    $frame=New-Frame
    foreach($n in 'Proxy','Pac','Forward'){$frame[$n]=Read-Fixture $n}
    $frame
}
$run={
    param($expectedId,$context)
    if($context.Identity -cne 'fixture-agent' -or $context.LoginId -cne 'login-1' -or !$context.Serial){throw 'bad binding'}
    $op=$context.Operation
    if(($op -ceq 'Start') -ne ($expectedId -ceq '')){throw 'expected id'}
    $names=if($context.Role -ceq 'Main'){'Proxy','Pac'}else{'Forward'}
    foreach($k in $names){
        $actual=if($live.ContainsKey($k)){$live[$k].Id}else{''}
        if($actual -cne $context.Instances[$k]){throw 'stale binding'}
    }
    foreach($k in $names){
        if($op -ceq 'Repair' -and $context.Missing -cne $k){continue}
        if($op -ceq 'Stop'){Stop-Fixture $k}else{Start-Fixture $k}
        $events.Add([pscustomobject]@{Serial=$context.Serial;Operation=$op;Role=$context.Role;Component=$k})
    }
    $true
}
function Invoke-LiveProof {
    foreach($k in 'Proxy','Pac','Forward'){Start-Fixture $k}
    $argsLive=New-Args live $readLive
    $opts=@{StartMain=$run;StartPool=$run;StopMain=$run;StopPool=$run;RepairMain=$run}
    $first=Invoke-LocalProxyHost -Capture $readLive -Action Inspect
    Check inspect ($first.State -ceq 'Inspect' -and $first.Suppress -and $first.Main -ceq 'Ready' -and $first.Pool -ceq 'Ready')
    Check initialize ((Invoke-LocalProxyHost @argsLive -Action Initialize).Reason -ceq 'inventory_only')
    $adopt=Invoke-LocalProxyHost @argsLive -Action Trigger -Origin Shared
    Check adopt ($adopt.Reason -ceq 'verified' -and $adopt.Actions -eq 0 -and $events.Count -eq 0)
    $null=Read-Fixture Pac active
    $on=Invoke-LocalProxyHost @argsLive -Action Trigger -Origin Supervisor
    Check dynamic ($on.Pac -ceq 'Ready' -and $on.Actions -eq 0 -and $receipts[-2].mode -ceq 'dynamic')
    $null=Read-Fixture Pac expire
    $off=Invoke-LocalProxyHost @argsLive -Action Inspect
    Check expired ($off.Pac -ceq 'Ready' -and $receipts[-2].mode -ceq 'static')
    foreach($k in 'Pac','Proxy'){
        $keep=if($k -ceq 'Pac'){'Proxy'}else{'Pac'}
        $old=$live[$keep].Id
        Stop-Fixture $k
        $before=Invoke-LocalProxyHost @argsLive -Action Trigger -Origin Shared -StartMain $run
        Check "$k-no-opt-in" ($before.State -ceq 'Blocked' -and $before.Actions -eq 0 -and $before.$k -ceq 'Missing')
        $fixed=Invoke-LocalProxyHost @argsLive @opts -Action Trigger -Origin Shared
        Check "$k-only" ($fixed.Reason -ceq 'verified' -and $fixed.Actions -eq 1 -and $events[-1].Operation -ceq 'Repair' -and
            $events[-1].Component -ceq $k -and $fixed.$k -ceq 'Ready' -and $live[$keep].Id -ceq $old)
        Check "$k-repeat" ((Invoke-LocalProxyHost @argsLive @opts -Action Trigger -Origin Supervisor).Actions -eq 0)
    }
    Stop-Fixture Forward
    $wait=Invoke-LocalProxyHost @argsLive @opts -Action Trigger -Origin Shared
    Check shared_wait ($wait.Reason -ceq 'supervisor_required' -and !$wait.Actions)
    $pool=Invoke-LocalProxyHost @argsLive @opts -Action Trigger -Origin Supervisor
    Check pool ($pool.Pool -ceq 'Ready' -and $pool.Actions -eq 1 -and $events[-1].Role -ceq 'Pool')
    Stop-Fixture Proxy
    Stop-Fixture Pac
    $main=Invoke-LocalProxyHost @argsLive @opts -Action Trigger -Origin Shared
    Check main ($main.Main -ceq 'Ready' -and $main.Actions -eq 1 -and $events[-1].Role -ceq 'Main')
    $pause=Invoke-LocalProxyHost @argsLive @opts -Action Pause
    Check pause ($pause.State -ceq 'Paused' -and $pause.Actions -eq 2 -and !$live.Count -and $events[-3].Role -ceq 'Pool')
    Check paused_trigger ((Invoke-LocalProxyHost @argsLive @opts -Action Trigger -Origin Supervisor).Reason -ceq 'suppressed')
    $again=Invoke-LocalProxyHost @argsLive @opts -Action Resume
    Check resume ($again.State -ceq 'Running' -and $again.Actions -eq 2 -and $live.Count -eq 3 -and $events[-1].Role -ceq 'Pool')
    foreach($k in @($live.Keys)){Stop-Fixture $k}
    $both=Invoke-LocalProxyHost @argsLive @opts -Action Trigger -Origin Shared
    Check lost_both ($both.Reason -ceq 'both_missing' -and !$both.Actions)
    $cold=New-Args cold $readLive
    $null=Invoke-LocalProxyHost @cold -Action Initialize
    $missing=Invoke-LocalProxyHost @cold -Action Trigger -Origin Shared -StartMain $run
    Check missing_handler ($missing.Reason -ceq 'role_not_allowed' -and !$missing.Actions -and !$live.Count)
    $loaded=Invoke-LocalProxyHost @cold @opts -Action Trigger -Origin Shared
    Check cold ($loaded.Reason -ceq 'verified' -and $loaded.Actions -eq 2 -and $events[-3].Role -ceq 'Main' -and $events[-1].Role -ceq 'Pool')
    Check duplicate ((Invoke-LocalProxyHost @cold @opts -Action Trigger -Origin Supervisor).Actions -eq 0)
}

function Invoke-Matrix {
    $script:source=New-Frame
    $script:age=0
    $script:calls=0
    $script:hits=0
    $observe={
        $script:calls++
        $script:source.Context.AsOfMs=[Environment]::TickCount64-$script:age
        $script:source
    }
    $bad={$script:hits++;throw 'never_run'}
    $ops=@{RepairMain=$bad;StartMain=$bad;StartPool=$bad;StopMain=$bad;StopPool=$bad}
    $a=New-Args matrix $observe
    Check matrix_base ((Invoke-LocalProxyHost @a -Action Initialize).Reason -ceq 'inventory_only')
    foreach($component in 'Proxy','Pac','Forward'){
        foreach($variant in 'wrong','unknown','none','failed','empty','boolean','contradiction','extra','newline'){
            $script:source=New-Frame
            $d=$script:source[$component]
            switch($variant){
                wrong {$d.Service='Present';$d.Id=''}
                unknown {$d.Reply='Unknown'}
                none {$d.Reply='None'}
                failed {$d.Reply='Failed'}
                empty {$d.Id=''}
                boolean {$d.Reply=$true}
                contradiction {$d.Service='Absent';$d.Id=''}
                extra {$d.other='irrelevant'}
                newline {$d.Id='foo'+[char]10+'bar'}
            }
            $x=Invoke-LocalProxyHost @a @ops -Action Trigger -Origin Supervisor
            $value=if($variant -eq 'failed'){'Broken'}else{'Unknown'}
            Check "$component-$variant" ($x.$component -ceq $value -and !$x.Actions -and $x.State -ceq 'Blocked' -and $x.Suppress)
        }
    }
    foreach($role in 'Main','Pool'){
        foreach($case in 'Owned','Unknown','locked'){
            $script:source=New-Frame
            if($case -eq 'locked'){$script:source[$role].Lock='Owned'}else{$script:source[$role].Guard=$case}
            $info=Invoke-LocalProxyHost @a -Action Inspect
            Check "inspect-$role-$case" ($info.Reason -ceq 'legacy_owner' -and $info.Main -ceq 'Ready' -and $info.Pool -ceq 'Ready')
            $script:source.Forward=@{Service='Absent';Id='';Reply='None'}
            $blocked=Invoke-LocalProxyHost @a @ops -Action Trigger -Origin Supervisor
            Check "block-$role-$case" (!$blocked.Actions -and $blocked.Reason -ceq 'legacy_owner' -and $blocked.Forward -ceq 'Missing')
        }
    }
    foreach($case in 'age','future','owner','user','identity','lock','bypass','overlap','pending','origin','high','truthy','flag','denied'){
        $script:source=New-Frame
        $script:age=0
        $c=$script:source.Context
        $script:source.Pac=@{Service='Absent';Id='';Reply='None'}
        switch($case){
            age {$script:age=5000}
            future {$script:age=-5000}
            owner {$c.Identity='other'}
            user {$c.Trusted=$false}
            identity {$c.LoginId='?'}
            lock {$c.SingleWriter=$false}
            bypass {$c.AllGated=$false}
            overlap {$script:source.Forward.Id=$script:source.Proxy.Id}
            pending {$c.Flight='Pending'}
            origin {$c.Supervisor='Disabled'}
            high {$c.High='Enabled'}
            truthy {$c.Trusted='true'}
            flag {$c.MainAllowed=1}
            denied {$c.MainAllowed=$false}
        }
        $x=Invoke-LocalProxyHost @a @ops -Action Trigger -Origin Supervisor
        Check $case (!$x.Actions -and $x.Suppress -and $x.State -cin 'Blocked','Wait')
    }
    $script:source=New-Frame
    $script:source.Pac=@{Service='Absent';Id='';Reply='None'}
    $script:source.Forward.Reply='Unknown'
    Check peer_unknown ((Invoke-LocalProxyHost @a @ops -Action Trigger -Origin Supervisor).Actions -eq 0)
    $script:source=New-Frame
    $script:source.Context.AllGated=$false
    $intent=Invoke-LocalProxyHost @a @ops -Action Pause
    Check pause_conflict ($intent.State -ceq 'Pausing' -and $intent.Reason -ceq 'pause_conflict' -and !$intent.Actions)
    $cancel=Invoke-LocalProxyHost @a -Action CancelPause -RequestId $intent.RequestId
    Check cancel_only ($cancel.Reason -ceq 'cancelled_only' -and !$cancel.Actions)
    Check no_actions ($script:hits -eq 0)
    foreach($case in 'drift','throw','not_bool','lost','still_missing','before','nested','replace'){
        $script:source=New-Frame
        $script:source.Proxy=@{Service='Absent';Id='';Reply='None'}
        $args2=New-Args "partial-$case" $observe
        $init=Invoke-LocalProxyHost @args2 -Action Initialize
        Check "baseline-$case" ($init.Reason -ceq 'inventory_only')
        $script:calls=$script:hits=0
        $script:trial=$case
        $script:nested=$null
        $script:args2=$args2
        $args2.Capture={
            $script:calls++
            if($script:trial -eq 'before' -and $script:calls -eq 3){throw 'not_ready'}
            if($script:trial -eq 'replace' -and $script:calls -eq 3){$script:source.Pac.Id='changed'}
            $script:source.Context.AsOfMs=[Environment]::TickCount64
            $script:source
        }
        $fix={
            param($id,$bind)
            $script:hits++
            $survivor=if($script:trial -ceq 'replace'){'changed'}else{'pac-a'}
            if($bind.Operation -cne 'Repair' -or $bind.Missing -cne 'Proxy' -or $bind.Instances.Pac -cne $survivor -or
                !$bind.Serial -or $bind.Instances.Proxy -cne '' -or $id -cnotmatch '^[A-F0-9]{64}$'){throw 'wrong binding'}
            if($script:trial -ceq 'nested'){
                $nestedArgs=$script:args2
                $script:nested=Invoke-LocalProxyHost @nestedArgs -Action Trigger -Origin Shared
            }
            if($script:trial -ceq 'throw'){throw 'private_data_never_reported'}
            if($script:trial -ceq 'not_bool'){return 'true'}
            if($script:trial -ceq 'still_missing'){return $true}
            $script:source.Proxy=@{Service='Owned';Id='proxy-b';Reply='Ok'}
            if($script:trial -eq 'drift'){$script:source.Pac.Id='displaced'}
            if($script:trial -eq 'lost'){$script:source.Proxy.Reply='Unknown'}
            $true
        }
        $first=Invoke-LocalProxyHost @args2 -Action Trigger -Origin Shared -RepairMain $fix
        $follow=Invoke-LocalProxyHost @args2 -Action Trigger -Origin Supervisor -RepairMain $fix
        if($case -eq 'nested'){
            Check nested ($script:nested.Reason -ceq 'writer_busy' -and $first.Reason -ceq 'verified' -and !$follow.Actions)
        }elseif($case -in 'before','replace'){
            Check "recover-$case" (!$first.Actions -and $first.State -ceq 'Blocked' -and $follow.Actions -eq 1 -and $follow.State -ceq 'Running')
        }else{
            Check "never-replay-$case" ($first.State -ceq 'Blocked' -and !$follow.Actions -and $follow.Reason -ceq 'unconfirmed_action')
        }
        Check "binding-$case" ($script:hits -eq 1 -and ($first|ConvertTo-Json -Compress) -notmatch 'private_data|proxy-b|fixture-agent|login-1|pac-a')
    }
}
try{
    Invoke-Matrix
    Invoke-LiveProof
    # Only construct and dispose the application client, never send a request.
    if([Environment]::Version.Major -ge 10){
        Import-Module "$pkg/LocalProxy.psm1" -Force
        $synthetic=[Security.SecureString]::new()
        try{
            1..36|ForEach-Object {$synthetic.AppendChar('A')}
            $client=New-LocalProxyHttpClient -ApplicationPassword $synthetic
            try{Check managed_application ($client -is [Net.Http.HttpClient])}finally{$client.Dispose()}
        }finally{$synthetic.Dispose()}
    }else{Write-Output 'SKIP application adapter requires a PowerShell process with .NET 10 or newer'}
}finally{
    foreach($k in @($live.Keys)){Stop-Fixture $k}
    $checks|Export-Csv "$dir/checks.csv" -Encoding utf8
    $receipts|Export-Csv "$dir/receipts.csv" -Encoding utf8
    $events|Export-Csv "$dir/actions.csv" -Encoding utf8
}
if(!$counter.Opened -or $counter.Opened -ne $counter.Closed -or $live.Count){throw 'child lifetime'}
"PASS $($checks.Count) checks | $($events.Count) endpoint changes | $($receipts.Count) loopback receipts | $($counter.Closed)/$($counter.Opened) own children closed"
