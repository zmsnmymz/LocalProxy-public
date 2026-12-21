#requires -Version 7.4
# Isolated synthetic lifecycle faults and pure role diagnostics. No service or task actions.
param([Parameter(Mandatory)][string]$Module,[Parameter(Mandatory)][string]$NewDirectory)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function LocalPath([string]$value){
    if(!$IsWindows -or $value -notmatch '^[a-z]:[\\/]' -or $value.Substring(2) -match '[:*?]'){throw 'local fixed drive required'}
    $path=[IO.Path]::GetFullPath($value)
    if([IO.DriveInfo]::new($path.Substring(0,3)).DriveType -ne 'Fixed'){throw 'fixed drive required'}
    for($p=$path;$p;$p=[IO.Path]::GetDirectoryName($p)){
        if(([IO.Directory]::Exists($p) -or [IO.File]::Exists($p)) -and
            ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint)){throw 'linked path'}
    }
    $path
}
$dir=LocalPath $NewDirectory
$path=LocalPath $Module
if((Test-Path -LiteralPath $dir) -or (Get-FileHash -LiteralPath $path).Hash -cne '8AB30449870590148EB947AFB76BFB4B5FBE05D69C4EAB24562BC24B1F1C39DD'){throw 'wrong module or directory'}
[void](New-Item -Path $dir -ItemType Directory -ErrorAction Stop)
Import-Module -Name $path -Force
$rows=[Collections.Generic.List[object]]::new()
function Check([string]$kind,[string]$name,[bool]$ok,[string]$actual){
    $rows.Add([pscustomobject]@{group=$kind;name=$name;passed=$ok;actual=$actual})
    if(!$ok){throw "failed $kind/$name"}
}
function Test-Health {
    $e=@{AsOfMs=1000L;Guard='Owned';Lock='Owned';Service='Owned';Reply='Ok'}
    $baseline=$e.Clone()
    foreach($g in 'Owned','Absent','Unknown'){
        foreach($l in 'Owned','Free','Unknown'){
            foreach($s in 'Owned','Present','Absent','Unknown'){
                foreach($q in 'Ok','Failed','None','Unknown'){
                    $e.Guard=$g;$e.Lock=$l;$e.Service=$s;$e.Reply=$q
                    $name="$g/$l/$s/$q"
                    $r=Get-LocalRoleHealth -Evidence $e -NowMs 1001
                    $want=switch -Regex ($name){
                        '^Owned/Owned/Owned/Ok$' {'LocalReady/Ready'}
                        '^Owned/Owned/Owned/Failed$' {'Broken/Broken'}
                        '^Absent/Free/Absent/None$' {'Missing/Missing'}
                        '^Absent/Free/(Owned|Present)/' {'ServiceOnly/Unknown'}
                        '^Owned/Owned/Absent/Failed$' {'GuardOnly/Broken'}
                        '^Owned/Owned/Absent/(None|Unknown)$' {'GuardOnly/Unknown'}
                        default {'Unknown/Unknown'}
                    }
                    $observed="$($r.State)/$($r.Role)"
                    Check health $name ($observed -ceq $want -and ($r.PSObject.Properties.Name -join ',') -ceq 'State,Role,Reason') $observed
                }
            }
        }
    }
    foreach($now in 1000,5999L,6000,999,-1,'1001',$true,1001.0,$null){
        $r=Get-LocalRoleHealth -Evidence $baseline -NowMs $now
        $want=if(($now -is [int] -or $now -is [long]) -and $now -in 1000,5999){'Ready'}else{'Unknown'}
        Check clock "t-$($rows.Count)" ($r.Role -ceq $want) $r.Reason
    }
    foreach($n in 0..8){
        $e=$baseline.Clone()
        switch($n){
            0 {$e.extra=$true}
            1 {$e.Remove('Guard')}
            2 {$e.Reply='ok'}
            3 {$e.Lock=$true}
            4 {$e.AsOfMs='1000'}
            5 {$e.Guard=@('Owned')}
            6 {$e.Remove('Service');$e['service']='Owned'}
            7 {$e=[pscustomobject]$e}
            8 {$e=$null}
        }
        $r=Get-LocalRoleHealth -Evidence $e -NowMs 1000
        Check shape "bad-$n" ($r.Role -ceq 'Unknown') $r.Reason
    }
}

function Test-Attempt([string]$kind,[int]$at,[string]$fault='read'){
    $name="$kind-$at-$fault"
    $base="$dir\temp\$name"
    $f=@{Identity='owner';LoginId='session';NewLogin=$false;Trusted=$true;PathsOk=$true;SingleWriter=$true
         AllGated=$true;MainAllowed=$true;PoolAllowed=$true;High='Limited';Login='Limited';Supervisor='Limited'
         Startup='Shared';Flight='Idle';Main='Ready';MainLock='Held';MainId='a';Pool='Ready';PoolLock='Held';PoolId='b'}
    foreach($role in 'Main','Pool'){
        if($kind -in 'cold',$role){$f[$role]='Missing';$f[$role+'Lock']='Free';$f[$role+'Id']=''}
    }
    $b=@{reads=0;fault='';events=[Collections.Generic.List[string]]::new();changed=''}
    $params=@{
        Root="$base\r"; WitnessDirectory="$base\w"
        ReadState={
            $b.reads++
            if($b.fault -and $b.reads -eq $at){
                if($b.fault -in 'file','head','pair','drift_ok'){
                    $file="$base\r\intent.json";$head="$base\w\intent.sha256"
                    if($b.fault -eq 'head') {[IO.File]::WriteAllText($head,('F'*64))}
                    else{
                        [IO.File]::AppendAllText($file,' ')
                        if($b.fault -in 'pair','drift_ok'){[IO.File]::WriteAllText($head,(Get-FileHash -LiteralPath $file).Hash)}
                    }
                    $b.changed=(Get-FileHash -LiteralPath $file).Hash+(Get-FileHash -LiteralPath $head).Hash
                    if($b.fault -ne 'drift_ok'){throw 'synthetic'}
                }
                if($b.fault -eq 'truncate'){[IO.File]::WriteAllBytes("$base\w\intent.sha256",[byte[]]::new(0))}
                if($b.fault -eq 'read'){throw 'synthetic'}
            }
            $f.AsOfMs=[Environment]::TickCount64
            $f.Clone()
        }
        Apply={
            param($operation,$role,$id,$ctx)
            $b.events.Add("$operation/$role")
            if($b.fault -eq 'throw'){throw 'synthetic'}
            if($b.fault -eq 'absent'){return}
            if($b.fault -eq 'false'){return $false}
            if($operation -eq 'Start'){$f[$role]='Ready';$f[$role+'Id']='live-'+$ctx.Serial;$f[$role+'Lock']='Held'}
            else{$f[$role]='Missing';$f[$role+'Id']='';$f[$role+'Lock']='Free'}
            $true
        }
        Verify={param($phase)
            if($b.fault -eq 'verify'){[IO.File]::WriteAllBytes("$base\w\intent.sha256",[byte[]]::new(0))}
            ($phase -eq 'Running' -and $f.Main -eq 'Ready' -and $f.Pool -eq 'Ready') -or
            ($phase -eq 'Paused' -and $f.Main -eq 'Missing' -and $f.Pool -eq 'Missing')}
    }
    $null=Invoke-LocalLifecycle @params -Action Initialize
    if($kind -eq 'cold'){$f.LoginId='new-login';$f.NewLogin=$true}
    if($kind -eq 'resume'){
        $prep=Invoke-LocalLifecycle @params -Action Pause
        if($prep.State -cne 'Paused'){throw 'setup'}
    }
    $b.reads=0;$b.events.Clear();$b.fault=$fault
    $action=if($kind -eq 'status'){'Status'}elseif($kind -eq 'resume'){'Resume'}elseif($kind -in 'pause','cancel'){'Pause'}else{'Trigger'}
    $entry=if($action -eq 'Trigger'){'Supervisor'}else{'Manual'}
    $first=Invoke-LocalLifecycle @params -Action $action -Origin $entry
    $before=$b.events -join ','
    $b.fault=''
    $held=[IO.File]::ReadAllText("$base\r\intent.json")|ConvertFrom-Json
    if($kind -eq 'cancel'){$next=Invoke-LocalLifecycle @params -Action CancelPause -RequestId $first.RequestId}
    else{$next=Invoke-LocalLifecycle @params -Action $action -Origin $entry}
    $events=$b.events -join ','
    $actual="$($first.State)/$($first.Reason) $before -> $($next.State)/$($next.Reason) $events"
    if($fault -in 'truncate','verify'){
        $expected=if($kind -eq 'pool' -and $at -ge 4){1}else{0}
        Check final $name ($first.State -ceq 'Blocked' -and $first.Reason -ceq 'intent_drift' -and
            $next.Reason -ceq 'bad_length' -and $b.events.Count -eq $expected -and $before -ceq $events -and
            ([IO.FileInfo]::new("$base\w\intent.sha256")).Length -eq 0) $actual
    }elseif($b.changed){
        $now=(Get-FileHash -LiteralPath "$base\r\intent.json").Hash+(Get-FileHash -LiteralPath "$base\w\intent.sha256").Hash
        Check drift $name ($b.changed -ceq $now -and $held.Pending -and $first.State -eq 'Blocked' -and
            $next.State -eq 'Blocked' -and !$events) $actual
    }elseif($at -in 4,7 -or $fault -ne 'read'){
        Check uncertain $name ($first.State -eq 'Blocked' -and $held.Pending -and $before -ceq $events -and
            $next.Reason -eq 'unconfirmed_action' -and $b.events.Count -eq $(if($at -eq 7){2}else{1})) $actual
    }else{
        $want=switch($kind){
            'pause' {'Stop/Pool,Stop/Main'}
            'main' {'Start/Main'}
            'pool' {'Start/Pool'}
            'cancel' {''}
            default {'Start/Main,Start/Pool'}
        }
        $end=if($kind -eq 'pause'){'Paused'}else{'Running'}
        $prefix=if($at -eq 6){$want.Split(',')[0]}else{''}
        $ok=$first.State -eq 'Blocked' -and $first.Reason -eq 'evidence_failed' -and !$held.Pending -and
            $before -ceq $prefix -and $events -ceq $want -and $next.State -ceq $end
        if($kind -eq 'cold'){$ok=$ok -and (@($held.Logins).Count -eq $(if($at -eq 3){1}else{2}))}
        if($kind -in 'pause','cancel'){$ok=$ok -and $held.Request -ceq $first.RequestId -and $held.Phase -eq 'Pausing'}
        if($kind -eq 'resume'){$ok=$ok -and $held.Phase -eq 'Resuming'}
        Check release $name $ok $actual
    }
}
try{
    Test-Health
    Test-Attempt status 1 truncate
    Test-Attempt quiet 3 truncate
    Test-Attempt quiet 0 verify
    foreach($n in 3,4,6){Test-Attempt pool $n truncate}
    foreach($role in 'main','pool','cancel'){Test-Attempt $role 3}
    foreach($step in 'cold','pause','resume'){
        foreach($n in 3,6,4,7){Test-Attempt $step $n}
    }
    foreach($fault in 'false','throw','absent'){Test-Attempt pool 3 $fault}
    foreach($fault in 'file','head','pair','drift_ok'){Test-Attempt cold 3 $fault;Test-Attempt pool 3 $fault}
}finally{
    $rows|Export-Csv -LiteralPath "$dir/checks.csv" -Encoding utf8
}
"PASS $($rows.Count) | "+(($rows|Group-Object group|ForEach-Object {"$($_.Name)=$($_.Count)"}) -join ' ')
