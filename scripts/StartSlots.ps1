# Called only from the package with a saved Pending record and an exclusive writer.
function Invoke-InstalledStart([string]$expected,$context,[string]$operation,[string]$role) {
    $script:record['startRole']=$role
    $script:record['startCheck']='precondition'
    if(!$script:canStart -or !$script:gate.CanWrite -or $script:leases.Count -ne 2 -or
        $context.Identity -cne $script:ownerLabel -or $context.LoginId -cne $script:logon -or
        $context.Phase -cne 'Running' -or $context.Operation -cne $operation -or $context.Role -cne $role){return $false}
    $nonce="$($context.Serial)/$($context.RequestId)/$operation/$role"
    if(!$script:seen.Add($nonce)){return $false}
    $script:step='reservation'
    $script:record['startCheck']='reservation'
    $raw=[IO.File]::ReadAllBytes((Join-Path $script:intent 'intent.json'))
    $seenHash=[IO.File]::ReadAllText((Join-Path $script:witness 'intent.sha256'))
    if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw)) -cne $seenHash){return $false}
    $rec=[Text.Encoding]::UTF8.GetString($raw)|ConvertFrom-Json
    if($rec.Phase -cne 'Running' -or $rec.Pending -cne "$operation/$role" -or
       $rec.Serial -ne $context.Serial -or $rec.Request -cne $context.RequestId){return $false}
    $old=$script:lastFrame
    if($operation -ceq 'Repair'){
        if($role -cne 'Main' -or $context.Missing -cnotin 'Proxy','Pac' -or !$expected){return $false}
        $keep=if($context.Missing -ceq 'Pac'){'Proxy'}else{'Pac'}
        if(!$old[$keep].Id -or $old[$keep].Id -cne $context.Instances[$keep]){return $false}
        $names=@($context.Missing)
    }else{
        if($expected -or $operation -cne 'Start'){return $false}
        if($role -ceq 'Main'){$names=@('Proxy','Pac')}elseif($role -ceq 'Pool'){$names=@('Forward')}else{return $false}
    }
    $script:record['startCheck']='preflight'
    $frame=Read-InstalledFrame
    if(!$frame.Context.AllGated -or !$frame.Context.SingleWriter -or $frame.Context.Flight -cne 'Idle' -or
       [Environment]::TickCount64-$frame.Context.AsOfMs -ge 5000){return $false}
    foreach($k in 'Proxy','Pac','Forward'){
        if($frame[$k].Id -cne $old[$k].Id -or $frame[$k].Reply -cne $old[$k].Reply -or $frame[$k].Service -cne $old[$k].Service){return $false}
    }
    foreach($k in $names){
        if($context.Instances[$k] -cne '' -or $frame[$k].Service -cne 'Absent'){return $false}
    }
    foreach($k in $names){
        $script:step='starting'+$k
        $script:record['startCheck']='before_'+$k
        $taskSpec=$script:machine.Workers[$k]
        $nowSlots=Read-ExistingSlots
        if($nowSlots[$k].Service -cne 'Absent' -or !(Confirm-StartupSources) -or
           [Environment]::TickCount64-$frame.Context.AsOfMs -ge 5000){return $false}
        foreach($required in 'Proxy','Pac','Forward'){
            if($old[$required].Id -and $old[$required].Id -cne $nowSlots[$required].Id){return $false}
        }
        if([IO.File]::ReadAllText((Join-Path $script:witness 'intent.sha256')) -cne $seenHash -or
           (Get-FileHash -LiteralPath (Join-Path $script:intent 'intent.json')).Hash -cne $seenHash){return $false}
        $psi=[Diagnostics.ProcessStartInfo]::new()
        $psi.FileName=$taskSpec.Image
        $psi.WorkingDirectory=$taskSpec.Cwd
        $psi.Arguments=$taskSpec.Args
        if($k -ceq 'Proxy'){$psi.Environment['SAFE_PATHS']=$taskSpec.Target}
        $psi.UseShellExecute=$false
        $psi.CreateNoWindow=$true
        $psi.WindowStyle='Hidden'
        $script:record['startCheck']='launch_'+$k
        $child=[Diagnostics.Process]::Start($psi)
        $script:owned[$k]=$child
        if(!$child -or $child.HasExited){$script:record['startCheck']='exited_'+$k;return $false}
    }
    # Only the just-started children. No automatic relaunch and no task re-registration.
    $timer=[Diagnostics.Stopwatch]::StartNew()
    foreach($delay in 240,600,1000,1800,3000,4000,5000,5000,5000){
        if($timer.Elapsed.TotalSeconds -gt 37){break}
        Start-Sleep -Milliseconds $delay
        $ready=$true
        foreach($k in $names){if($script:owned[$k].HasExited){$script:record['startCheck']='exited_'+$k;return $false}}
        try{$checked=Read-InstalledFrame}catch{$script:record['startCheck']='capture_failed';continue}
        if(!$checked.Context.AllGated -or !$checked.Context.SingleWriter -or $checked.Context.Flight -cne 'Idle'){
            $script:record['startCheck']='entry_changed';return $false
        }
        if([Environment]::TickCount64-$checked.Context.AsOfMs -ge 5000){
            $script:record['startCheck']='capture_stale';continue
        }
        foreach($k in $names){
            $child=$script:owned[$k]
            $taskSpec=$script:machine.Workers[$k]
            $birth=$child.StartTime.ToFileTimeUtc()
            $matchesChild=@($script:allProcesses|Where-Object {$_.ProcessId -eq $child.Id -and [math]::Abs($_.CreationDate.ToFileTimeUtc()-$birth) -lt 10000})
            if($child.HasExited){$script:record['startCheck']='exited_'+$k;return $false}
            if($matchesChild.Count -ne 1){$script:record['startCheck']='identity_'+$k;return $false}
            $ports=@($script:tcpRows|Where-Object LocalPort -in $taskSpec.Ports)
            if(@($ports|Where-Object OwningProcess -ne $child.Id).Count){
                $script:record['startCheck']='owner_'+$k;return $false
            }
            if(@($taskSpec.Ports|Where-Object {$_ -notin @($ports|ForEach-Object LocalPort)}).Count){
                $script:record['startCheck']='listener_'+$k;$ready=$false
            }elseif($checked[$k].Service -cne 'Owned' -or $checked[$k].Reply -cne 'Ok'){
                $script:record['startCheck']='reply_'+$k;$ready=$false
            }
        }
        if($ready){$script:record['startCheck']='confirmed';return $true}
    }
    return $false
}
