#requires -Version 7.4
# An explicit, single-run request to the installed host. No scheduled retries.
[CmdletBinding()]
param([switch]$CheckOnly)
$ErrorActionPreference='Stop'
try {
    $mode=if($CheckOnly){'Inspect'}else{'Rescue'}
    $path=Join-Path $PSScriptRoot 'Entry.ps1'
    $s=& "$PSHOME\pwsh.exe" -NoProfile -NonInteractive -File $path -Entry $mode | ConvertFrom-Json
    $code=$LASTEXITCODE
    if($s.hostVersion -cne '1.0.1' -or $s.entry -cne $mode){throw 'unexpected_host'}
    "本机代理 $($s.proxy)    分流服务 $($s.pac)    本机转发 $($s.forward)"
    "核验结果 $($s.state) / $($s.reason)    本次启动 $($s.launched) 个进程"
    if($s.startCheck){"启动检查 $($s.startCheck)"}
    if($CheckOnly){'仅核对本机状态。';exit $code}
    if($code -eq 0 -and $s.state -ceq 'Running' -and $s.reason -ceq 'verified' -and
        $s.proxy -ceq 'Ready' -and $s.pac -ceq 'Ready' -and $s.forward -ceq 'Ready'){
        '三个本机服务都已就绪。外部网站连通性请另行确认。';exit 0
    }
    '未确认恢复。请保留窗口里的原因，不要连续点击，也不要删除状态或登录记录。'
    if($s.reason -in 'writer_busy','single','pending'){'已有操作正在进行，请先等待。'}
    if($s.reason -in 'suppressed','pause_conflict'){'当前有暂停意图，请先检查原暂停操作。'}
}catch{'未能取得本机宿主回执，请保留状态文件。'}
exit 2
