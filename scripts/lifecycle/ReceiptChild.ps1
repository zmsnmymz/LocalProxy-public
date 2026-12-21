#requires -Version 7.0
# Private single-life fixture. No task, name lookup, outbound socket or restart.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$timer=[Diagnostics.Stopwatch]::StartNew()
$inputPipe=[IO.StreamReader]::new([Console]::OpenStandardInput(),[Text.UTF8Encoding]::new($false))
$listener=$null
$key=$null
$exitCode=0
function Send-ReceiptControl([string]$Message) {
    [Console]::Out.WriteLine($Message)
    [Console]::Out.Flush()
}
try{
    $init=$inputPipe.ReadLineAsync()
    if(!$init.Wait(15000)){throw 'no handshake'}
    if($init.Result -cnotmatch '^(main|pool|other) ([0-9]{1,3}) ([A-F0-9]{64})$'){throw 'bad handshake'}
    $role=$Matches[1]
    $instance=$Matches[2]
    $key=[Convert]::FromHexString($Matches[3])
    $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $listener.ExclusiveAddressUse=$true
    $listener.Start(4)
    $port=$listener.LocalEndpoint.Port
    if($port -lt 20000){throw 'not a test port'}
    Send-ReceiptControl "BOUND $role $instance $PID $port"
    $next=$listener.AcceptTcpClientAsync()
    $line=$inputPipe.ReadLineAsync()
    $state='READY'
    $seq=0
    # Only an incoming request or the parent's private pipe can wake this child.
    for($i=0;$i -lt 100;$i++){
        $remaining=120000-[int]$timer.ElapsedMilliseconds
        if($remaining -le 0){throw 'fixture expired'}
        $idx=[Threading.Tasks.Task]::WaitAny([Threading.Tasks.Task[]]@($line,$next),$remaining)
        if($idx -lt 0){throw 'fixture expired'}
        if($idx -eq 0){
            $cmd=$line.GetAwaiter().GetResult()
            if($null -eq $cmd -or $cmd -ceq 'STOP'){break}
            if($cmd -ceq 'ABORT'){$exitCode=23;break}
            if($cmd -cnotin 'FAIL','RECOVER'){throw 'unsupported control'}
            $state=if($cmd -ceq 'FAIL'){'DOWN'}else{'READY'}
            Send-ReceiptControl "STATE $state"
            $line=$inputPipe.ReadLineAsync()
            continue
        }
        $socket=$next.GetAwaiter().GetResult()
        try{
            $wire=$socket.GetStream()
            $wire.ReadTimeout=1200
            $wire.WriteTimeout=1200
            $query=[byte[]]::new(24)
            $wire.ReadExactly($query,0,$query.Length)
            $seq++
            $payload="$role/$instance/$seq/$state/"+[Convert]::ToHexString($query)
            $sign=[Security.Cryptography.HMACSHA256]::HashData($key,[Text.Encoding]::ASCII.GetBytes($payload))
            $reply=[Text.Encoding]::ASCII.GetBytes($payload+'/'+[Convert]::ToHexString($sign)+[char]10)
            $wire.Write($reply,0,$reply.Length)
        }finally{$socket.Dispose()}
        $next=$listener.AcceptTcpClientAsync()
    }
}catch{
    [Console]::Error.WriteLine('receipt-fixture-error')
    $exitCode=91
}finally{
    if($listener){$listener.Stop()}
    if($key){[Array]::Clear($key,0,$key.Length)}
    $inputPipe.Dispose()
}
exit $exitCode
