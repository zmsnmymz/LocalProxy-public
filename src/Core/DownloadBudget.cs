using System.Net.Sockets;
using System.Security.Authentication;

namespace DshProxy.Core;

// The management API can select a preset, never a URL, retry count or arbitrary duration.
public sealed record DownloadBudget(int Bytes,int Requests,int Seconds,int IdleSeconds)
{
    public const int Small=1_000_000,Large=20_000_000;
    public static readonly DownloadBudget Pair=new(Small,2,20,6);
    public static DownloadBudget? Single(string? family,string actual,string? sample){
        if(family is not ("IPv4" or "IPv6")||actual!=family)return null;
        return sample switch{
            null or "1MB"=>new(Small,1,20,6),
            "20MB"=>new(Large,1,60,6),
            _=>null
        };
    }
    public static (double? Overall,double? Body) Rates(string outcome,int actual,int expected,double elapsedMs,double? headerMs){
        if(outcome!="complete"||expected is not (Small or Large)||actual!=expected||headerMs is not double h||
           !(elapsedMs>h&&h>0&&double.IsFinite(elapsedMs)))return (null,null);
        return (actual*0.008/elapsedMs,actual*0.008/(elapsedMs-h));
    }
}

public sealed record DownloadFailure(string Category,string? CancelSource,int? SocketError,string? SocketName)
{
    // Retain only allow-listed evidence. A socket error during cancellation is not a cause.
    public static DownloadFailure Classify(Exception? error,string? stop,string stage){
        SocketException? socket=null;
        bool eof=false,tls=false,invalid=false;
        for(var e=error;e!=null;e=e.InnerException){
            socket??=e as SocketException;
            eof|=e is EndOfStreamException;
            tls|=e is AuthenticationException;
            invalid|=e is InvalidDataException;
        }
        string? source=stop is "deadline" or "no_progress" or "user_revoke" or "disconnect" or "shutdown" or "core_exit"?stop:null;
        string category=source switch{
            "deadline"=>"total_timeout",
            "no_progress"=>"idle_timeout",
            "core_exit"=>"proxy_exited",
            not null=>"cancelled",
            _ when socket!=null=>"socket_error",
            _ when tls=>"tls_error",
            _ when eof&&stage=="body"=>"truncated",
            _ when invalid&&stage is "headers" or "body"=>"invalid_response",
            _=>"unknown"
        };
        return new(category,source,socket?.NativeErrorCode,socket?.SocketErrorCode.ToString());
    }
}
