using System.Globalization;
using System.Text.Json.Serialization;

namespace DshProxy.Core;

// Numeric values passed to the pinned adapter. Null preserves the adapter's default.
public sealed record TransportProfile(int? Down=null,int? Up=null,int? StreamStart=null,int? StreamMax=null,
    int? ConnectionStart=null,int? ConnectionMax=null)
{
    public static readonly IReadOnlyList<string> Fields=Array.AsReadOnly(new[]{
        "down","up","initial-stream-receive-window","max-stream-receive-window",
        "initial-connection-receive-window","max-connection-receive-window"});
    public int?[] Values()=>[Down,Up,StreamStart,StreamMax,ConnectionStart,ConnectionMax];
    public bool Custom=>Values().Any(x=>x.HasValue);
    public static TransportProfile Parse(IReadOnlyList<string?> fields){
        if(fields.Count!=6)throw new ArgumentException("线路参数数量有误。");
        int? Number(int i){
            var s=fields[i];if(s is null)return null;
            if(i<2&&s.EndsWith(" Mbps",StringComparison.Ordinal))s=s[..^5];
            if(s.Length is 0 or >9||s[0]=='0'||!s.All(char.IsAsciiDigit)||
                !int.TryParse(s,NumberStyles.None,CultureInfo.InvariantCulture,out int n)||
                (i<2?n is <1 or >10000:n is <16384 or >268435456))
                throw new ArgumentException(i<2?"带宽使用 1–10000 的整数，单位 Mbps。":"接收窗口须为 16384–268435456 字节的整数。");
            return n;
        }
        var p=new TransportProfile(Number(0),Number(1),Number(2),Number(3),Number(4),Number(5));
        if(p.StreamStart>p.StreamMax||p.ConnectionStart>p.ConnectionMax||p.StreamStart>p.ConnectionStart||p.StreamMax>p.ConnectionMax)
            throw new ArgumentException("初始窗口不能超过上限，连接窗口不能小于同类流窗口。");
        return p;
    }
    public static string NormalizePin(string raw){
        var clean=raw;
        if(raw.Length==95&&raw.Split(':') is {Length:32} groups&&groups.All(x=>x.Length==2))
            clean=string.Concat(groups);
        if(clean.Length!=64||!clean.All(char.IsAsciiHexDigit))
            throw new ArgumentException("请核对服务端证书的 SHA-256 指纹，需 64 位十六进制或 32 对冒号分隔的字节。");
        return clean.ToUpperInvariant();
    }
}

// A skipped-verification source never supplies an enabled node or an inherited pin.
public sealed class PendingTrust
{
    readonly PersonalNode original;
    internal PendingTrust(PersonalNode node)=>original=node;
    public string Preview()=>original.LocalSummary();
    public PersonalNode Confirm(string explicitPin,bool accepted){
        if(!accepted)throw new InvalidOperationException();
        var n=original;
        return PersonalNode.Create(n.Name,n.Server,n.Port.ToString(CultureInfo.InvariantCulture),n.Auth,n.Sni,n.Obfs,
            TransportProfile.NormalizePin(explicitPin),n.Profile);
    }
    public override string ToString()=>"需本机核对信任";
}
