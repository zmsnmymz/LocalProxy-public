using DshProxy.Core;
using DshProxy.Runtime;
using System.Text.Json;
using System.Security.Authentication;

namespace DshProxy.Cli;

internal static partial class AppFetch
{
    sealed record Fixture(string Host,int NativePort,string PublicCert,string Nonce,string? Password){
        public override string ToString()=>"synthetic";
    }
    static bool PermittedFixture(string host)=>host is "www.bilibili.com.invalid" or
        "auth.gaijinent.com.invalid" or "nested.xz.pphimalayanrt.com.invalid" or
        "cdn.steamcontent.com.invalid" or "store.steampowered.com.invalid" or "sub.ordinary.invalid" or
        ExplicitPolicy.Private or ExplicitPolicy.Ordinary or ExplicitPolicy.Similar;
    static string Category(Exception e){
        for(Exception? cur=e;cur!=null;cur=cur.InnerException)
            if(cur is NoDesktop)return "desktop_gone";
            else if(cur is Redirect)return "redirect";
            else if(cur is Changed)return "changed";
            else if(cur is Declined)return "refused";
            else if(cur is AuthenticationException)return "certificate";
        return "unavailable";
    }
    internal static async Task<int> Exercise(){
        if(!Console.IsInputRedirected||!Console.IsOutputRedirected)return 2;
        using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(210));
        var ct=limit.Token;
        try{
            var f=JsonSerializer.Deserialize<Fixture>((await Console.In.ReadLineAsync(ct))!,Request.Format)!;
            if(!PermittedFixture(f.Host)||f.Nonce.Length!=36||!f.Nonce.All(char.IsAsciiHexDigit)||
                f.NativePort is <20000 or >65535)return 2;
            var selection=await Select(f.Host,true,ct);
            Console.WriteLine(Request.Json(new{ready=true,selection.Path.Action,selection.Path.Rule}));
            if(await Console.In.ReadLineAsync(ct)!="proceed")return 2;
            string? proof=null;
            Wire.Require(AppPolicy.TryTarget($"https://{f.Host}/{f.Nonce}",out var uri));
            await Transfer(uri!,selection,f.Password,f,async(content,token)=>{
                await content.LoadIntoBufferAsync(64,token);
                proof=await content.ReadAsStringAsync(token);
                Wire.Require(proof.Length==64&&proof.All(char.IsAsciiHexDigit));
            },ct);
            Console.WriteLine(Request.Json(new{code="ok",proof}));
        }catch(Exception e){Console.WriteLine(Request.Json(new{code=Category(e)}));}
        return 0;
    }
}
