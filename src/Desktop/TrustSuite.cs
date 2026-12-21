using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Windows.Controls;
using DshProxy.Core;
using DshProxy.Runtime;
using DshProxy.Desktop.Proxy;
using static DshProxy.Desktop.Proxy.Wire;
using Coordinator=DshProxy.Desktop.Proxy.Coordinator;

namespace DshProxy.Desktop;
public partial class Shell
{
    LoopStation? trustStation,trustSix;
    async Task CreateTrustFixture(){
        Note("0.24.0 | independent producer / reopened WPF / IPv4 and IPv6 loopback only");
        var station=trustStation=new LoopStation();station.Multi();
        await station.Add("B","",reviewToken);station.Begin();
        var n=station.Lines[0].Node;
        var psi=new ProcessStartInfo(Environment.ProcessPath!,"--v07-create"){
            UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true
        };
        using var writer=Process.Start(psi)!;
        try{
            await writer.StandardInput.WriteLineAsync($"{n.Port} {n.Auth} {n.Obfs} {station.Pins[0]}");
            writer.StandardInput.Close();
            await writer.WaitForExitAsync(reviewToken);Require(writer.ExitCode==0);
        }finally{if(!writer.HasExited)writer.Kill();}
    }
    static string FixtureYaml(string label,string host,int port,string auth,string obfs,int rate)=>$"""
        proxies:
          - name: {label}
            type: hysteria2
            server: "{host}"
            port: {port}
            password: "{auth}"
            obfs: salamander
            obfs-password: "{obfs}"
            sni: line0.gateway.net
            skip-cert-verify: true
            down: {rate}
            initial-stream-receive-window: 1048576
            max-stream-receive-window: 4194304
            initial-connection-receive-window: 4194304
            max-connection-receive-window: 16777216
        """;
    async Task SaveTrustFixture(){
        Require(manager.Version==0&&manager.Lab);
        var w=(await Console.In.ReadLineAsync(reviewToken))!.Split(' ');
        Require(w.Length==4&&w.All(x=>x.All(char.IsAsciiHexDigit))&&w[1].Length==36&&w[2].Length==36&&w[3].Length==64);
        var source=FixtureYaml("Trial","11.22.33.44",int.Parse(w[0]),w[1],w[2],180);
        var row=NodeFile.Parse(source,[]).Single();
        Require(row.Node==null&&row.Pending!=null&&!manager.Stage([row],[0]));
        bool cancelled=false;
        try{row.Pending!.Confirm(w[3],false);}catch(InvalidOperationException){cancelled=true;}
        Require(cancelled&&manager.Version==0);
        var strict=row.Pending!.Confirm(w[3],true);
        var editor=new NodeEditor(strict,false){ShowActivated=false,WindowStartupLocation=System.Windows.WindowStartupLocation.Manual,Left=-24000,Top=-24000};
        editor.Show();editor.UpdateLayout();
        var pinBox=TestControl<PasswordBox>(editor,"CertificatePin");
        var portBox=TestControl<TextBox>(editor,"Port");
        var saveButton=TestControl<Button>(editor,"SaveNode");
        var confirm=TestControl<CheckBox>(editor,"ConfirmPin");
        Require(pinBox.Password==w[3]);
        confirm.IsChecked=true;portBox.Text="1";
        Require(pinBox.Password==""&&confirm.IsChecked!=true);
        portBox.Text=w[0];pinBox.Password=w[3];saveButton.RaiseEvent(new System.Windows.RoutedEventArgs(Button.ClickEvent));
        Require(editor.Result==null);
        pinBox.Password="";saveButton.RaiseEvent(new System.Windows.RoutedEventArgs(Button.ClickEvent));Require(editor.Result==null);
        pinBox.Password=w[3];confirm.IsChecked=true;saveButton.RaiseEvent(new System.Windows.RoutedEventArgs(Button.ClickEvent));
        Require(editor.Result?.Variant()==strict.Variant()&&editor.Result.Auth==strict.Auth&&editor.Result.Obfs==strict.Obfs);
        Note("PASS WPF endpoint change clears pin and consent. Pin removal blocked without consent. Explicit re-entry preserves profile.");
        Require(manager.Stage([new ImportRow(0,strict,"ok",false)],[0]));
        Require(manager.Import(manager.Batch!.Id));
        Require(manager.Version==1&&manager.Records.Count==1);
        var temp=NodeFile.Parse(FixtureYaml("Temporary","11.22.33.44",int.Parse(w[0]),w[1],w[2],65),[strict]).Single().Pending!.Confirm(w[3],true);
        var alt=new ImportRow(1,temp,"ok",false);
        Require(!manager.Stage([new ImportRow(0,strict,"ok",false)],[0]));
        Require(!manager.Stage([alt,alt with{Index=2}],[1,2]));
        Require(manager.Stage([alt],[1],false)&&manager.Import(manager.Batch!.Id));
        Require(manager.Version==2&&manager.Records.Count==2&&!manager.Records[1].Remember&&manager.Store!.Profile.Slots.Length==1);
        Note("PASS duplicate rejected, same endpoint 180 saved + 65 session, two in memory, one persisted.");
        var response=(await Cli("nodes")).GetRawText();
        foreach(var field in new[]{strict.Server,strict.Sni,strict.Auth,strict.Obfs,strict.Fingerprint!}){
            Require(!response.Contains(field,StringComparison.OrdinalIgnoreCase));
            foreach(var file in Directory.GetFiles(LocalStore.Home(true),"*.bin")){
                byte[] bytes=File.ReadAllBytes(file);
                Require(!Encoding.ASCII.GetString(bytes).Contains(field)&&!Encoding.Unicode.GetString(bytes).Contains(field));
            }
        }
        Note("PASS blocked raw import, cancellation did not write, explicit local pin created one separate candidate. No plaintext in protected files or CLI. stable="+manager.Id(0));
    }
    async Task VerifyTrustFixture(){
        var sta=trustStation!;
        var saved=manager.Records.Single();
        var first=saved.Value;
        Require(first.Auth==sta.Lines[0].Node.Auth&&first.Obfs==sta.Lines[0].Node.Obfs&&first.Fingerprint==sta.Pins[0]&&
            first.Profile.Down==180&&first.Family=="IPv4"&&manager.Version==2&&!link.Active);
        Note("PASS new process reopened stable="+saved.Id+" profile intact, offline.");
        link.Trace=Note;
        async Task Run(LoopStation target,PersonalNode node,string reason,bool success,bool trusted=false){
            var server=target.Lines[0];
            Require(server.TestPort==node.Port&&server.V6==(node.Family=="IPv6"));
            target.Lines[0]=new(){Node=node,TestPort=server.TestPort,Label=server.V6?"V6":"V4",V6=server.V6,Trust=trusted?server.Trust:null};
            link.Station=target;
            if(!ReferenceEquals(manager.Records[0].Value,node))
                Require(manager.Edit([Coordinator.New(node,false,true,saved.Id)],saved.Id,null,0));
            var projection=target.Lines[0].Map(0);
            Require(projection["skip-cert-verify"] is false&&projection.ContainsKey("fingerprint")== (node.Fingerprint!=null)
                &&(string)projection["obfs"]=="salamander"&&(string)projection["down"]==node.Profile.Down.ToString()
                &&TransportProfile.Fields.Skip(2).All(x=>projection[x] is int));
            int hits=target.Hits;
            var result=await manager.Desktop("connect");
            if(success){
                Require(link.Current==0&&link.Gateway!.Open);
                var receipt=await target.Separate(link.Gateway!,0,reviewToken,ExplicitPolicy.Ordinary);
                Note($"PASS {reason} addressFamily={node.Family} skip=false trust={node.Trust} Salamander down={node.Profile.Down} windows=4 receipt={receipt} exit=unknown");
                await Cli("nodes");await Cli("status");
                await manager.Disconnect();
            }else{
                Require(!link.Active&&target.Hits==hits&&link.Current<0&&result.Contains("connect_failed"));
                Note($"PASS {reason} blocked targetDelta=0 closed=True skip=false family={node.Family}");
            }
            Require(link.Clean);
        }
        var unbound=PersonalNode.Create(first.Name,first.Server,first.Port.ToString(),first.Auth,first.Sni,first.Obfs,null,first.Profile);
        var pin=first.Fingerprint!;
        var wrong=PersonalNode.Create(first.Name,first.Server,first.Port.ToString(),first.Auth,first.Sni,first.Obfs,(pin[0]=='0'?"1":"0")+pin[1..],first.Profile);
        await Run(sta,first,"correct leaf SHA256",true);
        var previous=manager.Store!.Profile;
        await Run(sta,wrong,"single digit changed",false);
        Require(!manager.Store.Available().Contains(previous.Version)&&manager.Store.Resolve(previous).Count==0);
        Note("PASS replaced binding revoked even through prior revision");
        await Run(sta,unbound,"no pin untrusted",false);
        await Run(sta,first,"restored pin",true);
        await sta.Add("B","",reviewToken,rotate:true);
        Require(sta.Pins[0]!=pin);
        await Run(sta,first,"rotated certificate same endpoint",false,true);
        await Run(sta,unbound,"normal CA trust",true,true);
        var six=trustSix=new LoopStation();six.Multi();
        await six.Add("B","",reviewToken,v6:true);six.Begin();
        var n=six.Lines[0].Node;
        var row=NodeFile.Parse(FixtureYaml("Trial6","2600:1111:2222::1",n.Port,n.Auth,n.Obfs,65),[]).Single();
        var bound=row.Pending!.Confirm(six.Pins[0],true);
        await Run(six,bound,"IPv6 confirmed",true);
        int ipv4Hits=sta.Hits;
        six.Fail(0);
        await Run(six,bound,"IPv6 unavailable",false);
        Require(sta.Hits==ipv4Hits);
        Note("PASS no IPv4 fallback, independent targets");
        sta.Dispose();six.Dispose();
        Require(sta.Clean&&six.Clean&&UdpOwner(sta.Udp[0],true)==0&&Udp6Owner(six.Udp[0])==0);
    }
    async Task VerifyUpgrade(){
        Require(manager.Lab&&manager.Version==0&&manager.ImportPrevious());
        Require(manager.Version==1&&manager.Port==29915&&manager.Records.Count==2&&manager.PrivateSelected==1&&manager.Selected==0);
        Require(!link.Active&&!manager.Permitted&&manager.Records.All(r=>r.Value.Fingerprint==null&&!r.Value.Profile.Custom));
        await Cli("nodes");
        Require(!manager.ImportPrevious());
        Note("PASS 0.6 synthetic import retained id="+manager.Id(0)+" AI="+manager.Id(1)+" fresh keys, no approvals, second import blocked");
    }
}
