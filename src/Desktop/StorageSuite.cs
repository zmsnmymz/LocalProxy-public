using System.Net;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using DshProxy.Core;
using DshProxy.Runtime;
using DshProxy.Desktop.Proxy;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop;
public partial class Shell
{
    async Task StorageSuite(string mode){
        Require(manager.Lab&&!link.Active&&OwnedCore.Running==0);
        var s=manager.Store!;
        var dir=LocalStore.Home(true);
        Note($"0.15.0 {mode} state={s.State} version={s.Book.Head} nodes={s.Items.Count} disconnected");
        var info=await Cli("status");Code(info,"ok");
        Code(await Cli("rescue","restore"),"writer_busy");
        if(mode=="--v06-missingkey"){
            Require(s.Book.Vault.Count==2);
            var item=s.Book.Vault.First();
            var old=item.Value;old[0]^=127;
            s.Begin("simulated-missing-key");s.Outcome("simulated-missing-key","fixture");
            Note("PASS isolated invalid key created for next offline load");return;
        }
        if(mode=="--v06-vault"){
            Require(s.Book.Head==0);
            string auth=SwitchCore.RandomHex();
            var yaml="proxies:\n"+
                $"  - name: sample1\n    type: hysteria2\n    server: one.gateway.net\n    port: 443\n    password: '{auth}'\n    sni: one.gateway.net\n    skip-cert-verify: false\n"+
                $"  - {{name: sample2, type: hysteria2, server: two.gateway.net, port: 443, password: '{auth}', sni: two.gateway.net, obfs: salamander, obfs-password: '{auth}'}}\n"+
                $"  - {{name: sample2, type: hysteria2, server: three.gateway.net, port: 443, password: '{auth}', sni: three.gateway.net}}\n"+
                $"  - {{name: duplicate, type: hysteria2, server: one.gateway.net, port: 443, password: '{auth}', sni: one.gateway.net}}\n"+
                $"  - {{name: trust, type: hysteria2, server: four.gateway.net, port: 443, password: '{auth}', sni: four.gateway.net, skip-cert-verify: true}}\n"+
                "  - {name: invalid, type: hysteria2, server: five.gateway.net, port: 443}\n"+
                "  - {name: unsupported, type: other}\nexternal-controller: ignore\nrules: [MATCH,DIRECT]\n";
            var parsed=NodeFile.Parse(yaml,[]);
            Note("yaml rows "+string.Join(",",parsed.Select(x=>x.Code)));
            var good=parsed.Where(x=>x.Code=="ok").ToArray();
            Require(good.Length==2&&parsed.Count==7&&good[1].Node!.Obfs==auth&&parsed.Any(x=>x.Code=="trust"));
            var view=new ImportPicker(parsed.Select(r=>(r.Index,r.Node?.Name??"合成条目",r.Code,r.Dedicated)).ToArray()){Owner=this,
                WindowStartupLocation=WindowStartupLocation.Manual,Left=-20500,Top=-20500,ShowActivated=false,ShowInTaskbar=false};
            view.Show();view.UpdateLayout();Require(view.Selected.Length==0);view.Close();
            Note("WPF preview opened 7 rows, initial selection empty");
            Require(manager.Stage(parsed,[good[0].Index])&&s.Book.Head==0&&manager.Nodes.Count==0);
            var batch=Value(Body(await Cli("nodes")).GetProperty("import"),"batch");
            string plan=await PreviewAction("import","--batch",batch);
            Code(await Commit(plan,"import01"),"saved_offline");
            Require(manager.Nodes.Count==1&&manager.Nodes[0].Auth==auth);
            var inputs=Enumerable.Range(0,35).Select(n=>new{name="node"+n,type="hysteria2",server="json"+n+".gateway.net",
                port=443,password=auth,sni="json"+n+".gateway.net",dedicated=true}).ToArray();
            var parsedJson=NodeFile.Parse(Request.Json(new{version=1,nodes=inputs}),manager.Nodes);
            Note("json rows "+string.Join(",",parsedJson.GroupBy(x=>x.Code).Select(x=>x.Key+"="+x.Count())));
            Require(parsedJson.Count==35&&parsedJson.Count(x=>x.Code=="ok")==31&&parsedJson.Count(x=>x.Code=="limit")==4);
            var ai=parsedJson.First(r=>r.Code=="ok");Require(ai.Dedicated);
            Require(manager.Stage(parsedJson,[ai.Index])&&manager.Import(manager.Batch!.Id));
            var once=Proxy.Coordinator.New(good[1].Node!,false,false);
            Require(manager.Edit([..manager.Records,once],manager.Id(0),manager.Id(1),29915));
            Require(manager.Records.Count==3&&s.Items.Count==2);
            var state=await Cli("nodes");var raw=state.GetRawText();
            Require(!raw.Contains(auth)&&!raw.Contains("gateway.net")&&!raw.Contains("sample1"));
            foreach(var file in Directory.GetFiles(dir).Where(f=>f.EndsWith(".bin"))){
                var bytes=File.ReadAllBytes(file);
                foreach(var e in new Encoding[]{Encoding.ASCII,Encoding.Unicode}){
                    var content=e.GetString(bytes);Require(!content.Contains(auth)&&!content.Contains("gateway.net"));
                }
            }
            Note($"PASS S08 persisted general={manager.Id(0)} dedicated={manager.Id(1)} sessionOnly={manager.Id(2)} version={manager.Version} port={manager.Port} no secrets in agent reply or stored files");
            Nav.SelectedIndex=1;Picture("vault");
        }else if(mode=="--v06-reopen"){
            Require(s.State=="ok"&&manager.Records.Count==2&&manager.Port==29915&&manager.PrivateSelected==1&&manager.Selected==0);
            Note($"PASS reopened general={manager.Id(0)} dedicated={manager.Id(1)} port={manager.Port} version={manager.Version} sessionOnly absent");
            var first=manager.Records[0];var second=manager.Records[1];var old=s.Profile;
            var x=first.Value;
            var updated=Proxy.Coordinator.New(PersonalNode.Create(x.Name,x.Server,x.Port.ToString(),SwitchCore.RandomHex(),x.Sni,x.Obfs),false,true,first.Id);
            Require(manager.Edit([updated,second],first.Id,second.Id,29915));
            Require(!s.Book.Vault.ContainsKey(first.Key)&&s.Resolve(old).Count==1&&s.Resolve(old)[0].Id==second.Id);
            var prior=s.Profile;
            Require(manager.Edit([updated],first.Id,null,29915));
            Require(!s.Book.Vault.ContainsKey(second.Key)&&s.Resolve(old).Count==0&&s.Resolve(prior).Count==1&&!s.Available().Contains(old.Version));
            Code(await Cli("plan","--version",manager.Version.ToString(),"--action","rollback","--revision",old.Version.ToString()),"invalid_revision");
            Note("PASS rekey same ID, revoked key unreachable, forgotten slot unreachable through old revisions");
            int saved=manager.Version;
            var index=Path.Combine(dir,"index.bin");
            using(var locked=new FileStream(index,FileMode.Open,FileAccess.Read,FileShare.Read)){
                Require(!manager.Edit([updated],first.Id,null,29916));
            }
            Require(manager.Version==saved&&manager.Port==29915);
            Note("PASS real file sharing violation at atomic replace, head and port unchanged");
            Require(manager.Edit([updated],first.Id,null,29917));
            Require(manager.Edit([updated],first.Id,null,29918));
            Note("PASS saved valid revisions after disk error "+manager.Version);
        }else if(mode=="--v06-crash"){
            Require(s.State=="ok"&&manager.Version==0&&s.Items.Count==0);
            var saved=Proxy.Coordinator.New(PersonalNode.Create("sample1","one.gateway.net","443",SwitchCore.RandomHex(),"one.gateway.net",""),false,true);
            Require(manager.Edit([saved],saved.Id,null,29917));
            Require(manager.Edit([saved],saved.Id,null,29918));
            Note("S09 isolated baseline committed two offline revisions, selected="+saved.Id);
            var plan=await PreviewAction("deny","--domain","ordinary.invalid","--kind","exact");
            Require(manager.Approve(plan,"cli"));
            s.Begin("interruption");
            Note("S09 pending flushed; approved plan in memory only; terminate this isolated test process");
            using var self=Process.GetCurrentProcess();self.Kill();
        }else{
            Require(s.State=="ok"&&!link.Active&&s.Items.Count==1&&!manager.Permitted&&s.Interrupted==null);
            Code(await Cli("apply","--plan","old","--requestId","old1"),"unknown_plan");
            Require(s.Book.Recent.First().Code=="restored");
            Note("PASS S09 after CLI rescue, clean offline generation with new revision "+manager.Version+" stable="+manager.Id(0)+" no grant");
            Picture("restored");
        }
    }
}
