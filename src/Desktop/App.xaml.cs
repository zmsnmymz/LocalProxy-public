using System.Windows;
using System.IO;

namespace DshProxy.Desktop;

public partial class App : Application
{
    internal static string OwnerName(bool lab)=>lab?@"Local\DshProxyV2.Isolated100":@"Local\DshProxyV2.Desktop.V100";
    Mutex? owner;
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if(e.Args is ["--v12-app"]){Shutdown(await CoexistenceFixture.Child());return;}
        if(e.Args is ["--v05-client"]){Shutdown(await Proxy.LoopStation.Child());return;}
        if(e.Args is ["--v23-peer"]){Shutdown(await SessionClients.Framework());return;}
        if((e.Args.Contains("--v22-client")||e.Args.Contains("--v23-entry"))&&(e.Args.Length!=1||
            Directory.Exists(DshProxy.Runtime.LocalStore.Home(true))||Directory.Exists(Path.Combine(AppContext.BaseDirectory,"smoke")))){
            Shutdown(2);return;
        }
        bool isolated=e.Args is ["--v100-isolated"];
        bool managed=e.Args is ["--v23-entry" or "--v22-client" or "--v20-bus" or "--v19-chain" or "--v18-secure" or "--v18-client" or "--v18-port" or "--v18-revoke" or "--v17-client" or "--v17-port" or "--v17-revoke" or "--v17-standard" or "--v16-session" or "--v16-port" or "--v15-curl" or "--v14-routes" or "--v13-stop" or "--v13-paths" or "--v13-keys" or "--v13-upgrade" or "--v12-coexist" or "--v09-entry" or "--v08-download" or "--v07-create" or "--v07-trust" or "--v07-fault" or "--v07-upgrade" or "--v06-first" or "--v06-suite" or
            "--v06-s01" or "--v06-s02" or "--v06-s03" or "--v06-s04" or "--v06-s05" or "--v06-s06" or "--v06-s07" or "--v06-s10" or "--v06-vault" or "--v06-reopen" or "--v06-crash" or "--v06-recovered" or "--v06-missingkey"];
        // Never turn a stale lab shortcut into an ordinary personal session.
        if(!isolated&&e.Args.Any(a=>a.EndsWith("-isolated",StringComparison.OrdinalIgnoreCase))){Shutdown(2);return;}
        bool routeTest=e.Args is ["--v05-first" or "--v05-test" or "--v05-crash" or "--v05-resume" or "--v05-cost" or "--v05-missing" or "--v05-exit"];
        bool liveTest=e.Args.Length==1 && e.Args[0]=="--verify-live";
        bool soakTest=e.Args is ["--soak-check"];
        bool gameReview=e.Args is ["--game-cost"] or ["--game-views"];
        bool smoke=managed||routeTest||liveTest||soakTest||gameReview||e.Args.Contains("--smoke");
        ShutdownMode=ShutdownMode.OnExplicitShutdown;
        try
        {
            if(!smoke)
            {
                owner=new Mutex(true,OwnerName(isolated),out var first);
                if(!first){MessageBox.Show("程序已启动，请从任务栏或托盘打开。","DshProxy");Shutdown();return;}
            }
            var w=new Shell();
            MainWindow=w;
            if(smoke)
            {
                if(managed)await w.VerifyShared(e.Args[0]);
                else if(routeTest)await w.VerifyPersonal(e.Args[0]);
                else if(gameReview)await w.VerifyGame(e.Args[0]=="--game-views");
                else if(liveTest)await w.VerifyLive();
                else if(soakTest)await w.VerifySoak();
                else w.ValidateScreens();
                Shutdown(0);
                return;
            }
            ShutdownMode=ShutdownMode.OnMainWindowClose;
            w.ActivateOwner(isolated);
            w.EnableTray();
            w.Show();
            if(e.Args is ["--soak",var text] && int.TryParse(text,out int minutes) && minutes is >=1 and <=4320)
                await w.RunSoak(TimeSpan.FromMinutes(minutes));
        }
        catch(Exception ex)
        {
            if(smoke) File.WriteAllText(Path.Combine(AppContext.BaseDirectory,e.Args is ["--v07-create"]?"create-error.txt":"smoke-error.txt"),managed||liveTest||routeTest?ex.GetType().Name+" "+ex.StackTrace:ex.ToString());
            else MessageBox.Show("程序未能启动，请检查随包策略与运行文件。\n"+ex.GetType().Name,"DshProxy");
            Shutdown(1);
        }
    }
    protected override void OnExit(ExitEventArgs e){owner?.Dispose();base.OnExit(e);}
}
