namespace DshProxy.Core;

// Instructions for applications, never proof that the client actually obeys them.
public sealed record EntryCare(string Scheme,string Identity,string BeforeStop,string Reconnect,
    string AfterExit,string ChangedPort="replace_settings",string ClientVerification="unknown")
{
    public static EntryCare Describe(bool automatic,bool secure,bool fixedKey){
        if(secure&&!automatic)throw new ArgumentException("Unknown transport");
        return new(secure?"https":"http",secure?"require_private_trust_and_pin":"none",
            secure?"stop_or_keep_pinned":"clear_proxy_or_close_app",
            fixedKey?(automatic?"same_desktop_and_process":"same_key_if_unchanged"):"replace_settings",
            secure?"replace_trust_pin_and_password":automatic||!fixedKey?"replace_settings":"check_port_and_owner_first");
    }
}
