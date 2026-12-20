namespace DshProxy.Core;

// Select by the EXE's exact file version first. No path discovery, nearest
// version, or independent allowlists of interchangeable executable/DLL hashes.
public static class EdgePair
{
    public const string Supported="159.0.4402.55、159.0.4402.72";
    sealed record Pair(string Executable,string Library);
    static readonly Dictionary<string,Pair> Builds=new(StringComparer.Ordinal){
        ["159.0.4402.55"]=new("16A60FD58DC3AF1437ACD28130F0B14E5BDEFFB270AB2BEBF2BE5B40CDF7FF43",
            "3D6AFD3CF1F3ACA01482162A7BCA5BB1ABB258F7163264FC6F3ED4EB10695186"),
        ["159.0.4402.72"]=new("1960E0E7094E8096FFB55AD6CE80CACE4CBACC1F7374425E712C5BB2920FDF88",
            "3AB0E5B509CB9D98ACDA4D144048AD60EB663D365AF7494ED9DECE8D133BFB45")
    };
    public static bool Known(string? version)=>version!=null&&Builds.ContainsKey(version);
    public static bool MatchesImage(string version,string hash)=>
        Builds.TryGetValue(version,out var pair)&&pair.Executable==hash;
    public static string Match(string? executableVersion,string? executableHash,string? libraryVersion,string? libraryHash){
        if(executableVersion==null||!Builds.TryGetValue(executableVersion,out var pair))return "version_unsupported";
        if(executableHash!=pair.Executable)return "executable_hash";
        if(libraryVersion!=executableVersion)return "library_version";
        return libraryHash==pair.Library?"ok":"library_hash";
    }
}
