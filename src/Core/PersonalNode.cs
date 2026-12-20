using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Serialization;

namespace DshProxy.Core;

public sealed class PersonalNode
{
    const int MaxNameLength = 128;
    const int MaxHostLength = 253;
    const int MaxAuthLength = 512;
    const int MaxObfsLength = 512;

    PersonalNode(string name, string server, int port, string auth, string sni, string obfs)
    {
        Name = name;
        Server = server;
        Port = port;
        Auth = auth;
        Sni = sni;
        Obfs = obfs;
    }

    public string Name { get; }
    public string Server { get; }
    public int Port { get; }
    [JsonIgnore] public string Auth { get; }
    public string Sni { get; }
    [JsonIgnore] public string Obfs { get; }

    [JsonIgnore] public string? Fingerprint {get;private init;}
    [JsonIgnore] public TransportProfile Profile {get;private init;}=new();
    public string Family=>IPAddress.TryParse(Server,out var ip)?ip.AddressFamily==AddressFamily.InterNetworkV6?"IPv6":"IPv4":"hostname";
    public string Trust=>Fingerprint==null?"strict_tls":"certificate_sha256";
    public string LocalSummary()=>Name+" · "+Family+" · "+(Family=="IPv6"?"["+Server+"]":Server)+":"+Port+
        " · SNI "+Sni+" · "+(Obfs.Length>0?"Salamander":"无混淆")+" · "+(Profile.Down is int rate?rate+" Mbps":"默认下载档")+
        (Profile.Up is int up?" · 上传 "+up+" Mbps":"")+
        (Profile.Values().Skip(2).Any(v=>v!=null)?" · 流 / 连接窗口（字节，— 为默认） "+
            string.Join(" / ",Profile.Values().Skip(2).Select(v=>v?.ToString(CultureInfo.InvariantCulture)??"—")):"");
    public string Variant()=>string.Join("/",Server.ToLowerInvariant(),Port.ToString(CultureInfo.InvariantCulture),
        Sni.ToLowerInvariant(),Fingerprint??"system",Obfs.Length==0?"plain":"obfs",string.Join(",",Profile.Values()));
    public static PersonalNode Create(string name, string server, string port, string auth, string sni, string obfs)
        =>Create(name,server,port,auth,sni,obfs,null,null);
    public static PersonalNode Create(string name, string server, string port, string auth, string sni, string obfs,
        string? fingerprint,TransportProfile? profile)
    {
        var checkedName = ValidateName(name);
        var checkedServer = ValidateServer(server);
        var checkedPort = ValidatePort(port);
        var checkedAuth = ValidateAuth(auth);
        var checkedSni = ValidateSni(sni);
        var checkedObfs = ValidateObfs(obfs);
        return new PersonalNode(checkedName, checkedServer, checkedPort, checkedAuth, checkedSni, checkedObfs){
            Fingerprint=fingerprint==null?null:TransportProfile.NormalizePin(fingerprint),
            Profile=profile==null?new():TransportProfile.Parse(profile.Values().Select(x=>x?.ToString(CultureInfo.InvariantCulture)).ToArray())
        };
    }

    public override string ToString() => "个人节点";

    static string ValidateName(string name)
    {
        if (name is null || name.Length == 0 || name.Length > MaxNameLength) throw new ArgumentException("名称无效");
        if (string.IsNullOrWhiteSpace(name)) throw new ArgumentException("名称无效");
        for (var i = 0; i < name.Length; i++)
        {
            var c = name[i];
            if (char.IsHighSurrogate(c))
            {
                if (i + 1 >= name.Length || !char.IsLowSurrogate(name[i + 1]))
                    throw new ArgumentException("名称无效");
                if (IsForbiddenNameCategory(CharUnicodeInfo.GetUnicodeCategory(name, i)))
                    throw new ArgumentException("名称无效");
                i++;
                continue;
            }
            if (char.IsLowSurrogate(c) || IsForbiddenNameCategory(char.GetUnicodeCategory(c)))
                throw new ArgumentException("名称无效");
        }
        return name;
    }

    static bool IsForbiddenNameCategory(UnicodeCategory category) =>
        category is UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.Surrogate
            or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator;

    static string ValidateServer(string server)
    {
        if (server is null || server.Length == 0 || server.Length > MaxHostLength)
            throw new ArgumentException("服务器地址无效");
        foreach (var c in server)
            if (char.IsControl(c) || char.IsWhiteSpace(c) || c is '\u2028' or '\u2029')
                throw new ArgumentException("服务器地址无效");
        if (server.Contains(':'))
        {
            if (!IsPublicCanonicalIpv6(server)) throw new ArgumentException("服务器地址无效");
            return server;
        }
        if (server.All(c => char.IsAsciiDigit(c) || c == '.'))
        {
            if (!IsPublicCanonicalIpv4(server)) throw new ArgumentException("服务器地址无效");
            return server;
        }
        if (!IsValidDns(server)) throw new ArgumentException("服务器地址无效");
        return server;
    }

    static int ValidatePort(string port)
    {
        if (port is null || port.Length is < 1 or > 5 || port[0] == '0') throw new ArgumentException("端口无效");
        foreach (var c in port)
            if (!char.IsAsciiDigit(c)) throw new ArgumentException("端口无效");
        if (!int.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out var value) || value is < 1 or > 65535)
            throw new ArgumentException("端口无效");
        return value;
    }

    static string ValidateAuth(string auth)
    {
        if (auth is null || auth.Length == 0 || auth.Length > MaxAuthLength) throw new ArgumentException("认证凭据无效");
        if (string.IsNullOrWhiteSpace(auth) || ContainsLineOrControl(auth))
            throw new ArgumentException("认证凭据无效");
        return auth;
    }

    static string ValidateSni(string sni)
    {
        if (sni is null || sni.Length == 0 || sni.Length > MaxHostLength || !IsValidDns(sni))
            throw new ArgumentException("服务器名称无效");
        return sni;
    }

    static string ValidateObfs(string obfs)
    {
        if (obfs is null || obfs.Length > MaxObfsLength) throw new ArgumentException("混淆凭据无效");
        if (obfs.Length == 0) return obfs;
        if (string.IsNullOrWhiteSpace(obfs) || ContainsLineOrControl(obfs))
            throw new ArgumentException("混淆凭据无效");
        return obfs;
    }

    static bool ContainsLineOrControl(string value)
    {
        foreach (var c in value)
        {
            if (char.IsControl(c) || c is '\u2028' or '\u2029') return true;
            var category = char.GetUnicodeCategory(c);
            if (category is UnicodeCategory.Control or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
                return true;
        }
        return false;
    }

    static bool IsValidDns(string value)
    {
        if (value.Length is < 3 or > MaxHostLength) return false;
        if (value[0] == '.' || value[^1] == '.') return false;
        var labels = value.Split('.');
        if (labels.Length < 2) return false;
        foreach (var label in labels)
        {
            if (label.Length is < 1 or > 63) return false;
            if (label[0] == '-' || label[^1] == '-') return false;
            foreach (var c in label)
                if (!(char.IsAsciiLetterOrDigit(c) || c == '-')) return false;
            var punycode = label.StartsWith("xn--", StringComparison.OrdinalIgnoreCase);
            if (label.Length >= 4 && label[2] == '-' && label[3] == '-' && !punycode) return false;
            if (punycode && !IsValidPunycode(label)) return false;
        }
        var tld = labels[^1];
        if (tld.Length < 2) return false;
        if (!tld.All(char.IsAsciiLetter) && !tld.StartsWith("xn--", StringComparison.OrdinalIgnoreCase)) return false;
        if (labels.All(IsNumericLabel)) return false;
        return !IsLocalOrReservedName(value.ToLowerInvariant());
    }

    static bool IsValidPunycode(string label)
    {
        var lower = label.ToLowerInvariant();
        if (lower.Length <= 4 || lower[4] == '-' || lower[^1] == '-') return false;
        try
        {
            var idn = new IdnMapping();
            var unicode = idn.GetUnicode(lower);
            if (unicode.Length == 0 || unicode.Contains('.')) return false;
            foreach (var c in unicode)
            {
                if (char.IsControl(c) || char.IsWhiteSpace(c)) return false;
                var category = char.GetUnicodeCategory(c);
                if (category is not (UnicodeCategory.UppercaseLetter or UnicodeCategory.LowercaseLetter
                    or UnicodeCategory.OtherLetter or UnicodeCategory.DecimalDigitNumber
                    or UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark
                    or UnicodeCategory.EnclosingMark)) return false;
            }
            return string.Equals(idn.GetAscii(unicode), lower, StringComparison.OrdinalIgnoreCase);
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    static bool IsNumericLabel(string label)
    {
        if (label.All(char.IsAsciiDigit)) return true;
        return label.Length > 2 && label.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
            label[2..].All(char.IsAsciiHexDigit);
    }

    static bool IsLocalOrReservedName(string lower)
    {
        if (lower is "example.com" or "example.org" or "example.net" ||
            lower.EndsWith(".example.com", StringComparison.Ordinal) ||
            lower.EndsWith(".example.org", StringComparison.Ordinal) ||
            lower.EndsWith(".example.net", StringComparison.Ordinal)) return true;
        if (lower.EndsWith(".localhost", StringComparison.Ordinal)) return true;
        var tld = lower[(lower.LastIndexOf('.') + 1)..];
        return tld is "localhost" or "local" or "lan" or "internal" or "localdomain" or "home" or "corp"
            or "intranet" or "private" or "invalid" or "test" or "example" or "onion" or "arpa" or "alt";
    }

    static bool IsPublicCanonicalIpv4(string value)
    {
        var parts = value.Split('.');
        if (parts.Length != 4) return false;
        var bytes = new byte[4];
        for (var i = 0; i < 4; i++)
        {
            var part = parts[i];
            if (part.Length is < 1 or > 3) return false;
            if (part.Length > 1 && part[0] == '0') return false;
            foreach (var c in part)
                if (!char.IsAsciiDigit(c)) return false;
            if (!byte.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out bytes[i])) return false;
        }
        return IsPublicIpv4(bytes);
    }

    internal static bool IsPublicIpv4(byte[] b)
    {
        if (b[0] is 0 or 10 or 127) return false;
        if (b[0] == 100 && b[1] is >= 64 and <= 127) return false;
        if (b[0] == 169 && b[1] == 254) return false;
        if (b[0] == 172 && b[1] is >= 16 and <= 31) return false;
        if (b[0] == 192 && b[1] == 168) return false;
        if (b[0] == 192 && b[1] == 0 && b[2] is 0 or 2) return false;
        if (b[0] == 192 && b[1] == 88 && b[2] == 99) return false;
        if (b[0] == 192 && b[1] == 31 && b[2] == 196) return false;
        if (b[0] == 192 && b[1] == 52 && b[2] == 193) return false;
        if (b[0] == 192 && b[1] == 175 && b[2] == 48) return false;
        if (b[0] == 198 && b[1] is 18 or 19) return false;
        if (b[0] == 198 && b[1] == 51 && b[2] == 100) return false;
        if (b[0] == 203 && b[1] == 0 && b[2] == 113) return false;
        if (b[0] >= 224) return false;
        return true;
    }

    internal static bool IsPublicCanonicalIpv6(string value)
    {
        if (value.Length is < 2 or > 45) return false;
        if (value.Contains('.') || value.Contains('%') || value.Contains('[') || value.Contains(']')) return false;
        foreach (var c in value)
            if (!(char.IsAsciiHexDigit(c) || c == ':')) return false;
        if (!IPAddress.TryParse(value, out var address) || address.AddressFamily != AddressFamily.InterNetworkV6)
            return false;
        if (!string.Equals(address.ToString(), value, StringComparison.Ordinal)) return false;
        var b = address.GetAddressBytes();
        if ((b[0] & 0xE0) != 0x20) return false;
        if (b[0] == 0x20 && b[1] == 0x01 && b[2] <= 0x01) return false;
        if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8) return false;
        if (b[0] == 0x20 && b[1] == 0x02) return false;
        if (b[0] == 0x3f && (b[1] == 0xfe || (b[1] == 0xff && (b[2] & 0xF0) == 0))) return false;
        return true;
    }
}
