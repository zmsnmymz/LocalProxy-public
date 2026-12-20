using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace DshProxy.Core;

public enum HostKind { Invalid, Domain, Loopback, Private, LinkLocal, Ula, IPv4, IPv6, Local }
public readonly partial record struct Host(string Name, int? Port, HostKind Kind)
{
    public bool Local => Kind is HostKind.Loopback or HostKind.Private or HostKind.LinkLocal or HostKind.Ula or HostKind.Local;
    [GeneratedRegex(@"^(?!-)[a-z0-9-]{1,63}(?<!-)$", RegexOptions.CultureInvariant)]
    private static partial Regex Label();
    [GeneratedRegex(@"^(0x[a-f0-9]+|[0-9]+)(\.(0x[a-f0-9]+|[0-9]+)){0,3}$", RegexOptions.CultureInvariant)]
    private static partial Regex AmbiguousNumber();

    public static Host Parse(string? input)
    {
        if (input is null || input.Length is 0 or > 320 || input.Any(c => c <= 32 || c >= 127)) return default;
        var s = input.ToLowerInvariant();
        if (s.Contains('%')) return default;
        var bracket = s.StartsWith('[');
        int? port = null;
        if (bracket || s.Count(c => c == ':') == 1)
        {
            int end = bracket ? s.IndexOf(']') : s.IndexOf(':');
            if (end < 1) return default;
            int slash = bracket ? end + 1 : end;
            if (slash < s.Length)
            {
                var raw = s[(slash+1)..];
                if (s[slash] != ':' || raw.Length is 0 or > 5 || !raw.All(char.IsAsciiDigit)
                    || !int.TryParse(raw, out var p) || p is < 1 or > 65535) return default;
                port = p;
            }
            s = s[(bracket ? 1 : 0)..end];
        }
        if (s.Contains(':'))
        {
            if (s.Contains('.') && !IsV4(s[(s.LastIndexOf(':')+1)..])) return default;
            if (!s.All(c => char.IsAsciiHexDigit(c) || c is ':' or '.') ||
                !IPAddress.TryParse(s, out var ip) || ip.AddressFamily != AddressFamily.InterNetworkV6) return default;
            if (ip.IsIPv4MappedToIPv6) return From4(ip.MapToIPv4(), port);
            var kind = ip.Equals(IPAddress.IPv6Loopback) ? HostKind.Loopback : ip.IsIPv6LinkLocal ?
                HostKind.LinkLocal : ip.IsIPv6UniqueLocal ? HostKind.Ula : HostKind.IPv6;
            return new(ip.ToString(), port, kind);
        }
        if (bracket) return default;
        if (s.EndsWith('.')) s = s[..^1];
        if (s.Length is 0 or > 253) return default;
        if (s.All(c => char.IsAsciiDigit(c) || c == '.'))
            return IsV4(s) ? From4(IPAddress.Parse(s), port) : default;
        if (!s.Split('.').All(Label().IsMatch) || AmbiguousNumber().IsMatch(s)) return default;
        return new(s, port, s is "localhost" or "local" or "lan" || s.EndsWith(".local", StringComparison.Ordinal) ||
            s.EndsWith(".lan", StringComparison.Ordinal) ? HostKind.Local : HostKind.Domain);
    }
    static bool IsV4(string s)
    {
        var parts = s.Split('.');
        return parts.Length == 4 && parts.All(x => x.Length is >= 1 and <= 3 &&
            (x == "0" || x[0] != '0') && x.All(char.IsAsciiDigit) && byte.TryParse(x, out _));
    }
    static Host From4(IPAddress ip, int? port)
    {
        var b = ip.GetAddressBytes();
        return new(ip.ToString(), port, (b[0], b[1]) switch
        {
            (127, _) => HostKind.Loopback,
            (10, _) or (172, >= 16 and <= 31) or (192, 168) => HostKind.Private,
            (169, 254) => HostKind.LinkLocal,
            _ => HostKind.IPv4
        });
    }
}
