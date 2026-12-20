using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace DshProxy.Specs;

public static class ProfileFixtures
{
    private const string IPv4 = "11.22.33.44";
    private const string IPv6 = "2600:1111:2222::1";
    private const string Sni = "sample.gateway.net";
    private const long MiB = 1024L * 1024L;

    public static string Eighteen(string pin, string auth, string obfs)
    {
        RequireHex(pin, nameof(pin));
        RequireHex(auth, nameof(auth));
        RequireHex(obfs, nameof(obfs));

        var yaml = new StringBuilder();
        yaml.Append("proxies:\n");

        var names = new HashSet<string>(StringComparer.Ordinal);
        var windows = new HashSet<string>(StringComparer.Ordinal);
        var downValues = new HashSet<int>();

        for (int i = 0; i < 18; i++)
        {
            int number = i + 1;
            string name = "tokyo-" + number.ToString("D2", CultureInfo.InvariantCulture);
            if (!names.Add(name))
                throw new InvalidOperationException("Duplicate fixture node name.");

            bool ipv6 = number is >= 8 and <= 10;
            bool noObfs = number >= 11;
            string server = ipv6 ? IPv6 : IPv4;
            int port = noObfs ? 8443 : 443;

            long initialStream = (1 + i) * MiB;
            long maxStream = (11 + i) * MiB;
            long initialConnection = (12 + i) * MiB;
            long maxConnection = (14 + i) * MiB;

            long min = MiB;
            long max = 32L * MiB;
            if (initialStream < min || initialStream > max ||
                maxStream < min || maxStream > max ||
                initialConnection < min || initialConnection > max ||
                maxConnection < min || maxConnection > max)
                throw new InvalidOperationException("Receive window out of range.");

            if (initialStream > maxStream || initialConnection > maxConnection)
                throw new InvalidOperationException("Initial receive window exceeds maximum.");

            if (initialConnection < initialStream || initialConnection < maxStream ||
                maxConnection < initialStream || maxConnection < maxStream)
                throw new InvalidOperationException("Connection receive window is smaller than stream window.");

            string windowKey = string.Join(",",
                initialStream.ToString(CultureInfo.InvariantCulture),
                maxStream.ToString(CultureInfo.InvariantCulture),
                initialConnection.ToString(CultureInfo.InvariantCulture),
                maxConnection.ToString(CultureInfo.InvariantCulture));
            if (!windows.Add(windowKey))
                throw new InvalidOperationException("Duplicate receive window combination.");

            int down = i % 2 == 0 ? 180 : 65;
            downValues.Add(down);

            yaml.Append("  - name: \"").Append(name).Append("\"\n");
            yaml.Append("    type: hysteria2\n");
            yaml.Append("    server: \"").Append(server).Append("\"\n");
            yaml.Append("    port: ").Append(port.ToString(CultureInfo.InvariantCulture)).Append("\n");
            yaml.Append("    password: \"").Append(auth).Append("\"\n");
            yaml.Append("    sni: \"").Append(Sni).Append("\"\n");
            yaml.Append("    skip-cert-verify: ").Append(noObfs ? "false" : "true").Append("\n");
            if (noObfs)
            {
                yaml.Append("    fingerprint: \"").Append(pin).Append("\"\n");
            }
            else
            {
                yaml.Append("    obfs: salamander\n");
                yaml.Append("    obfs-password: \"").Append(obfs).Append("\"\n");
            }
            yaml.Append("    down: ").Append(down.ToString(CultureInfo.InvariantCulture)).Append("\n");
            yaml.Append("    initial-stream-receive-window: ")
                .Append(initialStream.ToString(CultureInfo.InvariantCulture)).Append("\n");
            yaml.Append("    max-stream-receive-window: ")
                .Append(maxStream.ToString(CultureInfo.InvariantCulture)).Append("\n");
            yaml.Append("    initial-connection-receive-window: ")
                .Append(initialConnection.ToString(CultureInfo.InvariantCulture)).Append("\n");
            yaml.Append("    max-connection-receive-window: ")
                .Append(maxConnection.ToString(CultureInfo.InvariantCulture)).Append("\n");
        }

        if (names.Count != 18 || windows.Count != 18 || downValues.Count != 2)
            throw new InvalidOperationException("Fixture invariant failed.");

        return yaml.ToString();
    }

    private static void RequireHex(string value, string paramName)
    {
        if (string.IsNullOrEmpty(value))
            throw new ArgumentException("Value must be a non-empty hexadecimal string.", paramName);

        foreach (char c in value)
        {
            bool hex = (c >= '0' && c <= '9') ||
                       (c >= 'a' && c <= 'f') ||
                       (c >= 'A' && c <= 'F');
            if (!hex)
                throw new ArgumentException("Value must contain only hexadecimal characters.", paramName);
        }
    }
}
