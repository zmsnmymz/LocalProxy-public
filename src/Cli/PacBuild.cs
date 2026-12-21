using DshProxy.Core;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace DshProxy.Cli;

internal static class PacBuild
{
    const string Schema = "pac-build.v1";

    static int Fail(string code, int status = 2)
    {
        Console.Write(JsonSerializer.Serialize(new {schema=Schema, ok=false, code, data=(object?)null}) + "\n");
        return status;
    }

    // Console pipes do not consistently support cancellation of a pending read.
    // A bounded background read belongs to this single CLI invocation only.
    static byte[] ReadInput()
    {
        if (!Console.IsInputRedirected) throw new InvalidDataException();
        byte[] buffer = new byte[StaticPac.MaxBytes + 1];
        int size = 0;
        bool complete = false;
        var reader = new Thread(() => {
            try {
                using var input = Console.OpenStandardInput();
                while (size < buffer.Length) {
                    int count = input.Read(buffer, size, buffer.Length-size);
                    if (count == 0) { complete = true; break; }
                    size += count;
                }
            } catch (Exception) { }
        }) { IsBackground = true };
        reader.Start();
        if (!reader.Join(3000)) throw new TimeoutException();
        if (!complete || size == 0) throw new InvalidDataException();
        return buffer[..size];
    }

    public static int Run(string[] args)
    {
        if (args is not ["pac-build","--port",_,"--json"] &&
            args is not ["pac-build","--port",_,"--json","--overlay-stdin"]) return Fail("invalid_arguments");
        var value = args[2];
        if (value.Length is < 4 or > 5 || value[0]=='0' || !value.All(char.IsAsciiDigit) ||
            !int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int port) || port is < 1024 or > 65535)
            return Fail("invalid_port");
        bool overlay = args.Length == 5;
        try {
            string pac = overlay ? StaticPac.Compile(port,ReadInput()) : StaticPac.Compile(port);
            byte[] body = Encoding.UTF8.GetBytes(pac);
            Console.Write(JsonSerializer.Serialize(new { schema=Schema, ok=true, code="ok", data=new {
                pacBase64=Convert.ToBase64String(body), sha256=Convert.ToHexString(SHA256.HashData(body)),
                bytes=body.Length, port, policy=StaticPac.PolicyVersion, overlay
            }}) + "\n");
            return 0;
        } catch (TimeoutException) { return Fail("input_timeout"); }
        catch (Exception e) when (overlay && e is InvalidDataException or JsonException or InvalidOperationException) {
            return Fail("invalid_overlay");
        }
        catch (Exception) { return Fail("build_failed",1); }
    }
}
