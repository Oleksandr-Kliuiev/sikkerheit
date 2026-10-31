using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.PilotNetwork;

if (args is ["--self-test", var testOutput]) return await SelfTests.Run(testOutput);
try
{
    if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64 || args.Length is < 12 or > 16 || args.Length % 2 != 0) throw new ArgumentException();
    var options = new Dictionary<string, string>(StringComparer.Ordinal);
    var allowed = new[] { "--run-root", "--run-id", "--installation-id", "--certificate-pem", "--private-key-pem", "--certificate-sha256", "--maximum-seconds", "--resume" };
    for (var i = 0; i < args.Length; i += 2) if (!allowed.Contains(args[i]) || !options.TryAdd(args[i], args[i + 1])) throw new ArgumentException();
    var run = Guid.ParseExact(options["--run-id"], "D"); if (run == Guid.Empty) throw new ArgumentException();
    var root = Path.GetFullPath(options["--run-root"]);
    if (!string.Equals(root, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SikkerheitLabAccess", "pilotnetwork-" + run.ToString("N")), StringComparison.OrdinalIgnoreCase)) throw new ArgumentException();
    var seconds = int.Parse(options.GetValueOrDefault("--maximum-seconds", "1800")); if (seconds is < 30 or > 21600) throw new ArgumentException();
    var resume = options.GetValueOrDefault("--resume", "false") switch { "true" => true, "false" => false, _ => throw new ArgumentException() };
    using var store = new LabStore(root, resume);
    var certPath = options["--certificate-pem"]; var keyPath = options["--private-key-pem"];
    foreach (var path in new[] { certPath, keyPath })
    {
        LabStore.AssertPrivateWindows(new FileInfo(path));
        if (!Path.IsPathFullyQualified(path) || new FileInfo(path).Length > 65536) throw new ArgumentException();
        for (FileSystemInfo? item = new FileInfo(path); item is not null; item = item is DirectoryInfo dir ? dir.Parent : ((FileInfo)item).Directory)
            if ((item.Attributes & FileAttributes.ReparsePoint) != 0) throw new ArgumentException();
    }
    var expectedCert = options["--certificate-sha256"];
    if (!Wire.Hex(expectedCert) || Wire.Hash(File.ReadAllBytes(certPath)) != expectedCert) throw new ArgumentException();
    using var certificate = X509Certificate2.CreateFromPemFile(certPath, keyPath);
    if (!certificate.HasPrivateKey || certificate.NotBefore.ToUniversalTime() > DateTime.UtcNow || certificate.NotAfter.ToUniversalTime() <= DateTime.UtcNow) throw new ArgumentException();
    var priorPort = 0;
    if (resume)
    {
        var marker = Wire.Parse(store.ReadOwn("run.private.json", 16384));
        if (Wire.Text(marker, "runId") != run.ToString("D") || Wire.Text(marker, "installationId") != options["--installation-id"] || Wire.Text(marker, "certificateSha256") != expectedCert) throw new ArgumentException();
        priorPort = (int)Wire.Number(marker, "port", 1024, 65535);
    }
    using var protocol = new LabProtocol(store, options["--installation-id"]);
    await using var server = new HttpsIntake(certificate, protocol, priorPort);
    if (!resume) store.WriteNew("run.private.json", JsonSerializer.SerializeToUtf8Bytes(new { runId = run.ToString("D"), installationId = options["--installation-id"], certificateSha256 = expectedCert, port = server.Port }));
    Console.WriteLine(JsonSerializer.Serialize(new { status = "lab_listener_started", origin = server.Origin, port = server.Port, maximumSeconds = seconds, installedAgentQualified = false, nativeFaultMatrixQualified = false, osTrustModified = false }));
    using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
    while (!lifetime.IsCancellationRequested)
    {
        var read = ReadCommand(Console.In, lifetime.Token);
        var winner = await Task.WhenAny(read, Task.Delay(Timeout.InfiniteTimeSpan, lifetime.Token));
        if (winner != read) break;
        string? text; try { text = await read; } catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { break; }
        if (text is null) break;
        try
        {
            var command = Wire.Parse(Encoding.UTF8.GetBytes(text));
            if (Wire.Text(command, "command") == "stop") { Wire.Fields(command, ["command"]); break; }
            Console.WriteLine(JsonSerializer.Serialize(protocol.Control(command)));
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or JsonException or IOException)
        { Console.WriteLine("{\"status\":\"control_refused\",\"nativeFaultMatrixQualified\":false}"); }
    }
    await server.DisposeAsync();
    Console.WriteLine(JsonSerializer.Serialize(new { status = "lab_listener_stopped", snapshot = protocol.Snapshot(), transport = server.TransportSnapshot, installedAgentQualified = false }));
    return 0;
}
catch (Exception e) when (e is ArgumentException or KeyNotFoundException or FormatException or InvalidOperationException or IOException or System.Security.Cryptography.CryptographicException or JsonException)
{
    Console.WriteLine(JsonSerializer.Serialize(new { status = "lab_listener_refused", errorClass = e.GetType().Name, installedAgentQualified = false, nativeFaultMatrixQualified = false }));
    return 2;
}

static async Task<string?> ReadCommand(TextReader reader, CancellationToken ct)
{
    var text = new StringBuilder(); var character = new char[1];
    while (text.Length <= 4096)
    {
        var count = await reader.ReadAsync(character.AsMemory(), ct);
        if (count == 0) return text.Length == 0 ? null : text.ToString();
        if (character[0] == '\n') return text.ToString();
        if (character[0] != '\r') text.Append(character[0]);
    }
    throw new ArgumentException("Control line bound");
}
