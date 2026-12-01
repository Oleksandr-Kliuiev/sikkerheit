using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Sikkerheit.Host.Operations;

// Local synthetic fixture only: traffic is pinned to loopback and the provided test CA. No remote credentials.
if (args.Length != 2) throw new InvalidOperationException("Usage: JournalProbe <test CA certificate> <synthetic organization UUID>");
using var certificate = X509CertificateLoader.LoadCertificateFromFile(args[0]);
var chain = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck };
chain.CustomTrustStore.Add(certificate);
using var handler = new SocketsHttpHandler
{
    AllowAutoRedirect = false,
    SslOptions = new() { CertificateChainPolicy = chain },
    ConnectCallback = async (_, ct) =>
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(IPAddress.Loopback, 18443, ct);
        return new NetworkStream(socket, ownsSocket: true);
    },
};
using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
var log = new S3SecurityLog(new S3LogOptions { Endpoint = "https://host.docker.internal:18443", Region = "eu-test-1",
    Bucket = "security-log", AccessKey = "sikkerheit-local-test", SecretKey = "sikkerheit-local-test-secret" }, http, TimeProvider.System);
var now = DateTimeOffset.UtcNow;
var record = new SecurityLogRecord(Guid.NewGuid(), "organization.disable", Guid.Parse(args[1]), "organization", args[1], now, "vps-lab-probe", null);
await log.AppendAsync(record, CancellationToken.None);
var records = await log.ReadSinceAsync(now.AddSeconds(-1), CancellationToken.None).ToListAsync(CancellationToken.None);
if (!records.Any(r => r.Id == record.Id)) throw new InvalidOperationException("The HTTPS journal did not replay its verified record");
Console.WriteLine(JsonSerializer.Serialize(new { record.Id, record.OccurredAt, appendVerified = true, replayVerified = true }));
