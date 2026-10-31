using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sikkerheit.Agent.Protocol;

namespace Sikkerheit.PilotNetwork;

internal static class SelfTests
{
    internal static async Task<int> Run(string output)
    {
        if (OperatingSystem.IsWindows()) throw new ArgumentException("This portable model run does not qualify Windows; native execution needs its own reviewed scope");
        var directory = Path.GetFullPath(output); if (Directory.Exists(directory)) throw new ArgumentException("Fresh self-test output required");
        Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var checks = new List<string>();
        void Check(bool value, string name) { if (!value) throw new InvalidOperationException(name); checks.Add(name); }
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var caRequest = new CertificateRequest("CN=Sikkerheit local model memory root", caKey, HashAlgorithmName.SHA256);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        using var tlsKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest("CN=localhost", tlsKey, HashAlgorithmName.SHA256);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, true));
        var san = new SubjectAlternativeNameBuilder(); san.AddDnsName("localhost"); san.AddIpAddress(IPAddress.Loopback); leafRequest.CertificateExtensions.Add(san.Build());
        using var publicLeaf = leafRequest.Create(ca, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(30), RandomNumberGenerator.GetBytes(16));
        using var leaf = publicLeaf.CopyWithPrivateKey(tlsKey);
        var installation = Guid.NewGuid().ToString("D");
        using var identityKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var jwk = PublicKeyJwk.FromParameters(identityKey.ExportParameters(false));
        var storeRoot = Path.Combine(directory, "store");
        string scanId; string bodyHash; long sequence;
        using (var store = new LabStore(storeRoot, false))
        using (var protocol = new LabProtocol(store, installation))
        await using (var server = new HttpsIntake(leaf, protocol))
        {
            using var untrusted = new HttpClient { BaseAddress = server.Origin, Timeout = TimeSpan.FromSeconds(3) };
            var refused = false;
            try { using var ignored = await untrusted.PostAsync("/api/v1/agent/challenges", new StringContent("{\"purpose\":\"enroll\"}", Encoding.UTF8, "application/json")); }
            catch (HttpRequestException) { refused = true; }
            Check(refused, "system_default_rejects_untrusted_model_ca_without_os_trust_write");
            using var client = Client(server.Origin, ca);
            var model = new ModelClient(client, identityKey, jwk, installation);
            var pending = await model.Pending(); Check(pending.Status == 201, "real_tls_ecdsa_fresh_pending_enrollment");
            var waiting = await model.Claim(); Check(waiting.Status == 202, "pending_identity_requires_explicit_local_approval");
            protocol.Control(Command("approve_pending")); var claimed = await model.Claim();
            Check(claimed.Status == 201, "explicit_approval_real_signed_claim"); model.Device = claimed.Json["deviceId"]!.GetValue<string>();
            await model.Session();
            var configuration = await model.CheckIn(); Check(configuration.Status == 200, "real_session_signature_and_check_in_configuration");
            File.WriteAllBytes(Path.Combine(directory, "configuration.model.json"), configuration.Bytes);
            var initial = model.Batch(); scanId = initial.Id; sequence = 1; bodyHash = Wire.Hash(initial.Bytes);
            protocol.Control(Command("offline_scans"));
            Check(await model.Lost(initial), "offline_scan_real_connection_loss");
            Check(store.Accepted.Count == 0, "offline_does_not_commit_or_ack");
            protocol.Control(Command("drop_committed_receipt_once"));
            Check(await model.Lost(initial), "real_truncated_committed_http_receipt");
            Check(store.Accepted.Count == 1 && File.ReadAllText(Path.Combine(storeRoot, "accepted.jsonl")).Contains(bodyHash, StringComparison.Ordinal), "ledger_flushed_before_lost_response");
            var retry = await model.Scan(initial);
            Check(retry.Status == 200 && retry.Json["duplicate"]!.GetValue<bool>() && retry.Json["scanId"]!.GetValue<string>() == scanId && retry.Json["sequence"]!.GetValue<long>() == sequence, "same_bytes_receive_matching_duplicate_ack");
            Check(store.Accepted.Count == 1 && store.Find(scanId)!.BodySha256 == bodyHash, "idempotency_accepts_once");
            File.WriteAllBytes(Path.Combine(directory, "receipt.model.json"), retry.Bytes);
            var conflictBytes = initial.Bytes.Concat(new byte[] { 32 }).ToArray();
            Check((await model.Scan(initial with { Bytes = conflictBytes })).Status == 409, "different_bytes_same_scan_rejected");
            protocol.Control(Command("expire_session"));
            Check((await model.CheckIn()).Status == 401, "actually_expired_server_session_rejected");
            await model.Session(); Check((await model.CheckIn()).Status == 200, "fresh_signed_session_recovers");
            protocol.Control(Command("set_retention_days", "days", 1L)); protocol.Control(Command("set_server_clock_offset", "seconds", 3600L)); protocol.Control(Command("request_scan"));
            var changed = await model.CheckIn();
            Check(changed.Json["maxBufferDays"]!.GetValue<int>() == 1 && changed.Json["pendingScanRequestId"]!.GetValue<string>() is not null, "retention_and_scan_request_are_wire_configuration_only");
            Check(Wire.Stamp(changed.Json["serverTime"]!.GetValue<string>()) > DateTimeOffset.UtcNow.AddMinutes(59), "server_clock_fixture_without_os_clock_write");
            using var foreignKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var foreign = new ModelClient(client, foreignKey, PublicKeyJwk.FromParameters(foreignKey.ExportParameters(false)), Guid.NewGuid().ToString("D"));
            Check((await foreign.Pending()).Status == 409, "unselected_installation_refused");
            var requestsBefore = JsonSerializer.SerializeToElement(protocol.Snapshot()).GetProperty("requests").GetInt32();
            var closedBefore = JsonSerializer.SerializeToElement(server.TransportSnapshot).GetProperty("closedConnections").GetInt32();
            var raw = new TcpClient(); await raw.ConnectAsync(IPAddress.Loopback, server.Port);
            await raw.GetStream().WriteAsync(Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\n\r\n")); raw.Dispose();
            for (var wait = 0; wait < 100 && JsonSerializer.SerializeToElement(server.TransportSnapshot).GetProperty("closedConnections").GetInt32() <= closedBefore; wait++) await Task.Delay(10);
            Check(JsonSerializer.SerializeToElement(protocol.Snapshot()).GetProperty("requests").GetInt32() == requestsBefore &&
                JsonSerializer.SerializeToElement(server.TransportSnapshot).GetProperty("closedConnections").GetInt32() > closedBefore, "plaintext_probe_is_not_an_https_agent_request");
            var nextId = Guid.NewGuid().ToString("D"); var nextJson = Wire.Parse(initial.Bytes); nextJson["scanId"] = nextId; nextJson["sequence"] = 2;
            var next = new Batch(nextId, JsonSerializer.SerializeToUtf8Bytes(nextJson));
            for (var wait = 0; wait < 100 && JsonSerializer.SerializeToElement(server.TransportSnapshot).GetProperty("activeConnections").GetInt32() != 0; wait++) await Task.Delay(10);
            var concurrent = await Task.WhenAll(Enumerable.Range(0, 3).Select(_ => model.Scan(next)));
            Check(concurrent.All(r => r.Status == 200 && r.Json["scanId"]!.GetValue<string>() == nextId) &&
                concurrent.Count(r => !r.Json["duplicate"]!.GetValue<bool>()) == 1 && store.Accepted.Count == 2, "concurrent_exact_duplicates_commit_once_before_three_matching_acks");
            using var malformed = new HttpRequestMessage(HttpMethod.Post, "/api/v1/agent/challenges") { Content = new StringContent("{\"purpose\":\"enroll\"}") };
            malformed.Content.Headers.ContentType = new MediaTypeHeaderValue("application/jsonbad");
            var badMedia = false; try { using var ignored = await client.SendAsync(malformed); } catch (HttpRequestException) { badMedia = true; }
            Check(badMedia, "lookalike_media_type_is_refused_over_tls");
            File.WriteAllText(Path.Combine(directory, "snapshot.model.json"), JsonSerializer.Serialize(protocol.Snapshot()));
        }
        using (var reopened = new LabStore(storeRoot, true))
        {
            Check(reopened.Accepted.Count == 2 && reopened.Find(scanId)!.BodySha256 == bodyHash && reopened.LastSequence == 2, "durable_accepted_index_replays_after_server_restart");
            Check(reopened.Identity?.InstallationId == installation && reopened.Identity.Approved, "fresh_synthetic_public_identity_recovers_without_private_key_export");
        }
        using (var store = new LabStore(storeRoot, true))
        using (var protocol = new LabProtocol(store, installation))
        {
            var admission = new HttpsIntake(leaf, protocol); var sockets = new List<TcpClient>();
            try
            {
                for (var i = 0; i < 4; i++) { var socket = new TcpClient(); await socket.ConnectAsync(IPAddress.Loopback, admission.Port); sockets.Add(socket); }
                await admission.DisposeAsync();
                var eof = true;
                foreach (var socket in sockets)
                {
                    try { var read = await socket.GetStream().ReadAsync(new byte[1]).AsTask().WaitAsync(TimeSpan.FromSeconds(2)); eof &= read == 0; }
                    catch (IOException) { }
                }
                Check(eof && JsonSerializer.SerializeToElement(admission.TransportSnapshot).GetProperty("activeConnections").GetInt32() == 0,
                    "cancel_admission_and_idle_tls_shutdown_close_owned_endpoints");
            }
            finally { foreach (var socket in sockets) socket.Dispose(); await admission.DisposeAsync(); }
        }
        var ledger = Path.Combine(storeRoot, "accepted.jsonl"); File.AppendAllText(ledger, "partial");
        var tailRejected = false; try { using var bad = new LabStore(storeRoot, true); } catch (InvalidDataException) { tailRejected = true; }
        Check(tailRejected, "partial_ledger_tail_refuses_resume_without_silent_repair");
        var proof = new { status = "local_model_and_loopback_checks_passed", checks = checks.Count, cases = checks,
            suppliedTestCertificateScope = "ephemeral_in_memory_model_ca_and_leaf", realLoopbackTls = true, realInstalledClient = false,
            rawScanBodiesPersisted = false, privateKeysPersisted = false, osTrustModified = false, nativeWindowsExecuted = false,
            installedAgentQualified = false, nativeFaultMatrixQualified = false, resourceFourHoursQualified = false };
        File.WriteAllText(Path.Combine(directory, "self-test-proof.json"), JsonSerializer.Serialize(proof, new JsonSerializerOptions { WriteIndented = true }));
        Console.WriteLine(JsonSerializer.Serialize(proof)); return 0;
    }
    private static JsonObject Command(string command, string? field = null, long value = 0)
    {
        var obj = new JsonObject { ["command"] = command }; if (field is not null) obj[field] = value;
        return Wire.Parse(JsonSerializer.SerializeToUtf8Bytes(obj));
    }
    private static HttpClient Client(Uri uri, X509Certificate2 ca)
    {
        var handler = new SocketsHttpHandler { UseProxy = false };
        handler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        handler.SslOptions.CertificateChainPolicy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, CustomTrustStore = { ca }, RevocationMode = X509RevocationMode.NoCheck };
        return new HttpClient(handler) { BaseAddress = uri, Timeout = TimeSpan.FromSeconds(5) };
    }
    private sealed record Reply(int Status, byte[] Bytes)
    { internal JsonObject Json => Wire.Parse(Bytes); }
    private sealed record Batch(string Id, byte[] Bytes);
    private sealed class ModelClient(HttpClient http, ECDsa key, PublicKeyJwk jwk, string installation)
    {
        private string _registration = "";
        private string? _token;
        internal string Device { get; set; } = "";
        private static string Sign(ECDsa key, byte[] bytes) => Base64Url.Encode(key.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        internal async Task<Reply> Pending()
        {
            var challenge = await Post("challenges", new { purpose = "enroll" }); var nonce = challenge.Json["nonce"]!.GetValue<string>(); _registration = Guid.NewGuid().ToString("D");
            return await Post("pending-registrations", new
            {
                registrationRequestId = _registration, installationId = installation, displayName = "Synthetic-lab-only", machineFingerprint = new string('a', 64),
                publicKey = new { kty = "EC", crv = "P-256", x = jwk.X, y = jwk.Y }, keyProtection = "software", nonce,
                signature = Sign(key, SignedStrings.Enroll(nonce, _registration, installation, new string('a', 64), "software", jwk)),
            });
        }
        internal Task<Reply> Claim() => Post($"pending-registrations/{_registration}/claim", new
        { signature = Sign(key, Encoding.UTF8.GetBytes($"sikkerheit-pending-claim-v1\n{_registration}\n{installation}\n{jwk.Thumbprint()}")) });
        internal async Task Session()
        {
            var challenge = await Post("challenges", new { purpose = "session", deviceId = Device }); var nonce = challenge.Json["nonce"]!.GetValue<string>();
            var response = await Post("sessions", new { deviceId = Device, nonce, signature = Sign(key, SignedStrings.Session(nonce, Device)) });
            if (response.Status != 201) throw new InvalidOperationException("Model session"); _token = response.Json["accessToken"]!.GetValue<string>();
        }
        internal Task<Reply> CheckIn() => Post("check-ins", new { machineFingerprint = new string('a', 64), agentVersion = "0.3.13", configSchemaVersion = 2 });
        internal Batch Batch()
        {
            var id = Guid.NewGuid().ToString("D"); var now = Wire.Time(DateTimeOffset.UtcNow);
            return new(id, JsonSerializer.SerializeToUtf8Bytes(new
            {
                schemaVersion = "2.0", scanId = id, sequence = 1, agentVersion = "0.3.13", policyVersion = 1,
                machineFingerprint = new string('a', 64), startedAt = now, completedAt = now,
                observations = new[] { new { checkId = "WIN-025", collectorVersion = "0.3.13", subject = new { type = "device" }, observedAt = now,
                    collectionStatus = "collected", evidence = new { scope = "machine", lsaProtectionMode = "uefi_lock", lsaProtectionRunning = true, wdigestUseLogonCredential = false } } },
            }));
        }
        internal Task<Reply> Scan(Batch batch) => Post("scans", null, batch);
        internal async Task<bool> Lost(Batch batch) { try { await Scan(batch); return false; } catch (HttpRequestException) { return true; } }
        private async Task<Reply> Post(string path, object? value, Batch? batch = null)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/agent/" + path)
            { Content = new ByteArrayContent(batch?.Bytes ?? JsonSerializer.SerializeToUtf8Bytes(value)) };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            if (_token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
            if (batch is not null) { request.Headers.Add("Idempotency-Key", batch.Id); request.Headers.Add("Sikkerheit-Sent-At", Wire.Time(DateTimeOffset.UtcNow)); }
            using var response = await http.SendAsync(request); return new((int)response.StatusCode, await response.Content.ReadAsByteArrayAsync());
        }
    }
}
