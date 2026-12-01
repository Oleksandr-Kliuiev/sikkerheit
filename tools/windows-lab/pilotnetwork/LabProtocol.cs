using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Sikkerheit.Agent.Protocol;

namespace Sikkerheit.PilotNetwork;

/// <summary>Single explicitly selected synthetic installation. Lab protocol, never a production assessment intake.</summary>
internal sealed class LabProtocol : IDisposable
{
    private readonly object _gate = new();
    private readonly LabStore _store;
    private readonly string _installation;
    private readonly string? _enrollmentKeySha256;
    private readonly Dictionary<string, (string Purpose, string Device, DateTimeOffset Expires)> _nonces = [];
    private readonly Dictionary<string, DateTimeOffset> _sessions = [];
    private string _mode = "pass";
    private int _policy = 1, _retentionDays = 7, _sessionsCreated, _expiredRejected, _duplicateAcks, _controls, _requests;
    private long _clockOffset;
    private string? _pendingScan;
    private static readonly string[] EnrollmentFields = ["registrationRequestId", "installationId", "displayName", "machineFingerprint", "publicKey", "keyProtection", "nonce", "signature"];
    internal LabProtocol(LabStore store, string installation, string? enrollmentKeySha256 = null)
    {
        if (!Guid.TryParseExact(installation, "D", out var id) || id == Guid.Empty || id.ToString("D") != installation ||
            (store.Identity is { } saved && saved.InstallationId != installation) ||
            (enrollmentKeySha256 is not null && !Wire.Hex(enrollmentKeySha256))) throw new ArgumentException("Fresh lab identity binding required");
        _store = store; _installation = installation; _enrollmentKeySha256 = enrollmentKeySha256;
    }
    internal WireReply Handle(WireRequest request)
    {
        lock (_gate)
        {
            if (++_requests > 10000) return WireReply.Problem(503, "service_unavailable");
            try
            {
                var body = Wire.Parse(request.Body);
                return request.Path switch
                {
                    "/api/v1/agent/challenges" => Challenge(body),
                    "/api/v1/agent/enrollments" => Enroll(body, request, pending: false),
                    "/api/v1/agent/pending-registrations" => Enroll(body, request, pending: true),
                    var path when path.StartsWith("/api/v1/agent/pending-registrations/", StringComparison.Ordinal) => Claim(body, path),
                    "/api/v1/agent/sessions" => Session(body),
                    "/api/v1/agent/check-ins" => Authorized(request, () => CheckIn(body)),
                    "/api/v1/agent/scans" => Authorized(request, () => Scan(body, request)),
                    _ => WireReply.Problem(404, "not_found"),
                };
            }
            catch (Exception e) when (e is ArgumentException or FormatException or System.Text.Json.JsonException or InvalidOperationException or CryptographicException)
            { return WireReply.Problem(422, "schema_violation"); }
        }
    }
    private WireReply Challenge(JsonObject body)
    {
        Wire.Fields(body, ["purpose"], ["deviceId"]);
        var purpose = Wire.Text(body, "purpose");
        var device = purpose == "session" ? Wire.Id(body, "deviceId") : "";
        if (purpose is not ("enroll" or "session") || (purpose == "enroll" && body.ContainsKey("deviceId"))) throw new ArgumentException();
        foreach (var old in _nonces.Where(p => p.Value.Expires <= DateTimeOffset.UtcNow).Select(p => p.Key).ToArray()) _nonces.Remove(old);
        if (_nonces.Count >= 128) return WireReply.Problem(429, "rate_limited");
        var nonce = Base64Url.Encode(RandomNumberGenerator.GetBytes(32)); var expires = DateTimeOffset.UtcNow.AddMinutes(5);
        _nonces.Add(nonce, (purpose, device, expires));
        return WireReply.Json(201, new { nonce, expiresAt = Wire.Time(expires) });
    }
    private bool Redeem(string nonce, string purpose, string device)
    {
        if (!_nonces.TryGetValue(nonce, out var saved) || saved.Purpose != purpose || saved.Device != device || saved.Expires <= DateTimeOffset.UtcNow) return false;
        return _nonces.Remove(nonce);
    }
    private WireReply Enroll(JsonObject body, WireRequest request, bool pending)
    {
        if (request.Body.Length > 16384) return WireReply.Problem(413, "payload_too_large");
        Wire.Fields(body, EnrollmentFields, ["platform"]);
        var installation = Wire.Id(body, "installationId"); var registration = Wire.Id(body, "registrationRequestId");
        var fingerprint = Wire.Text(body, "machineFingerprint"); var protection = Wire.Text(body, "keyProtection");
        _ = Wire.Text(body, "displayName", 120);
        if (installation != _installation || !Wire.Hex(fingerprint) || protection is not ("software" or "tpm") ||
            (body["platform"] is not null && Wire.Text(body, "platform") != "windows")) return WireReply.Problem(409, "identity_conflict");
        if (!pending)
        {
            var auth = request.Headers.GetValueOrDefault("Authorization", "");
            if (_enrollmentKeySha256 is null || !auth.StartsWith("Enrollment sikk_", StringComparison.Ordinal) || Wire.Hash(auth[11..]) != _enrollmentKeySha256)
                return WireReply.Problem(401, "enrollment_key_invalid");
        }
        var jwk = body["publicKey"] as JsonObject ?? throw new ArgumentException();
        Wire.Fields(jwk, ["kty", "crv", "x", "y"]);
        if (Wire.Text(jwk, "kty") != "EC" || Wire.Text(jwk, "crv") != "P-256") throw new ArgumentException();
        var key = new PublicKeyJwk(Wire.Text(jwk, "x"), Wire.Text(jwk, "y"));
        using var crypto = Import(key);
        var nonce = Wire.Text(body, "nonce"); var rawHash = Wire.Hash(request.Body);
        var signed = SignedStrings.Enroll(nonce, registration, installation, fingerprint, protection, key);
        if (!Verify(crypto, signed, Wire.Text(body, "signature"))) return WireReply.Problem(401, "challenge_invalid");
        if (_store.Identity is { } prior)
        {
            if (prior.RegistrationId != registration || prior.EnrollmentBodySha256 != rawHash || prior.X != key.X || prior.Y != key.Y)
                return WireReply.Problem(409, "idempotency_conflict");
            return EnrollmentReply(prior, pending);
        }
        if (!Redeem(nonce, "enroll", "")) return WireReply.Problem(401, "challenge_invalid");
        var identity = new LabIdentity(installation, Guid.NewGuid().ToString("D"), fingerprint, key.X, key.Y, registration, rawHash, Wire.Time(DateTimeOffset.UtcNow), !pending);
        _store.BindIdentity(identity);
        _store.Journal("events.jsonl", new { kind = "fresh_lab_identity", installationSha256 = Wire.Hash(installation), pending });
        return EnrollmentReply(identity, pending);
    }
    private static WireReply EnrollmentReply(LabIdentity identity, bool pending) => pending
        ? WireReply.Json(201, new { requestId = identity.RegistrationId, expiresAt = Wire.Time(DateTimeOffset.Parse(identity.EnrolledAt).AddHours(24)) })
        : WireReply.Json(201, new { deviceId = identity.DeviceId, enrolledAt = identity.EnrolledAt, reenrolled = false });
    private WireReply Claim(JsonObject body, string path)
    {
        Wire.Fields(body, ["signature"]);
        if (_store.Identity is not { } identity || path != $"/api/v1/agent/pending-registrations/{identity.RegistrationId}/claim") return WireReply.Problem(404, "not_found");
        using var key = Import(new(identity.X, identity.Y));
        var message = Encoding.UTF8.GetBytes($"sikkerheit-pending-claim-v1\n{identity.RegistrationId}\n{identity.InstallationId}\n{new PublicKeyJwk(identity.X, identity.Y).Thumbprint()}");
        if (!Verify(key, message, Wire.Text(body, "signature"))) return WireReply.Problem(401, "challenge_invalid");
        return identity.Approved ? WireReply.Json(201, new { status = "claimed", deviceId = identity.DeviceId }) : WireReply.Json(202, new { status = "pending" });
    }
    private WireReply Session(JsonObject body)
    {
        if (Wire.Text(body, "deviceId") != _store.Identity?.DeviceId || _store.Identity is not { Approved: true } identity) return WireReply.Problem(401, "device_unknown");
        Wire.Fields(body, ["deviceId", "nonce", "signature"]);
        using var key = Import(new(identity.X, identity.Y));
        var nonce = Wire.Text(body, "nonce");
        if (!Verify(key, SignedStrings.Session(nonce, identity.DeviceId), Wire.Text(body, "signature")) || !Redeem(nonce, "session", identity.DeviceId))
            return WireReply.Problem(401, "challenge_invalid");
        foreach (var old in _sessions.Where(s => s.Value <= DateTimeOffset.UtcNow).Select(s => s.Key).ToArray()) _sessions.Remove(old);
        if (_sessions.Count >= 128) return WireReply.Problem(429, "rate_limited");
        var token = Base64Url.Encode(RandomNumberGenerator.GetBytes(32)); var expires = DateTimeOffset.UtcNow.AddHours(1);
        _sessions.Add(token, expires); _sessionsCreated++;
        return WireReply.Json(201, new { accessToken = token, expiresAt = Wire.Time(expires) });
    }
    private WireReply Authorized(WireRequest request, Func<WireReply> action)
    {
        var auth = request.Headers.GetValueOrDefault("Authorization", "");
        if (!auth.StartsWith("Bearer ", StringComparison.Ordinal) || !_sessions.TryGetValue(auth[7..], out var expires))
            return WireReply.Problem(401, "session_invalid");
        if (expires <= DateTimeOffset.UtcNow)
        {
            _expiredRejected++;
            _store.Journal("events.jsonl", new { kind = "known_expired_session_rejected", tokenSha256 = Wire.Hash(auth[7..]) });
            return WireReply.Problem(401, "session_invalid");
        }
        return action();
    }
    private WireReply CheckIn(JsonObject body)
    {
        if (Wire.Text(body, "machineFingerprint") != _store.Identity!.Fingerprint || Wire.Text(body, "agentVersion") != "0.3.13") return WireReply.Problem(409, "identity_conflict");
        var schema = Wire.Number(body, "configSchemaVersion", 1, 2);
        var config = new JsonObject
        {
            ["configSchemaVersion"] = schema, ["policyVersion"] = _policy,
            ["activeCheckIds"] = new JsonArray(Enumerable.Range(1, 25).Select(i => (JsonNode?)JsonValue.Create($"WIN-{i:000}")).ToArray()),
            ["scanIntervalHours"] = 1, ["checkInIntervalHours"] = 1, ["scanJitterMinutes"] = 0,
            ["maxBatchBytes"] = Wire.MaxBody, ["maxBufferBytes"] = 104857600, ["maxBufferDays"] = _retentionDays,
            ["lastAcceptedSequence"] = _store.LastSequence, ["lastAcceptedCompletedAt"] = _store.LastCompleted,
            ["minimumAgentVersion"] = "0.3.13", ["pendingScanRequestId"] = _pendingScan,
            ["serverTime"] = Wire.Time(DateTimeOffset.UtcNow.AddSeconds(_clockOffset)),
        };
        if (schema == 2) config["unsupportedCheckIds"] = new JsonArray();
        return WireReply.Json(200, config);
    }
    private WireReply Scan(JsonObject body, WireRequest request)
    {
        if (_mode == "offline_scans")
        {
            _store.Journal("attempts.jsonl", new { kind = "offline_before_commit", bodySha256 = Wire.Hash(request.Body), bytes = request.Body.Length });
            return new(0, []); // Actual loopback TLS connection closes without any HTTP response/commit.
        }
        Wire.Fields(body, ["schemaVersion", "scanId", "sequence", "agentVersion", "policyVersion", "machineFingerprint", "startedAt", "completedAt", "observations"], ["scanRequestId"]);
        var scan = Wire.Id(body, "scanId"); var sequence = Wire.Number(body, "sequence", 1, long.MaxValue);
        var hash = Wire.Hash(request.Body); var completed = Wire.Text(body, "completedAt");
        var started = Wire.Stamp(Wire.Text(body, "startedAt")); var ended = Wire.Stamp(completed);
        if (Wire.Text(body, "schemaVersion") != "2.0" || Wire.Text(body, "agentVersion") != "0.3.13" || ended < started ||
            Wire.Text(body, "machineFingerprint") != _store.Identity!.Fingerprint ||
            request.Headers.GetValueOrDefault("Idempotency-Key") != scan || !request.Headers.ContainsKey("Sikkerheit-Sent-At")) throw new ArgumentException();
        _ = Wire.Stamp(request.Headers["Sikkerheit-Sent-At"]);
        if (body["observations"] is not JsonArray { Count: >= 1 and <= 200 } observations) throw new ArgumentException();
        foreach (var item in observations)
        {
            var row = item as JsonObject ?? throw new ArgumentException();
            var check = Wire.Text(row, "checkId");
            if (!Enumerable.Range(1, 25).Any(i => check == $"WIN-{i:000}")) throw new ArgumentException();
        }
        if (_store.Find(scan) is { } prior)
        {
            if (prior.BodySha256 != hash) return WireReply.Problem(409, "idempotency_conflict");
            _duplicateAcks++; _store.Journal("attempts.jsonl", new { kind = "duplicate_ack", scanId = scan, sequence, bodySha256 = hash });
            return Receipt(prior, duplicate: true);
        }
        if (sequence <= _store.LastSequence) return WireReply.Problem(409, "sequence_conflict");
        if (Wire.Number(body, "policyVersion", 1, int.MaxValue) > _policy) return WireReply.Problem(422, "unknown_policy_version");
        if (_store.Accepted.Count >= LabStore.MaximumAccepted) return WireReply.Problem(503, "service_unavailable");
        var accepted = new Accepted(scan, sequence, hash, request.Body.Length, completed, Wire.Time(DateTimeOffset.UtcNow));
        _store.Commit(accepted);
        if (body["scanRequestId"]?.GetValue<string>() == _pendingScan) _pendingScan = null;
        var drop = _mode == "drop_committed_receipt_once";
        if (drop) _mode = "pass";
        _store.Journal("attempts.jsonl", new { kind = drop ? "committed_receipt_dropped_once" : "accepted_ack", scanId = scan, sequence, bodySha256 = hash });
        return Receipt(accepted, false) with { DropAfterCommit = drop };
    }
    private WireReply Receipt(Accepted row, bool duplicate) => WireReply.Json(200, new
    { scanId = row.ScanId, sequence = row.Sequence, acceptedAt = row.AcceptedAt, duplicate, clockInconsistent = _clockOffset != 0 });

    internal object Control(JsonObject command)
    {
        lock (_gate)
        {
            if (++_controls > 1000) throw new InvalidOperationException("Control quota");
            var mode = Wire.Text(command, "command");
            if (mode is "pass" or "offline_scans" or "drop_committed_receipt_once") { Wire.Fields(command, ["command"]); _mode = mode; }
            else if (mode == "expire_session") { Wire.Fields(command, ["command"]); foreach (var key in _sessions.Keys.ToArray()) _sessions[key] = DateTimeOffset.UtcNow.AddSeconds(-1); }
            else if (mode == "approve_pending") { Wire.Fields(command, ["command"]); _store.ApproveIdentity(); }
            else if (mode == "request_scan") { Wire.Fields(command, ["command"]); _pendingScan = Guid.NewGuid().ToString("D"); }
            else if (mode == "set_retention_days") { Wire.Fields(command, ["command", "days"]); _retentionDays = (int)Wire.Number(command, "days", 1, 30); _policy++; }
            else if (mode == "set_server_clock_offset") { Wire.Fields(command, ["command", "seconds"]); _clockOffset = Wire.Number(command, "seconds", -1209600, 1209600); }
            else if (mode != "snapshot") throw new ArgumentException("Unknown closed control");
            _store.Journal("controls.jsonl", new { command = mode, mode = _mode, retentionDays = _retentionDays, clockOffsetSeconds = _clockOffset, scope = "lab_server_only" });
            return Snapshot();
        }
    }
    internal object Snapshot()
    {
      lock (_gate) return new
      {
        mode = _mode, requests = _requests, acceptedCount = _store.Accepted.Count,
        accepted = _store.Accepted.OrderBy(a => a.Sequence).Select(a => new { scanId = a.ScanId, sequence = a.Sequence, bodySha256 = a.BodySha256, bytes = a.Bytes }).ToArray(),
        sessionsCreated = _sessionsCreated, expiredSessionRejected = _expiredRejected, duplicateAcks = _duplicateAcks,
        expectedInstallationSha256 = Wire.Hash(_installation), identityPresent = _store.Identity is not null, identityApproved = _store.Identity?.Approved ?? false,
        retentionDays = _retentionDays, serverClockOffsetSeconds = _clockOffset, policyVersion = _policy, pendingScanRequestId = _pendingScan,
        rawSecretsExported = false, fullProductionSchemaValidation = false, installedAgentQualified = false, nativeFaultMatrixQualified = false,
      };
    }
    private static ECDsa Import(PublicKeyJwk key)
    {
        var x = Base64Url.Decode(key.X); var y = Base64Url.Decode(key.Y);
        if (x.Length != 32 || y.Length != 32) throw new ArgumentException();
        return ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = x, Y = y } });
    }
    private static bool Verify(ECDsa key, byte[] bytes, string signature)
    {
        var raw = Base64Url.Decode(signature);
        return raw.Length == 64 && key.VerifyData(bytes, raw, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }
    public void Dispose() { }
}
