using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Json.Schema;
using Sikkerheit.Agent.Runtime;
using Sikkerheit.Agent.Status;
using Sikkerheit.Agent.Storage;

namespace Sikkerheit.Agent.Tests;

public sealed class DeliveryCompatibilityTests
{
    private const string Scans = "/api/v1/agent/scans";

    [Theory]
    [InlineData(200, "")]
    [InlineData(200, "{}")]
    [InlineData(200, "wrong-id")]
    [InlineData(200, "wrong-sequence")]
    [InlineData(204, "")]
    public async Task Ordinary_delivery_needs_a_matching_receipt_even_after_restart(int status, string kind)
    {
        using var f = new AgentFixture(version: "0.3.13");
        f.Server.Script(Scans, request =>
        {
            var batch = JsonNode.Parse(request.Content!.ReadAsStream())!;
            var body = new JsonObject
            {
                ["scanId"] = kind == "wrong-id" ? Guid.NewGuid().ToString("D") : batch["scanId"]!.GetValue<string>(),
                ["sequence"] = batch["sequence"]!.GetValue<long>() + (kind == "wrong-sequence" ? 1 : 0),
                ["acceptedAt"] = "2026-10-16T08:00:00Z", ["duplicate"] = false, ["clockInconsistent"] = false,
            };
            return new HttpResponseMessage((HttpStatusCode)status)
                { Content = new StringContent(kind.StartsWith("wrong-", StringComparison.Ordinal) ? body.ToJsonString() : kind) };
        });
        await f.EnrolledAsync();
        var first = Assert.Single(f.Buffer.All());
        AssertBlocked(f);
        f.Restart(); f.Server.ClearScripts(); AdvanceToRetry(f); await f.StepAsync();
        Assert.Single(f.Server.Accepted);
        Assert.Equal(first.Body, f.Seen(Scans).Last().Body);
        Assert.Empty(f.Buffer.All());
        Assert.False(f.State.GetBool(StateKeys.DeliverySchemaBlocked));
    }

    [Theory]
    [InlineData("windows", "maxBatchBytes", "batch_too_large")]
    [InlineData("linux", "maxBatchBytes", "batch_too_large")]
    [InlineData("macos", "maxBatchBytes", "batch_too_large")]
    [InlineData("windows", "maxBufferBytes", "buffer_too_small")]
    public async Task Build_failure_survives_restart_preserves_the_request_and_does_not_advance_success(string platform,
        string limit, string expected)
    {
        var ids = Contracts.AgentPlatforms.Checks(platform).ToArray();
        using var f = new AgentFixture(() => [.. ids.Select(id => (Collectors.ICollector)new StubCollector(id,
            _ => Collectors.CollectorOutcome.Unavailable(Collectors.ReasonCodes.PermissionDenied)))], platform: platform, version: "0.3.13");
        // WIN-034 adds a check-in before a scan without a fresh clock reference (ClockReferenceTests); it would fetch the
        // corrected limits early. This test is about the retained failure, so the check stays out.
        f.Server.ConfigurationOverrides["activeCheckIds"] = new JsonArray(ids.Where(id => id != "WIN-034")
            .Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
        await f.EnrolledAsync();
        var success = f.Engine.LocalStatus().LastScanAt;
        Assert.NotNull(success);
        f.Advance(TimeSpan.FromMinutes(2));
        var request = f.Server.PendingScanRequestId = Guid.NewGuid().ToString("D");
        f.Server.ConfigurationOverrides[limit] = 128;
        Assert.True(f.Engine.RequestLocalVerification());
        await f.StepAsync();
        f.Restart();
        Assert.Equal(expected, f.State.Get(StateKeys.ScanFailure));
        var attempt = f.State.GetTime(StateKeys.LastScanAttemptAt);
        await f.StepAsync(2);
        Assert.Equal(attempt, f.State.GetTime(StateKeys.LastScanAttemptAt));
        Assert.Equal(success, f.Engine.LocalStatus().LastScanAt);
        Assert.Equal("runtimeerror", f.Engine.LocalStatus().State);
        Assert.Equal(request, f.State.Get(StateKeys.ScanRequestId));
        Assert.Single(f.Server.Accepted);
        f.Server.ConfigurationOverrides.Remove(limit);
        f.Advance(TimeSpan.FromMinutes(6));
        Assert.True(f.Engine.RequestLocalVerification());
        await f.StepAsync(2);
        Assert.Equal(2, f.Server.Accepted.Count);
        Assert.Equal(request, f.Server.Accepted.Last()["scanRequestId"]!.GetValue<string>());
        Assert.Null(f.State.Get(StateKeys.ScanFailure));
        Assert.True(f.State.GetTime(StateKeys.LastReceiptAt) > success);
    }

    [Fact]
    public async Task Exact_frozen_012_schema_rejection_retains_the_new_batch_until_current_server_acknowledges_it()
    {
        using var stream = typeof(DeliveryCompatibilityTests).Assembly.GetManifestResourceStream("LegacyAgent012Configuration.json")!;
        using var fixture = JsonDocument.Parse(stream);
        var original = fixture.RootElement;
        Assert.Equal("ccfa5487c102eb628cf0203d7c0018d620db58bdf5324e238f4ac2a4031cce00",
            original.GetProperty("standaloneSourceSha256").GetProperty("scan-batch.schema.json").GetString());
        Assert.Equal("9db6a70b6e3bce953c953683c633f7d42fc65d57d8aaf2e7135fdf34278a8215",
            original.GetProperty("standaloneSourceSha256").GetProperty("observation.schema.json").GetString());
        var observation = original.GetProperty("observation");
        var id = new Uri(observation.GetProperty("$id").GetString()!);
        var registry = new SchemaRegistry(); registry.Register(id, new JsonElementBaseDocument(observation, id));
        var old = JsonSchema.FromText(original.GetProperty("scanBatch").GetRawText(), new BuildOptions { SchemaRegistry = registry });
        using var f = new AgentFixture(version: "0.3.13");
        var oldRejections = 0;
        f.Server.Script(Scans, request =>
        {
            using var input = JsonDocument.Parse(request.Content!.ReadAsByteArrayAsync(TestContext.Current.CancellationToken).GetAwaiter().GetResult());
            Assert.False(old.Evaluate(input.RootElement, new EvaluationOptions { RequireFormatValidation = true }).IsValid);
            oldRejections++; return FakeServer.Problem(HttpStatusCode.UnprocessableEntity, "schema_violation");
        });
        await f.EnrolledAsync(); Assert.Equal(1, oldRejections); AssertBlocked(f);
        var pending = Assert.Single(f.Buffer.All()); f.Restart();
        Assert.Equal(pending.Body, Assert.Single(f.Buffer.All()).Body);
        f.Server.ClearScripts(); AdvanceToRetry(f); await f.StepAsync();
        Assert.Equal(pending.Body, f.Seen(Scans).Last().Body); Assert.Single(f.Server.Accepted);
        Assert.Empty(f.Buffer.All()); Assert.False(f.State.GetBool(StateKeys.DeliverySchemaBlocked));
        Assert.Equal(0, f.Buffer.RejectedBatchCount); Assert.Equal(0, f.Buffer.DroppedBatchCount);
    }

    [Fact]
    public async Task Retained_bytes_survive_old_configuration_check_in_and_restart_until_matching_server_acknowledges_them()
    {
        using var f = new AgentFixture(version: "0.3.13");
        var pending = await BlockAsync(f);
        f.Server.ConfigurationOverrides["activeCheckIds"] = new JsonArray(Enumerable.Range(1, 24)
            .Select(i => (JsonNode?)JsonValue.Create($"WIN-{i:000}")).ToArray());
        f.Advance(TimeSpan.FromHours(5)); await f.StepAsync();
        Assert.DoesNotContain("WIN-025", f.Engine.Configuration!.ActiveCheckIds);
        Assert.Equal(pending.Body, Assert.Single(f.Buffer.All()).Body);
        AssertBlocked(f);
        var retryAt = f.State.GetTime(StateKeys.BackoffUntil); var attempts = f.Count(Scans);
        f.Restart(); AssertBlocked(f); await f.StepAsync();
        Assert.Equal(retryAt, f.State.GetTime(StateKeys.BackoffUntil)); Assert.Equal(attempts, f.Count(Scans));
        Assert.Equal(pending.Body, Assert.Single(f.Buffer.All()).Body);
        f.Server.ClearScripts(); AdvanceToRetry(f); await f.StepAsync();
        Assert.Empty(f.Buffer.All()); Assert.False(f.State.GetBool(StateKeys.DeliverySchemaBlocked));
        Assert.Equal(pending.Body, f.Seen(Scans).Last().Body);
        Assert.Equal(pending.ScanId, f.Server.Accepted.Single()["scanId"]!.GetValue<string>());
        Assert.Equal(0, f.Buffer.RejectedBatchCount); Assert.Equal(0, f.Buffer.DroppedBatchCount);
        Assert.Equal("active", f.Engine.LocalStatus().State); Assert.Equal("available", f.Engine.LocalStatus().Connection);
    }

    [Fact]
    public async Task Recovery_after_a_lost_receipt_retries_identical_bytes_and_accepts_the_matching_duplicate_receipt()
    {
        using var f = new AgentFixture(version: "0.3.13"); var pending = await BlockAsync(f);
        f.Server.ClearScripts(); f.Server.LoseResponses(Scans, 1);
        AdvanceToRetry(f); await f.StepAsync();
        Assert.Single(f.Server.Accepted); Assert.Equal(pending.Body, Assert.Single(f.Buffer.All()).Body); AssertBlocked(f);
        f.Restart(); AdvanceToRetry(f); await f.StepAsync();
        Assert.Empty(f.Buffer.All()); Assert.Single(f.Server.Accepted);
        Assert.Equal(pending.Body, f.Seen(Scans).Last().Body);
        Assert.False(f.State.GetBool(StateKeys.DeliverySchemaBlocked));
        Assert.Equal(0, f.Buffer.RejectedBatchCount); Assert.Equal(0, f.Buffer.DroppedBatchCount);
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("invalid-schema")]
    [InlineData("wrong-scan")]
    [InlineData("wrong-sequence")]
    public async Task Successful_transport_without_matching_receipt_does_not_discard_or_mark_retained_data_delivered(string kind)
    {
        using var f = new AgentFixture(version: "0.3.13");
        var pending = await BlockAsync(f);
        var body = new JsonObject { ["scanId"] = pending.ScanId, ["sequence"] = pending.Sequence,
            ["acceptedAt"] = "2026-10-16T08:00:00Z", ["duplicate"] = false, ["clockInconsistent"] = false };
        if (kind == "wrong-scan") body["scanId"] = Guid.NewGuid().ToString("D");
        if (kind == "wrong-sequence") body["sequence"] = pending.Sequence + 1;
        var raw = kind switch { "missing" => "", "invalid-schema" => "{}", _ => body.ToJsonString() };
        f.Server.Script(Scans, _ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(raw, Encoding.UTF8, "application/json") });
        AdvanceToRetry(f); await f.StepAsync();
        Assert.Equal(pending.Body, Assert.Single(f.Buffer.All()).Body); AssertBlocked(f);
        Assert.Empty(f.Server.Accepted); Assert.Equal(0, f.Buffer.RejectedBatchCount);
        f.Restart(); AssertBlocked(f);
    }

    [Fact]
    public async Task Retention_holds_FIFO_and_retries_have_persisted_bounded_backoff()
    {
        using var f = new AgentFixture(version: "0.3.13");
        var first = await BlockAsync(f);
        var next = JsonNode.Parse(first.Body)!.AsObject();
        next["scanId"] = Guid.NewGuid().ToString("D"); next["sequence"] = first.Sequence + 1;
        var second = new BufferedBatch(next["scanId"]!.GetValue<string>(), first.Sequence + 1, first.CompletedAt,
            Encoding.UTF8.GetBytes(next.ToJsonString()), 0);
        f.Buffer.Enqueue(second, f.Engine.Configuration!.MaxBufferBytes, f.Engine.Configuration.MaxBufferDays, f.Time.GetUtcNow());
        var attempts = f.Count(Scans);
        await f.StepAsync(20); Assert.Equal(attempts, f.Count(Scans));
        for (var i = 0; i < 8; i++)
        {
            var wait = f.State.GetTime(StateKeys.BackoffUntil)!.Value - f.Time.GetUtcNow();
            Assert.InRange(wait.TotalSeconds, 48, TimeSpan.FromHours(1.2).TotalSeconds);
            AdvanceToRetry(f); await f.StepAsync();
            Assert.Equal(++attempts, f.Count(Scans));
            Assert.Equal(first.Body, f.Buffer.All()[0].Body); Assert.Equal(second.Body, f.Buffer.All()[1].Body);
            Assert.All(f.Seen(Scans), request => Assert.Equal(first.ScanId, request.Json["scanId"]!.GetValue<string>()));
        }
        AssertBlocked(f); f.Server.ClearScripts(); AdvanceToRetry(f); await f.StepAsync();
        Assert.Empty(f.Buffer.All()); Assert.Equal(new[] { first.Sequence, second.Sequence }, f.Server.Accepted.Select(row => row["sequence"]!.GetValue<long>()));
        Assert.Equal(0, f.Buffer.RejectedBatchCount); Assert.Equal(0, f.Buffer.DroppedBatchCount);
    }

    [Theory]
    [InlineData("ttl")]
    [InlineData("bytes")]
    public async Task Configured_TTL_and_byte_limits_remain_active_without_new_collections(string limit)
    {
        using var f = new AgentFixture(version: "0.3.13"); await BlockAsync(f);
        f.Server.ConfigurationOverrides["activeCheckIds"] = new JsonArray();
        if (limit == "ttl") f.Server.ConfigurationOverrides["maxBufferDays"] = 1;
        else f.Server.ConfigurationOverrides["maxBufferBytes"] = 1;
        f.Advance(TimeSpan.FromHours(5)); await f.StepAsync();
        var requests = f.Count(Scans);
        if (limit == "ttl") f.Advance(TimeSpan.FromDays(2));
        await f.StepAsync();
        Assert.Empty(f.Buffer.All()); Assert.Equal(1, f.Buffer.DroppedBatchCount);
        Assert.Equal(0, f.Buffer.RejectedBatchCount); Assert.Equal(requests, f.Count(Scans));
        AssertBlocked(f); // A successful CheckIn is not delivery compatibility proof.
    }

    [Theory]
    [InlineData(400, "invalid_json")]
    [InlineData(415, "unsupported_media_type")]
    [InlineData(413, "payload_too_large")]
    [InlineData(422, "unexpected_subject")]
    [InlineData(422, "duplicate_observation")]
    [InlineData(422, "unknown_policy_version")]
    [InlineData(409, "idempotency_conflict")]
    public async Task Other_permanent_protocol_errors_keep_their_existing_reject_path(int status, string code)
    {
        using var f = new AgentFixture();
        f.Server.Script(Scans, _ => FakeServer.Problem((HttpStatusCode)status, code));
        await f.EnrolledAsync();
        Assert.Empty(f.Buffer.All()); Assert.Equal(1, f.Buffer.RejectedBatchCount);
        Assert.False(f.State.GetBool(StateKeys.DeliverySchemaBlocked));
    }

    [Theory]
    [InlineData("{")]
    [InlineData("{}")]
    public async Task Locally_invalid_queued_bytes_keep_the_permanent_schema_rejection_path(string raw)
    {
        using var f = new AgentFixture(); await f.EnrolledAsync();
        var id = Guid.NewGuid().ToString("D");
        f.Buffer.Enqueue(new BufferedBatch(id, 2, f.Time.GetUtcNow(), Encoding.UTF8.GetBytes(raw), 0),
            f.Engine.Configuration!.MaxBufferBytes, f.Engine.Configuration.MaxBufferDays, f.Time.GetUtcNow());
        f.Server.Script(Scans, _ => FakeServer.Problem(HttpStatusCode.UnprocessableEntity, "schema_violation"));
        f.Advance(TimeSpan.FromHours(5)); await f.StepAsync();
        Assert.Empty(f.Buffer.All()); Assert.Equal(1, f.Buffer.RejectedBatchCount);
        Assert.False(f.State.GetBool(StateKeys.DeliverySchemaBlocked));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Public_diagnostic_is_a_warning_in_both_Norwegian_forms_without_identity_or_evidence(bool nynorsk)
    {
        using var f = new AgentFixture(version: "0.3.13"); await BlockAsync(f);
        var snapshot = LocalAgentStatus.Decode(f.Engine.LocalStatus().Encode());
        var text = new NorwegianText(nynorsk);
        var view = text.Present(snapshot, ServicePresence.Running, f.Time.GetUtcNow());
        Assert.Equal(StatusTone.Warning, view.Tone);
        Assert.Contains(nynorsk ? "kontrollerast" : "kontrolleres", view.Title);
        var diagnostic = text.Diagnostic(view);
        Assert.Contains(view.Title, diagnostic); Assert.DoesNotContain(f.Directory, diagnostic);
        Assert.DoesNotContain(f.Engine.DeviceId!, diagnostic); Assert.DoesNotContain(f.OrganizationKey, diagnostic);
    }

    private static async Task<BufferedBatch> BlockAsync(AgentFixture f)
    {
        f.Server.Script(Scans, _ => FakeServer.Problem(HttpStatusCode.UnprocessableEntity, "schema_violation"));
        await f.EnrolledAsync(); AssertBlocked(f);
        Assert.Equal(0, f.Buffer.RejectedBatchCount); Assert.Equal(0, f.Buffer.DroppedBatchCount);
        return Assert.Single(f.Buffer.All());
    }

    private static void AssertBlocked(AgentFixture f)
    {
        Assert.True(f.State.GetBool(StateKeys.DeliverySchemaBlocked));
        Assert.Equal("deliveryblocked", f.Engine.LocalStatus().State);
        Assert.Equal("retrying", f.Engine.LocalStatus().Connection);
    }

    private static void AdvanceToRetry(AgentFixture f)
    {
        var wait = f.State.GetTime(StateKeys.BackoffUntil)!.Value - f.Time.GetUtcNow();
        f.Advance(wait > TimeSpan.Zero ? wait + TimeSpan.FromSeconds(1) : TimeSpan.FromSeconds(1));
    }
}
