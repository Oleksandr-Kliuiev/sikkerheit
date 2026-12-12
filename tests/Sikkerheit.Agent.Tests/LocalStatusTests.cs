using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Sikkerheit.Agent.Runtime;
using Sikkerheit.Agent.Status;

namespace Sikkerheit.Agent.Tests;

public sealed class LocalStatusTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 26, 12, 0, 0, TimeSpan.Zero);
    private static LocalAgentStatus Snapshot => new(1, Now, 123, "0.3.3", "active", "available", true, false, Now.AddMinutes(-50), Now.AddHours(-20), 1);

    [Fact]
    public void Closed_public_format_round_trips_without_private_agent_data()
    {
        Assert.Equal(Snapshot, LocalAgentStatus.Decode(Snapshot.Encode()));
        using var document = JsonDocument.Parse(Snapshot.Encode());
        Assert.Equal(new[] { "agentVersion", "checkInIntervalHours", "connection", "lastCheckInAt", "lastScanAt", "processId", "publishedAt", "scanning", "schemaVersion", "serviceRunning", "state" },
            document.RootElement.EnumerateObject().Select(x => x.Name).Order(StringComparer.Ordinal));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Support_sees_separate_events_and_only_allowlisted_failure_categories(bool nynorsk)
    {
        var text = new NorwegianText(nynorsk);
        var progress = Snapshot with { SchemaVersion = 2, Stage = "assembly", LastScanAttemptAt = Now.AddMinutes(-1),
            LastReceiptAt = Now.AddHours(-19), RetryAt = Now.AddMinutes(5), Connection = "retrying" };
        Assert.Equal(progress, LocalAgentStatus.Decode(progress.Encode()));
        var diagnostic = text.Diagnostic(text.Present(progress, ServicePresence.Running, Now));
        foreach (var time in new[] { progress.LastScanAttemptAt, progress.LastScanAt, progress.LastReceiptAt, progress.RetryAt })
            Assert.Contains(text.Time(time), diagnostic);
        Assert.DoesNotContain("Nytt forsøk", text.Diagnostic(text.Present(progress, ServicePresence.Stopped, Now)));
        Assert.Contains(text.Unknown, text.Diagnostic(text.Present(Snapshot, ServicePresence.Running, Now)));
        Assert.Throws<JsonException>(() => (progress with { Stage = "private.example" }).Encode());
        Assert.Throws<JsonException>(() => (progress with { LastReceiptAt = Now.AddSeconds(1) }).Encode());
        Assert.Throws<JsonException>(() => (Snapshot with { Stage = "none" }).Encode());
    }

    [Fact]
    public void Unknown_duplicate_missing_oversized_or_invalid_fields_are_rejected()
    {
        var json = Encoding.UTF8.GetString(Snapshot.Encode());
        foreach (var bad in new[] { "null", "[]", "{}", json.Replace("\"schemaVersion\":1", "\"schemaVersion\":2"),
            json.Replace("\"active\"", "\"invented\""), json.Replace("\"schemaVersion\":1", "\"schemaVersion\":1,\"schemaVersion\":1"),
            json.Replace("\"state\"", "\"State\""), json.Replace("\"schemaVersion\":1", "\"schemaVersion\":\"1\""),
            json[..^1] + ",\"deviceId\":\"private\"}" })
            Assert.Throws<JsonException>(() => LocalAgentStatus.Decode(Encoding.UTF8.GetBytes(bad)));
        Assert.Throws<JsonException>(() => LocalAgentStatus.Decode(new byte[4097]));
        Assert.Throws<JsonException>(() => (Snapshot with { AgentVersion = "0.3.3\nsecret" }).Encode());
        Assert.Throws<JsonException>(() => (Snapshot with { LastScanAt = Now.AddMinutes(1) }).Encode());
        Assert.Throws<JsonException>(() => (Snapshot with { ProcessId = 0 }).Encode());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Healthy_status_does_not_call_an_hourly_check_in_offline(bool nynorsk)
    {
        var view = new NorwegianText(nynorsk).Present(Snapshot, ServicePresence.Running, Now);
        Assert.Equal(StatusTone.Positive, view.Tone);
        Assert.True(view.Fresh);
        Assert.NotNull(view.Snapshot);
        Assert.DoesNotContain("beskyttet", view.Title, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Stale_future_missing_or_stopped_producer_never_gets_a_green_status()
    {
        var text = new NorwegianText();
        foreach (var snapshot in new LocalAgentStatus?[] { null, Snapshot with { PublishedAt = Now.AddMinutes(-3) },
            Snapshot with { PublishedAt = Now.AddMinutes(1) }, Snapshot with { ServiceRunning = false } })
        {
            var view = text.Present(snapshot, ServicePresence.Running, Now);
            Assert.Equal(StatusTone.Neutral, view.Tone);
            Assert.Null(view.Snapshot);
        }
        Assert.Equal(StatusTone.Neutral, text.Present(Snapshot, ServicePresence.Unknown, Now).Tone);
        Assert.Equal(StatusTone.Error, text.Present(Snapshot, ServicePresence.Stopped, Now).Tone);
        Assert.Null(text.Present(Snapshot, ServicePresence.Missing, Now).Snapshot);
    }

    [Theory]
    [InlineData("unenrolled")]
    [InlineData("enrollmentblocked")]
    [InlineData("suspended")]
    [InlineData("revoked")]
    [InlineData("identityconflict")]
    [InlineData("configurationrejected")]
    [InlineData("runtimeerror")]
    [InlineData("deliveryblocked")]
    [InlineData("versionblocked")]
    public void Operational_blocks_override_scanning_and_successful_transport(string state)
    {
        var view = new NorwegianText().Present(Snapshot with { State = state, Scanning = true }, ServicePresence.Running, Now);
        Assert.NotEqual(StatusTone.Positive, view.Tone);
    }

    [Fact]
    public void Norwegian_forms_are_explicit_and_diagnostics_contain_only_the_public_snapshot()
    {
        var nb = new NorwegianText(); var nn = new NorwegianText(true);
        Assert.Equal("Agenten kjører", nb.Present(Snapshot, ServicePresence.Running, Now).Title);
        Assert.Equal("Agenten køyrer", nn.Present(Snapshot, ServicePresence.Running, Now).Title);
        Assert.Equal("Venter på serveren", nb.Present(Snapshot with { Connection = "retrying" }, ServicePresence.Running, Now).Title);
        Assert.Contains("0.3.3", nb.Diagnostic(nb.Present(Snapshot, ServicePresence.Running, Now)));
        Assert.DoesNotContain("0.3.3", nb.Diagnostic(nb.Present(Snapshot, ServicePresence.Unknown, Now)));
    }

    [Fact]
    public async Task Real_engine_exports_fresh_health_and_shutdown_without_identity_or_evidence()
    {
        using var fixture = new AgentFixture();
        Assert.Equal("unenrolled", fixture.Engine.LocalStatus().State);
        await fixture.EnrolledAsync();
        var snapshot = fixture.Engine.LocalStatus();
        Assert.Equal("active", snapshot.State);
        Assert.Equal("available", snapshot.Connection);
        Assert.NotNull(snapshot.LastCheckInAt);
        Assert.NotNull(snapshot.LastScanAt);
        Assert.False(fixture.Engine.LocalStatus(running: false).ServiceRunning);
        var json = Encoding.UTF8.GetString(snapshot.Encode());
        Assert.DoesNotContain(fixture.OrganizationKey, json);
        Assert.DoesNotContain(fixture.Engine.DeviceId!, json);
        Assert.DoesNotContain(fixture.Directory, json);
        Assert.DoesNotContain("PC-TEST", json);
    }

    [Fact]
    public async Task Http_success_with_an_invalid_challenge_is_retrying_rather_than_healthy()
    {
        using var fixture = new AgentFixture();
        await fixture.EnrolledAsync();
        fixture.Advance(TimeSpan.FromHours(5));
        fixture.Server.Script("/api/v1/agent/challenges", _ => new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.Created)
            { Content = new System.Net.Http.StringContent("{}") });
        await fixture.StepAsync();
        Assert.Equal(AgentState.Backoff, fixture.Engine.State);
        Assert.Equal("retrying", fixture.Engine.LocalStatus().Connection);
        Assert.Equal(StatusTone.Warning, new NorwegianText().Present(fixture.Engine.LocalStatus(), ServicePresence.Running, fixture.Time.GetUtcNow()).Tone);
    }

    [Fact]
    public async Task Failed_worker_step_publishes_warning_and_clean_stop_still_works()
    {
        using var fixture = new AgentFixture();
        await fixture.EnrolledAsync();
        fixture.Advance(TimeSpan.FromHours(5));
        fixture.Server.Script("/api/v1/agent/challenges", _ => throw new InvalidOperationException("Synthetic worker failure"));
        var publisher = new CapturingPublisher();
        using var worker = new AgentWorker(fixture.Engine, NullLogger<AgentWorker>.Instance, publisher);
        await worker.StartAsync(CancellationToken.None);
        try
        {
            var snapshot = await publisher.Failure.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
            Assert.Equal(StatusTone.Warning, new NorwegianText().Present(snapshot, ServicePresence.Running, fixture.Time.GetUtcNow()).Tone);
        }
        finally { await worker.StopAsync(CancellationToken.None); }
    }

    private sealed class CapturingPublisher : ILocalStatusPublisher
    {
        public TaskCompletionSource<LocalAgentStatus> Failure { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public void Publish(LocalAgentStatus status) { if (status.State == "runtimeerror") Failure.TrySetResult(status); }
    }
}
