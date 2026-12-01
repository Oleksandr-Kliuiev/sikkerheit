using System.Text;
using System.Text.Json;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.UnitTests.ExternalChecks;

public sealed class ExternalDnsCoordinatorTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.Parse("2026-10-29T09:00:00Z");
        public override DateTimeOffset GetUtcNow() => Now;
    }
    private sealed class Authority : IExternalDnsAuthority
    {
        public bool Active { get; set; } = true;
        public string? RejectOperation { get; set; }
        public List<(string Operation, string Identity)> Reservations { get; } = [];
        public Task AssertActiveAsync(CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            if (!Active) throw new ExternalValidationException("scope_inactive");
            return Task.CompletedTask;
        }
        public async Task ReserveAsync(string operation, string identity, CancellationToken ct)
        {
            await AssertActiveAsync(ct);
            if (operation == RejectOperation) throw new ExternalValidationException("execution_budget");
            Reservations.Add((operation, identity));
        }
    }
    private sealed class Normalizer(Func<ExternalDnsWorkerInput, int, byte[]> reply) : IExternalDnsNormalizer
    {
        public List<ExternalDnsWorkerInput> Inputs { get; } = [];
        public Task<ReadOnlyMemory<byte>> NormalizeAsync(ExternalDnsWorkerInput input, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested(); Inputs.Add(input);
            return Task.FromResult<ReadOnlyMemory<byte>>(reply(input, Inputs.Count));
        }
    }
    private sealed class Network : IExternalDnsNetwork
    {
        public Action? AfterQuery { get; set; }
        public bool WrongBinding { get; set; }
        public int Queries { get; private set; }
        public int Policies { get; private set; }
        public Task<ExternalDnsSnapshot> QueryAsync(ExternalDnsQuestion question, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested(); Queries++; AfterQuery?.Invoke();
            return Task.FromResult(new ExternalDnsSnapshot(WrongBinding ? "other.test" : question.Name, question.Type, "timeout", null));
        }
        public Task<ExternalMtaPolicySnapshot> PolicyAsync(string domain, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested(); Assert.Equal("example.test", domain); Policies++;
            return Task.FromResult(new ExternalMtaPolicySnapshot("available", ""));
        }
    }
    private static ExternalReportBinding Binding(Clock clock, params string[] checks) => new(Guid.NewGuid(), Guid.NewGuid(),
        Guid.NewGuid(), 1, 2, "checkdmarc", "6.0.4", new string('a', 64), "sha256:" + new string('b', 64),
        checks.Length == 0 ? ["spf"] : checks, clock.Now.AddMinutes(-1), clock.Now.AddHours(1));
    private static byte[] Need(string? name = null, bool policy = false) => JsonSerializer.SerializeToUtf8Bytes(new
    {
        schemaVersion = "sikkerheit-checkdmarc-output-v1", state = "needs_input", needsPolicy = policy,
        queries = name is null ? Array.Empty<object>() : [new { name, type = "TXT" }], checks = Array.Empty<object>(),
    });
    private static byte[] Result(string check = "spf", string status = "observed") => JsonSerializer.SerializeToUtf8Bytes(new
    {
        schemaVersion = "sikkerheit-checkdmarc-output-v1", state = "result", needsPolicy = false, queries = Array.Empty<object>(),
        checks = new[] { new { checkId = check, status, reasonCode = status == "error" ? "timeout" : null,
            facts = status == "error" ? null : (object)new { recordPresent = true, valid = true, lookupCount = 1, allAction = "fail" } } },
    });

    [Fact]
    public async Task Adaptive_collection_reserves_each_effect_and_binds_only_final_minimized_facts()
    {
        var clock = new Clock(); var authority = new Authority(); var network = new Network();
        var normalizer = new Normalizer((_, round) => round == 1 ? Need("example.test") : Result());
        var binding = Binding(clock);
        var collected = await new ExternalDnsCoordinator(normalizer, network, clock).CollectAsync(binding, "example.test", authority, Ct);
        Assert.Equal(1, collected.DnsRequests); Assert.Equal(0, collected.PolicyRequests); Assert.Equal(2, collected.Normalizations);
        Assert.Equal(new[] { "normalize", "dns", "normalize" }, authority.Reservations.Select(r => r.Operation));
        Assert.Equal(64, authority.Reservations[1].Identity.Length);
        Assert.Empty(normalizer.Inputs[0].Dns); Assert.Single(normalizer.Inputs[1].Dns);
        Assert.Equal("timeout", normalizer.Inputs[1].Dns[0].State);
        var report = ExternalReports.Validate(collected.Report, binding, clock.Now);
        Assert.True(report.Coverage.Complete); Assert.Equal("completed", report.State);
        var json = Encoding.UTF8.GetString(collected.Report);
        Assert.DoesNotContain("sourceKind", json); Assert.DoesNotContain("wire", json); Assert.DoesNotContain("assessment", json);
        Assert.Equal(ExternalDnsNetwork.ResolverIdentity, collected.ResolverIdentity);
    }

    [Theory]
    [InlineData("dns")]
    [InlineData("normalize")]
    public async Task Failed_budget_reservation_prevents_the_corresponding_effect(string operation)
    {
        var clock = new Clock(); var authority = new Authority { RejectOperation = operation }; var network = new Network();
        var normalizer = new Normalizer((_, _) => Need("example.test"));
        var error = await Assert.ThrowsAsync<ExternalValidationException>(() =>
            new ExternalDnsCoordinator(normalizer, network, clock).CollectAsync(Binding(clock), "example.test", authority, Ct));
        Assert.Equal("execution_budget", error.Code); Assert.Equal(0, network.Queries);
        Assert.Equal(operation == "normalize" ? 0 : 1, normalizer.Inputs.Count);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Revocation_or_expiry_after_io_prevents_further_normalization_and_a_receipt(bool expires)
    {
        var clock = new Clock(); var authority = new Authority(); var network = new Network();
        network.AfterQuery = () => { if (expires) clock.Now = clock.Now.AddHours(2); else authority.Active = false; };
        var normalizer = new Normalizer((_, _) => Need("example.test"));
        var error = await Assert.ThrowsAsync<ExternalValidationException>(() =>
            new ExternalDnsCoordinator(normalizer, network, clock).CollectAsync(Binding(clock), "example.test", authority, Ct));
        Assert.Equal("scope_inactive", error.Code); Assert.Single(normalizer.Inputs); Assert.Equal(1, network.Queries);
    }

    [Fact]
    public async Task Caller_cancellation_stops_before_any_effect()
    {
        var clock = new Clock(); var network = new Network(); var normalizer = new Normalizer((_, _) => Result());
        using var cancelled = CancellationTokenSource.CreateLinkedTokenSource(Ct); await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            new ExternalDnsCoordinator(normalizer, network, clock).CollectAsync(Binding(clock), "example.test", new Authority(), cancelled.Token));
        Assert.Empty(normalizer.Inputs); Assert.Equal(0, network.Queries);
    }

    [Fact]
    public async Task Repeated_snapshot_request_is_rejected_instead_of_refetching()
    {
        var clock = new Clock(); var network = new Network(); var normalizer = new Normalizer((_, _) => Need("example.test"));
        var error = await Assert.ThrowsAsync<ExternalValidationException>(() =>
            new ExternalDnsCoordinator(normalizer, network, clock).CollectAsync(Binding(clock), "example.test", new Authority(), Ct));
        Assert.Equal("dns_budget_or_progress", error.Code); Assert.Equal(1, network.Queries); Assert.Equal(2, normalizer.Inputs.Count);
    }

    [Fact]
    public async Task Changing_snapshot_question_cannot_poison_another_answer()
    {
        var clock = new Clock(); var network = new Network { WrongBinding = true };
        var error = await Assert.ThrowsAsync<ExternalValidationException>(() =>
            new ExternalDnsCoordinator(new Normalizer((_, _) => Need("example.test")), network, clock)
                .CollectAsync(Binding(clock), "example.test", new Authority(), Ct));
        Assert.Equal("dns_snapshot_binding", error.Code);
    }

    [Fact]
    public async Task Worker_cannot_request_a_policy_for_an_unselected_check()
    {
        var clock = new Clock(); var network = new Network();
        var error = await Assert.ThrowsAsync<ExternalValidationException>(() =>
            new ExternalDnsCoordinator(new Normalizer((_, _) => Need(policy: true)), network, clock)
                .CollectAsync(Binding(clock), "example.test", new Authority(), Ct));
        Assert.Equal("invalid_worker_reply", error.Code); Assert.Equal(0, network.Policies);
    }

    [Fact]
    public async Task Policy_is_bounded_to_one_fetch_even_if_worker_repeats_the_request()
    {
        var clock = new Clock(); var network = new Network();
        var error = await Assert.ThrowsAsync<ExternalValidationException>(() =>
            new ExternalDnsCoordinator(new Normalizer((_, _) => Need(policy: true)), network, clock)
                .CollectAsync(Binding(clock, "mta_sts"), "example.test", new Authority(), Ct));
        Assert.Equal("dns_budget_or_progress", error.Code); Assert.Equal(1, network.Policies);
    }

    [Fact]
    public async Task Novel_queries_still_stop_at_the_round_limit()
    {
        var clock = new Clock(); var network = new Network(); var normalizer = new Normalizer((_, round) => Need("q" + round + ".test"));
        var error = await Assert.ThrowsAsync<ExternalValidationException>(() =>
            new ExternalDnsCoordinator(normalizer, network, clock).CollectAsync(Binding(clock), "example.test", new Authority(), Ct));
        Assert.Equal("dns_round_limit", error.Code); Assert.Equal(32, network.Queries); Assert.Equal(32, normalizer.Inputs.Count);
    }

    [Fact]
    public async Task Error_facts_produce_failed_coverage_instead_of_success()
    {
        var clock = new Clock(); var binding = Binding(clock);
        var collected = await new ExternalDnsCoordinator(new Normalizer((_, _) => Result(status: "error")), new Network(), clock)
            .CollectAsync(binding, "example.test", new Authority(), Ct);
        var report = ExternalReports.Validate(collected.Report, binding, clock.Now);
        Assert.False(report.Coverage.Complete); Assert.Equal("failed", report.State); Assert.Equal(1, report.Coverage.Errored);
    }

    [Theory]
    [InlineData("{\"schemaVersion\":\"wrong\",\"state\":\"result\",\"queries\":[],\"needsPolicy\":false,\"checks\":[]}")]
    [InlineData("{\"schemaVersion\":\"sikkerheit-checkdmarc-output-v1\",\"state\":\"needs_input\",\"queries\":[],\"needsPolicy\":false,\"checks\":[]}")]
    [InlineData("{\"schemaVersion\":\"sikkerheit-checkdmarc-output-v1\",\"state\":\"result\",\"queries\":[],\"needsPolicy\":false,\"checks\":[],\"sourceKind\":\"managed_runner\"}")]
    [InlineData("{\"schemaVersion\":\"sikkerheit-checkdmarc-output-v1\",\"state\":\"needs_input\",\"queries\":[{\"name\":\"127.0.0.1/secret\",\"type\":\"TXT\"}],\"needsPolicy\":false,\"checks\":[]}")]
    public async Task Invalid_worker_protocol_is_rejected_before_network_or_receipt(string reply)
    {
        var clock = new Clock(); var network = new Network();
        await Assert.ThrowsAsync<ExternalValidationException>(() =>
            new ExternalDnsCoordinator(new Normalizer((_, _) => Encoding.UTF8.GetBytes(reply)), network, clock)
                .CollectAsync(Binding(clock), "example.test", new Authority(), Ct));
        Assert.Equal(0, network.Queries); Assert.Equal(0, network.Policies);
    }
}
