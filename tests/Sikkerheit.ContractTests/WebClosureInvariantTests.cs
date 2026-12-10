using System.Text.Json;
using Sikkerheit.ContractTests.Invariants;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Platform;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.ContractTests;

/// <summary>The managed Nuclei reply: negative evidence only as a measured answer without a match.</summary>
[Enforcement("worker")]
public sealed class WebClosureInvariantTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly string[] Web = ["sikkerheit-directory-index", "sikkerheit-git-head", "sikkerheit-docker-catalog"];
    private static JsonElement[] Rows(object? facts, string status = "observed") => Web.Select(id => JsonSerializer.SerializeToElement(
        new { checkId = id, status, reasonCode = status == "observed" ? null : "unsupported", facts })).ToArray();

    [Fact, Invariant("INV-356")]
    public async Task Matched_false_is_stored_only_as_an_answer_without_match_and_other_negative_claims_have_no_effect()
    {
        await using var f = await ExternalManagedFixture.CreateAsync(postgres, "nuclei", Web, "http");
        await f.QueueAsync(); var lease = await f.ClaimAsync(); await f.BeginAsync(lease);
        foreach (var facts in new object[]
        {
            new { matched = false, evidenceKind = "content" }, new { matched = true, evidenceKind = "response" },
            new { matched = false, evidenceKind = (string?)null }, new { matched = (bool?)null, evidenceKind = "response" },
            new { matched = true, evidenceKind = "version" },
        })
            Assert.Equal("invalid_worker_reply",
                (await Assert.ThrowsAsync<ExternalValidationException>(() => f.TransportEvidenceAsync(lease, typedChecks: Rows(facts)))).Code);
        await using (var db = await f.Scopes.OrganizationAsync(f.Org, Ct))
            Assert.Empty(await ExternalServiceInputs.ReadAsync(db, f.Asset, Ct));

        // The image before this change declared positive_only and could not measure an answer; it is refused, not read as negative.
        await using (var db = await f.Scopes.OrganizationAsync(f.Org, Ct))
        {
            var context = await ExternalManagedRuns.LockAsync(db, lease, f.Run, f.Registry, f.Clock, true, Ct);
            var former = JsonSerializer.SerializeToUtf8Bytes(new { schemaVersion = "sikkerheit-transport-output-v1",
                unsupportedCapabilities = new[] { "positive_only" }, checks = Rows(new { matched = false, evidenceKind = "response" }) }, ApiJson.Options);
            Assert.Equal("invalid_worker_reply", Assert.Throws<ExternalValidationException>(() => ExternalTransportReply.Parse(former, context.Binding)).Code);
        }

        // A connection, TLS or timeout failure stays unsupported without facts: a partial report, never negative evidence.
        var noAnswer = await f.TransportEvidenceAsync(lease, typedChecks: Rows(null, "unsupported"));
        await f.CompleteAsync(lease, noAnswer);
        await using (var db = await f.Scopes.OrganizationAsync(f.Org, Ct))
            Assert.All((await ExternalServiceInputs.ReadAsync(db, f.Asset, Ct)).Values,
                row => Assert.Equal(JsonValueKind.Null, row.Evidence.GetProperty("facts").ValueKind));

        f.Clock.Freeze(f.Clock.GetUtcNow().AddSeconds(1)); var run = Guid.NewGuid();
        await f.QueueAsync(run); lease = await f.ClaimAsync(run); await f.BeginAsync(lease, run: run);
        var answered = await f.TransportEvidenceAsync(lease, typedChecks: Rows(new { matched = false, evidenceKind = "response" }), run: run);
        await f.CompleteAsync(lease, answered, run: run);
        await using (var db = await f.Scopes.OrganizationAsync(f.Org, Ct))
        {
            var facts = await ExternalServiceInputs.ReadAsync(db, f.Asset, Ct);
            Assert.Equal(3, facts.Count);
            Assert.All(facts.Values, row => Assert.Equal("response", row.Evidence.GetProperty("facts").GetProperty("evidenceKind").GetString()));
            Assert.All(facts.Values, row => Assert.Empty(row.Evidence.GetProperty("limitations").EnumerateArray()));
        }
    }
}
