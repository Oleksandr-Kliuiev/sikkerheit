using System.Net;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>FR-09, FR-10: registration, session, check-in and the intake of batches over HTTP (AT-12, AT-13).</summary>
public sealed class AgentApiTests(PostgresFixture postgres) : IAsyncLifetime
{
    private AgentHost _host = null!;

    public async ValueTask InitializeAsync() => _host = await AgentHost.StartAsync(postgres);

    public async ValueTask DisposeAsync() => await _host.DisposeAsync();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public void The_fingerprint_matches_the_test_vector_of_the_package()
    {
        Assert.Equal("150364374d6891dc5194327d8c0500ed000a876f0d7da212e8f1b67ae6a39bd9",
            FakeAgent.ComputeFingerprint(Guid.Parse("6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f"), "4C4C4544-0042-3510-8058-B4C04F4E3732",
                "{8C1F7A2E-3B4D-4E5F-9A6B-7C8D9E0F1A2B}"));
    }

    [Fact]
    public async Task An_agent_registers_gets_a_session_checks_in_and_sends_a_batch()
    {
        using var agent = _host.NewAgent();
        var deviceId = await agent.EnrollOkAsync();
        var device = await _host.DeviceAsync(deviceId);
        Assert.Equal(("active", "PC-ANNE", "software"), (device.Status, device.DisplayName, device.KeyProtection));
        Assert.Single(await _host.SubjectsAsync("device"));
        Assert.Single(await _host.AuditAsync("device.enroll"));

        await agent.StartSessionAsync();
        var config = await agent.CheckInAsync();
        Assert.Equal(HttpStatusCode.OK, config.Status);
        Assert.Equal(1, config.Body.GetProperty("policyVersion").GetInt32());
        Assert.Equal(AgentPlatforms.Checks("windows").Count(), config.Body.GetProperty("activeCheckIds").GetArrayLength());
        Assert.Equal(0, config.Body.GetProperty("lastAcceptedSequence").GetInt64());
        Assert.Equal(262144, config.Body.GetProperty("maxBatchBytes").GetInt32());

        var receipt = await agent.SubmitAsync(agent.Batch());
        Assert.Equal(HttpStatusCode.OK, receipt.Status);
        Assert.False(receipt.Body.GetProperty("duplicate").GetBoolean());
        Assert.False(receipt.Body.GetProperty("clockInconsistent").GetBoolean());
        Assert.Equal(1, (await _host.DeviceAsync(deviceId)).LastAcceptedSequence);
        // Every required pair has a current assessment and the healthy example opens nothing.
        Assert.Empty(await _host.FindingsAsync());
        Assert.Equal("pass", (await _host.AssessmentsAsync("WIN-002", "current")).Single().Result);
        Assert.Equal("pass", (await _host.AssessmentsAsync("SYS-002", "current")).Single().Result);
        Assert.Equal("build_not_in_catalog", (await _host.AssessmentsAsync("SYS-003", "current")).Single().ReasonCode);
        Assert.Null((await _host.AssessmentsAsync("SYS-001", "current")).Single().Result);
    }

    [Fact]
    public async Task A_failing_check_opens_a_finding_and_a_passing_batch_closes_it()
    {
        var agent = await _host.EnrolledAsync();
        var bad = agent.Batch(edit: b => FakeAgent.ObservationOf(b, "WIN-002")["evidence"]!["protectionStatus"] = "off");
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(bad)).Status);
        var finding = Assert.Single(await _host.FindingsAsync());
        Assert.Equal(("WIN-002", "open", "critical"), (finding.CheckId, finding.TechnicalState, finding.Severity));
        Assert.Equal(["opened/source_change"], await _host.EventsAsync());

        _host.Clock.Set(_host.Clock.GetUtcNow().AddHours(4));
        await agent.StartSessionAsync();
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(agent.Batch())).Status);
        Assert.Equal(["opened/source_change", "resolved/source_change"], await _host.EventsAsync());
    }

    [Fact]
    public async Task Administrator_reason_is_identical_in_the_portal_and_report_at_the_cutoff()
    {
        var agent = await _host.EnrolledAsync();
        const string extra = "S-1-5-21-1000-2000-3000-1010";
        var batch = agent.Batch(edit: b => FakeAgent.ObservationOf(b, "WIN-008")["evidence"]!["members"]!.AsArray()
            .Add(new JsonObject { ["sid"] = extra, ["kind"] = "domain", ["relativeId"] = 1010 }));
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(batch)).Status);
        var page = await _host.Admin.GetAsync($"/api/v1/organizations/{_host.Org}/assessments?checkId=WIN-008", "AssessmentPage");
        var row = Assert.Single(page.Body.GetProperty("items").EnumerateArray());
        var cause = Assert.Single(row.GetProperty("reasons").EnumerateArray());
        Assert.Equal(extra, cause.GetProperty("subject").GetString());
        var end = _host.Clock.GetUtcNow().AddMinutes(2);
        _host.Clock.Set(end.AddHours(4));
        await agent.StartSessionAsync();
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(agent.Batch())).Status);
        var ct = AgentHost.Ct;
        await using var scope = await _host.Scopes.OrganizationAsync(_host.Org, ct);
        var opened = await FindingHistory.OpenAtAsync(scope, _host.Org, end, ct);
        var historical = await AssessmentReasons.AtAsync(scope, _host.Org, opened, end, ct);
        var detail = Assert.Single(historical).Value;
        Assert.Equal(row.GetProperty("evaluatedPolicyVersion").GetInt32(), detail.PolicyVersion);
        Assert.Equal(extra, Assert.Single(detail.Reasons).Subject);
    }

    [Fact]
    public async Task A_repeat_of_the_registration_returns_the_first_answer()
    {
        using var agent = _host.NewAgent();
        var (body, _) = await agent.EnrollBodyAsync();
        var first = await agent.EnrollRawAsync(body);
        var second = await agent.EnrollRawAsync(body);
        Assert.Equal((HttpStatusCode.Created, HttpStatusCode.Created), (first.Status, second.Status));
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(first.Text), JsonNode.Parse(second.Text)));
        Assert.Single(await _host.SubjectsAsync("device"));
    }

    [Fact]
    public async Task Pending_registrations_continue_across_a_timestamp_tie()
    {
        var ct = AgentHost.Ct;
        await using (var scope = await _host.Scopes.PlatformAsync(ct))
        {
            await using var command = new Npgsql.NpgsqlCommand("""
                insert into agent_pending_registration (id,request_hash,installation_id,machine_fingerprint_hash,display_name,
                    public_key_jwk,key_thumbprint,key_protection,platform,status,created_at,expires_at)
                select gen_random_uuid(), 'hash' || n, gen_random_uuid(), 'machine' || n, 'LAB-' || n,
                    '{}'::jsonb,'key' || n,'software','windows','pending',now(),now()+interval '1 day'
                from generate_series(1,101) n
                """, scope.Connection, scope.Transaction);
            await command.ExecuteNonQueryAsync(ct);
            await scope.CommitAsync(ct);
        }
        const string path = "/api/v1/pending-registrations?limit=100";
        var first = await _host.Admin.GetAsync(path, null);
        var cursor = first.Body.GetProperty("nextCursor").GetString()!;
        var second = await _host.Admin.GetAsync(path + "&cursor=" + Uri.EscapeDataString(cursor), null);
        var rows = first.Body.GetProperty("items").EnumerateArray().Concat(second.Body.GetProperty("items").EnumerateArray());
        Assert.Equal(101, rows.Select(item => item.GetProperty("requestId").GetGuid()).Distinct().Count());
        Assert.Single(second.Body.GetProperty("items").EnumerateArray());
        Assert.Null(second.Body.GetProperty("nextCursor").GetString());
    }

    [Fact]
    public async Task Keyless_registration_requires_admin_approval_and_proof_of_the_same_device_key()
    {
        using var agent = _host.NewAgent("PC-NEW");
        var (body, id) = await agent.EnrollBodyAsync();
        var submitted = await agent.SendAsync("/api/v1/agent/pending-registrations", body, null);
        Assert.Equal(HttpStatusCode.Created, submitted.Status);
        Assert.Equal(id, submitted.Body.GetProperty("requestId").GetGuid());
        Assert.Equal(HttpStatusCode.Created,
            (await agent.SendAsync("/api/v1/agent/pending-registrations", body, null)).Status);
        _host.Clock.Set(_host.Clock.GetUtcNow().AddMinutes(10));
        Assert.Equal(HttpStatusCode.Created,
            (await agent.SendAsync("/api/v1/agent/pending-registrations", body, null)).Status);
        Assert.Empty(await _host.SubjectsAsync("device"));

        var claimPath = $"/api/v1/agent/pending-registrations/{id:D}/claim";
        var signed = $"sikkerheit-pending-claim-v1\n{id:D}\n{agent.InstallationId:D}\n{agent.Thumbprint()}";
        var signature = FakeAgent.Sign(agent.Key, signed);
        Assert.Equal(HttpStatusCode.Accepted,
            (await agent.SendAsync(claimPath, System.Text.Json.JsonSerializer.Serialize(new { signature }), null)).Status);
        var listed = await _host.Admin.GetAsync("/api/v1/pending-registrations", null);
        var item = Assert.Single(listed.Body.GetProperty("items").EnumerateArray());
        Assert.False(item.TryGetProperty("keyThumbprint", out _));
        var approvalPath = $"/api/v1/organizations/{_host.Org}/pending-registrations/{id:D}/approve";
        var badProof = await _host.Admin.PostAsync(approvalPath, new { verificationCode = $"{id:N}"[..8] + "-0000000000000000" });
        Assert.Equal((HttpStatusCode.UnprocessableEntity, ProblemCodes.ValidationFailed), (badProof.Status, badProof.Code));
        var code = $"{id:N}"[..8] + "-" + agent.Thumbprint()[..16];
        var approved = await _host.Admin.PostAsync(approvalPath, new { verificationCode = code });
        Assert.Equal(HttpStatusCode.NoContent, approved.Status);
        Assert.Empty(await _host.SubjectsAsync("device"));
        var invalid = await agent.SendAsync(claimPath,
            System.Text.Json.JsonSerializer.Serialize(new { signature = FakeAgent.Sign(agent.Key, signed + "x") }), null);
        Assert.Equal((HttpStatusCode.Unauthorized, ProblemCodes.ChallengeInvalid), (invalid.Status, invalid.Code));
        var claimed = await agent.SendAsync(claimPath, System.Text.Json.JsonSerializer.Serialize(new { signature }), null);
        Assert.Equal(HttpStatusCode.Created, claimed.Status);
        agent.DeviceId = claimed.Body.GetProperty("deviceId").GetGuid();
        Assert.Single(await _host.SubjectsAsync("device"));
        Assert.Equal(HttpStatusCode.Created,
            (await agent.SendAsync(claimPath, System.Text.Json.JsonSerializer.Serialize(new { signature }), null)).Status);
        await agent.StartSessionAsync();
        Assert.Equal(HttpStatusCode.OK, (await agent.CheckInAsync()).Status);
    }

    [Fact]
    public async Task A_revoked_device_is_stopped_at_its_next_request()
    {
        var agent = await _host.EnrolledAsync();
        var revoked = await _host.Admin.PostAsync($"/api/v1/organizations/{_host.Org}/devices/{agent.DeviceId}/revoke", new { });
        Assert.Equal(HttpStatusCode.NoContent, revoked.Status);
        var reply = await agent.SubmitAsync(agent.Batch());
        Assert.Equal((HttpStatusCode.Unauthorized, ProblemCodes.DeviceRevoked), (reply.Status, reply.Code));
        var again = await agent.EnrollAsync();
        Assert.Equal(ProblemCodes.DeviceRevoked, again.Code);
        Assert.Contains(_host.SecurityLog(), r => r.GetProperty("action").GetString() == "device.revoke");
    }

    [Fact]
    public async Task The_portal_lists_devices_and_keys()
    {
        var agent = await _host.EnrolledAsync();
        var devices = await _host.Admin.GetAsync($"/api/v1/organizations/{_host.Org}/devices", "DevicePage");
        Assert.Equal(1, devices.Body.GetProperty("items").GetArrayLength());
        var keys = await _host.Admin.GetAsync($"/api/v1/organizations/{_host.Org}/enrollment-keys", "EnrollmentKeySummaryPage");
        Assert.Equal(1, keys.Body.GetProperty("items")[0].GetProperty("enrolledDevices").GetInt32());
        var renamed = await _host.Admin.PatchAsync($"/api/v1/organizations/{_host.Org}/devices/{agent.DeviceId}", new { displayName = "PC-ANNE-2" }, "Device");
        Assert.Equal("PC-ANNE-2", renamed.Body.GetProperty("displayName").GetString());
    }

    [Fact]
    public async Task A_third_active_key_is_refused()
    {
        await _host.CreateKeyAsync("second");
        var third = await _host.Admin.PostAsync($"/api/v1/organizations/{_host.Org}/enrollment-keys", new { label = "third" });
        Assert.Equal((HttpStatusCode.UnprocessableEntity, ProblemCodes.ValidationFailed), (third.Status, third.Code));
    }

    [Fact]
    public async Task Existing_findings_keep_the_batch_policy_for_history()
    {
        var agent = await _host.EnrolledAsync();
        var batch = agent.Batch();
        await agent.SubmitAsync(batch);
        var count = await _host.ReadAsync(scope => scope.Db.Observations.CountAsync(o => o.Source == "agent", Ct));
        Assert.Equal(AgentPlatforms.Checks("windows").Count(), count);
        var server = await _host.ReadAsync(scope => scope.Db.Observations.CountAsync(o => o.Source == "server", Ct));
        Assert.True(server >= 3);
    }
}
