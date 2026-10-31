using System.Net;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Operations;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class PatchQualificationFlowTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Attestations_esu_and_revocation_recalculate_without_cross_customer_access()
    {
        await using var host = await AgentHost.StartAsync(postgres);
        await host.MoveToAsync(new DateTimeOffset(2026, 10, 28, 12, 0, 0, TimeSpan.Zero));
        Assert.Equal(HttpStatusCode.Created, (await host.NewPolicyAsync(p => SyntheticWindowsData.Configure(p, true))).Status);
        var agent = await host.EnrolledAsync();
        var batch = SyntheticWindowsData.Batch(agent, "healthy");
        var inventory = FakeAgent.ObservationOf(batch, "WIN-011")["evidence"]!;
        inventory["editionId"] = "Professional"; inventory["displayVersion"] = "22H2";
        inventory["build"] = 19045; inventory["ubr"] = 7725; inventory["architecture"] = "x64";
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(batch)).Status);
        var reviewPath = $"/api/v1/organizations/{host.Org}/devices/{agent.DeviceId}/check-review";
        var beforeReview = await host.Admin.GetAsync(reviewPath, "DeviceCheckReview");
        Assert.Equal(HttpStatusCode.OK, beforeReview.Status);
        Assert.True(beforeReview.Body.GetProperty("informationalOnly").GetBoolean());
        Assert.Equal("unknown", beforeReview.Body.GetProperty("software").GetProperty("status").GetString());
        foreach (var item in new[] { (Month: "2026-09", Ubr: 7725, Kb: "5122878", Date: "2026-09-08T00:00:00Z"),
                                     (Month: "2026-10", Ubr: 7807, Kb: "5126657", Date: "2026-10-13T00:00:00Z") })
        {
            Assert.Equal(HttpStatusCode.Accepted, (await host.ImportReleasesAsync(item.Month,
                new AgentHost.ReleaseEntry(19045, item.Ubr, item.Kb, "security_monthly", item.Month, item.Date))).Status);
            Assert.Equal(HttpStatusCode.OK, (await host.VerifyMonthAsync(item.Month)).Status);
        }
        await host.SweepAsync("before-proof");
        Assert.Equal("partial_data", (await host.AssessmentsAsync("SYS-003", "current"))[0].ReasonCode);
        var branchPath = "/api/v1/windows-releases/attestations";
        var branchReader = await StaffClient.SignInAsync(host.Factory, "Reader");
        Assert.Equal(HttpStatusCode.Forbidden, (await branchReader.GetAsync(branchPath)).Status);
        Assert.NotEqual(HttpStatusCode.OK, (await host.Admin.PostAsync(branchPath, new { branchBuild = 19045,
            securityMonth = "2026-09", monthlyKb = "5999999", requiresEsu = false, source = "synthetic test", reviewed = true })).Status);
        Assert.NotEqual(HttpStatusCode.OK, (await host.Admin.PostAsync(branchPath, new { branchBuild = 19045,
            securityMonth = "2026-09", monthlyKb = "5122878", requiresEsu = false, source = "synthetic test", reviewed = false })).Status);
        var sept = await host.Admin.PostAsync(branchPath, new { branchBuild = 19045, securityMonth = "2026-09", monthlyKb = "5122878", requiresEsu = false, source = "synthetic test", reviewed = true }, "PatchProofReceipt");
        var oct = await host.Admin.PostAsync(branchPath, new { branchBuild = 19045, securityMonth = "2026-10", monthlyKb = "5126657", requiresEsu = true, source = "synthetic test", reviewed = true }, "PatchProofReceipt");
        Assert.Equal(HttpStatusCode.OK, sept.Status); Assert.Equal(HttpStatusCode.OK, oct.Status);
        Assert.NotEqual(HttpStatusCode.OK, (await host.Admin.PostAsync(branchPath, new { branchBuild = 19045, securityMonth = "2026-10", monthlyKb = "5126657", requiresEsu = true, source = "synthetic test", reviewed = true })).Status);
        var branches = await host.Admin.GetAsync(branchPath, "PatchBranchAttestationPage");
        Assert.Equal(2, branches.Body.GetProperty("items").GetArrayLength());
        var scheduler = host.Factory.Services.GetRequiredService<Scheduler>();
        await scheduler.RunOnceAsync(Ct); await host.RunJobsAsync();
        Assert.Equal("partial_data", (await host.AssessmentsAsync("SYS-003", "current"))[0].ReasonCode);
        var path = $"/api/v1/organizations/{host.Org}/devices/{agent.DeviceId}/esu-evidence";
        var body = new { validFrom = "2026-10-01T00:00:00Z", validUntil = "2026-11-01T00:00:00Z", source = "synthetic test", reviewed = true };
        var reader = await StaffClient.SignInAsync(host.Factory, "Reader");
        Assert.Equal(HttpStatusCode.Forbidden, (await reader.PostAsync(path, body)).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.Admin.PostAsync(path, body, csrf: false)).Status);
        var proof = await host.Admin.PostAsync(path, body, "PatchProofReceipt");
        Assert.Equal(HttpStatusCode.OK, proof.Status);
        var id = proof.Body.GetProperty("id").GetGuid();
        Assert.Single((await host.Admin.GetAsync(path, "PatchEsuEvidencePage")).Body.GetProperty("items").EnumerateArray());
        await host.RunJobsAsync();
        var current = (await host.AssessmentsAsync("SYS-003", "current"))[0];
        Assert.Equal(("fail", "warning"), (current.Result, current.Severity));
        var afterProofReview = await host.Admin.GetAsync(reviewPath, "DeviceCheckReview");
        Assert.Equal(HttpStatusCode.OK, afterProofReview.Status);
        Assert.True(afterProofReview.Body.GetProperty("informationalOnly").GetBoolean());
        Assert.Equal("unknown", afterProofReview.Body.GetProperty("software").GetProperty("status").GetString());
        var afterReviewAssessment = (await host.AssessmentsAsync("SYS-003", "current"))[0];
        Assert.Equal(("fail", "warning"), (afterReviewAssessment.Result, afterReviewAssessment.Severity));
        var (configuration, version) = await host.PolicyAsync();
        var preview = await host.Admin.PostAsync($"/api/v1/organizations/{host.Org}/policy-impact", new { configuration }, "PolicyImpact", $"\"{version}\"");
        Assert.Equal(HttpStatusCode.OK, preview.Status);
        Assert.Contains(preview.Body.GetProperty("transitions").EnumerateArray(), item =>
            item.GetProperty("checkId").GetString() == "SYS-003" && item.GetProperty("before").GetString() == "warning" && item.GetProperty("after").GetString() == "warning");
        var octId = oct.Body.GetProperty("id").GetGuid();
        Assert.Equal(HttpStatusCode.NoContent, (await host.Admin.PostAsync(branchPath + $"/{octId}/revoke", new { })).Status);
        await scheduler.RunOnceAsync(Ct); await host.RunJobsAsync();
        current = (await host.AssessmentsAsync("SYS-003", "current"))[0];
        Assert.Equal(("unknown", "partial_data"), (current.Result, current.ReasonCode));
        var again = await host.Admin.PostAsync(branchPath, new { branchBuild = 19045, securityMonth = "2026-10", monthlyKb = "5126657", requiresEsu = true, source = "synthetic test", reviewed = true }, "PatchProofReceipt");
        Assert.Equal(HttpStatusCode.OK, again.Status);
        await scheduler.RunOnceAsync(Ct); await host.RunJobsAsync();
        current = (await host.AssessmentsAsync("SYS-003", "current"))[0];
        Assert.Equal(("fail", "warning"), (current.Result, current.Severity));
        var other = await host.Admin.PostAsync("/api/v1/organizations", new { name = "Other", timezone = "Europe/Oslo", reportLanguage = "en" }, "Organization");
        var otherOrg = other.Body.GetProperty("id").GetGuid();
        Assert.Equal(HttpStatusCode.NotFound, (await host.Admin.PostAsync($"/api/v1/organizations/{otherOrg}/devices/{agent.DeviceId}/esu-evidence/{id}/revoke", new { })).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await host.Admin.GetAsync($"/api/v1/organizations/{otherOrg}/devices/{agent.DeviceId}/esu-evidence")).Status);
        Assert.Equal(HttpStatusCode.NoContent, (await host.Admin.PostAsync(path + $"/{id}/revoke", new { })).Status);
        var esuHistory = (await host.Admin.GetAsync(path, "PatchEsuEvidencePage")).Body.GetProperty("items");
        Assert.NotEqual(System.Text.Json.JsonValueKind.Null, esuHistory[0].GetProperty("revokedAt").ValueKind);
        await host.RunJobsAsync();
        current = (await host.AssessmentsAsync("SYS-003", "current"))[0];
        Assert.Equal(("unknown", "partial_data"), (current.Result, current.ReasonCode));
        Assert.Single(await host.AuditAsync("patch.esu_create"));
        Assert.Single(await host.AuditAsync("patch.esu_revoke"));
        var replacement = await host.Admin.PostAsync(path, body, "PatchProofReceipt");
        Assert.Equal(HttpStatusCode.OK, replacement.Status);
        await host.RunJobsAsync();
        current = (await host.AssessmentsAsync("SYS-003", "current"))[0];
        Assert.Equal(("fail", "warning"), (current.Result, current.Severity));
        var restore = await host.Factory.Services.GetRequiredService<RestoreReplay>().RunAsync(
            new RestoreOptions(host.Clock.GetUtcNow().AddHours(-1), Drill: true), Ct);
        Assert.True(restore.Verification.Passed, string.Join("; ", restore.Verification.Problems));
        var afterRestore = (await host.Admin.GetAsync(path, "PatchEsuEvidencePage")).Body.GetProperty("items");
        Assert.All(afterRestore.EnumerateArray(), row => Assert.NotEqual(System.Text.Json.JsonValueKind.Null, row.GetProperty("revokedAt").ValueKind));
        var branchAfterRestore = (await host.Admin.GetAsync(branchPath, "PatchBranchAttestationPage")).Body.GetProperty("items");
        Assert.All(branchAfterRestore.EnumerateArray(), row => Assert.NotEqual(System.Text.Json.JsonValueKind.Null, row.GetProperty("revokedAt").ValueKind));
        current = (await host.AssessmentsAsync("SYS-003", "current"))[0];
        Assert.Equal(("unknown", "partial_data"), (current.Result, current.ReasonCode));

    }
}
