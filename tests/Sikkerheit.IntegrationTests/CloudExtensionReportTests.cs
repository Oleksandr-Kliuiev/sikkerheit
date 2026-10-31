using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Sikkerheit.Host.M365;
using Sikkerheit.Host.Reports;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>Optional cloud modules from synthetic service responses to persisted weekly report.</summary>
public sealed class CloudExtensionReportTests(PostgresFixture postgres)
{
    [Theory]
    [InlineData(false, false, false, false, false, false, false, false, false, false, false)]
    [InlineData(true, false, false, false, false, false, false, false, false, false, false)]
    [InlineData(false, true, false, false, false, false, false, false, false, false, false)]
    [InlineData(false, true, true, false, false, false, false, false, false, false, false)]
    [InlineData(false, false, false, true, false, false, false, false, false, false, false)]
    [InlineData(false, false, false, false, true, false, false, false, false, false, false)]
    [InlineData(false, false, false, false, false, true, false, false, false, false, false)]
    [InlineData(false, false, false, false, false, false, true, false, false, false, false)]
    [InlineData(false, false, false, false, false, false, false, true, false, false, false)]
    [InlineData(false, false, false, false, false, true, false, false, true, false, false)]
    [InlineData(false, false, false, false, false, false, false, false, false, true, false)]
    [InlineData(false, false, false, false, false, true, false, false, false, false, true)]
    [InlineData(false, false, false, false, true, true, false, false, false, false, false)]
    public async Task Optional_cloud_facts_flow_through_run_database_and_report(bool intuneDenied, bool intunePartial, bool unsafeNextLink, bool appPartial, bool permissionPartial, bool permissionObserved, bool defenderMixed, bool intuneMixed, bool delegatedPartial, bool duplicateOwner, bool duplicatePrincipal)
    {
        using var defender = new DefenderHandler(defenderMixed);
        await using var host = await AgentHost.StartAsync(postgres, factory =>
        {
            foreach (var option in new[] { "IntuneEnabled", "DefenderEndpointEnabled", "SecureScoreEnabled", "ApplicationGovernanceEnabled" })
                factory.Settings["M365:" + option] = "true";
            factory.ConfigureExtraServices = services =>
            {
                services.RemoveAll<DefenderTokens>();
                services.AddSingleton(new DefenderTokens(new SyntheticTokens()));
                services.AddHttpClient<DefenderEndpointClient>().ConfigurePrimaryHttpMessageHandler(() => defender);
            };
        });
        var tenant = host.Factory.Graph.AddTenant();
        tenant.AddUser("synthetic");
        tenant.ExtraResponses["/deviceManagement/managedDevices"] = JsonNode.Parse("""{"value":[{"id":"11111111-1111-4111-8111-111111111111","azureADDeviceId":"22222222-2222-4222-8222-222222222222","lastSyncDateTime":"2026-10-14T07:00:00Z","complianceState":"compliant","isEncrypted":true,"userPrincipalName":"private-canary@example.invalid"}]}""")!;
        if (intuneMixed)
        {
            var devices = tenant.ExtraResponses["/deviceManagement/managedDevices"]!["value"]!.AsArray();
            devices.Add(JsonNode.Parse("""{"id":"99999999-9999-4999-8999-999999999999","lastSyncDateTime":"2026-10-14T07:00:00Z","complianceState":"noncompliant","isEncrypted":false}"""));
            devices.Add(JsonNode.Parse("""{"id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","lastSyncDateTime":"2026-10-14T07:00:00Z"}"""));
        }
        if (intunePartial && !unsafeNextLink)
        {
            var devices = tenant.ExtraResponses["/deviceManagement/managedDevices"]!["value"]!.AsArray();
            devices.Add(devices[0]!.DeepClone()); // Duplicate ID must make the source incomplete.
        }
        if (unsafeNextLink)
            tenant.ExtraResponses["/deviceManagement/managedDevices"]!["@odata.nextLink"] = "https://outside.example.invalid/unsafe-should-not-be-called";
        tenant.ExtraResponses["/servicePrincipals"] = JsonNode.Parse("""{"value":[{"id":"33333333-3333-4333-8333-333333333333","appId":"44444444-4444-4444-8444-444444444444","accountEnabled":true,"appRoles":[],"oauth2PermissionScopes":[]}]}""")!;
        tenant.ExtraResponses["/applications"] = JsonNode.Parse("""{"value":[{"id":"44444444-4444-4444-8444-444444444444","appId":"44444444-4444-4444-8444-444444444444","keyCredentials":[],"passwordCredentials":[{"keyId":"55555555-5555-4555-8555-555555555555","endDateTime":"2026-11-01T00:00:00Z","secretText":"private-secret-canary"}]}]}""")!;
        tenant.ExtraResponses["/oauth2PermissionGrants"] = JsonNode.Parse("""{"value":[]}""")!;
        tenant.ExtraResponses["/servicePrincipals/33333333-3333-4333-8333-333333333333/appRoleAssignments"] = JsonNode.Parse("""{"value":[]}""")!;
        tenant.ExtraResponses["/applications/44444444-4444-4444-8444-444444444444/owners"] = JsonNode.Parse("""{"value":[{"id":"66666666-6666-4666-8666-666666666666","displayName":"private-owner-canary"}]}""")!;
        tenant.ExtraResponses["/security/secureScores"] = JsonNode.Parse("""{"value":[{"createdDateTime":"2026-10-14T07:00:00Z","currentScore":70,"maxScore":100}]}""")!;
        if (permissionObserved)
        {
            tenant.ExtraResponses["/servicePrincipals"]!["value"]![0]!["appRoles"] = JsonNode.Parse("""[{"id":"88888888-8888-4888-8888-888888888888","value":"Files.Read.All"}]""")!;
            tenant.ExtraResponses["/servicePrincipals/33333333-3333-4333-8333-333333333333/appRoleAssignments"] = JsonNode.Parse("""{"value":[{"resourceId":"33333333-3333-4333-8333-333333333333","appRoleId":"88888888-8888-4888-8888-888888888888"}]}""")!;
            tenant.ExtraResponses["/oauth2PermissionGrants"] = JsonNode.Parse("""{"value":[{"clientId":"33333333-3333-4333-8333-333333333333","resourceId":"33333333-3333-4333-8333-333333333333","scope":"User.Read"}]}""")!;
        }
        if (delegatedPartial)
            tenant.ExtraResponses["/oauth2PermissionGrants"]!["@odata.nextLink"] = "https://outside.example.invalid/unsafe-delegated-should-not-be-called";
        if (permissionPartial)
            tenant.ExtraResponses["/servicePrincipals/33333333-3333-4333-8333-333333333333/appRoleAssignments"]!["value"]!.AsArray().Add(
                JsonNode.Parse("""{"resourceId":"77777777-7777-4777-8777-777777777777","appRoleId":"88888888-8888-4888-8888-888888888888"}"""));
        if (appPartial)
        {
            var app = tenant.ExtraResponses["/applications"]!["value"]![0]!.AsObject();
            app.Remove("keyCredentials");
            app["passwordCredentials"]![0]!["endDateTime"] = null;
            tenant.ExtraResponses["/applications/44444444-4444-4444-8444-444444444444/owners"] = JsonNode.Parse("""{"value":[{"id":"invalid-owner-id"}]}""")!;
        }
        if (duplicateOwner)
        {
            var owners = tenant.ExtraResponses["/applications/44444444-4444-4444-8444-444444444444/owners"]!["value"]!.AsArray();
            owners.Add(owners[0]!.DeepClone());
        }
        if (duplicatePrincipal)
        {
            var principals = tenant.ExtraResponses["/servicePrincipals"]!["value"]!.AsArray();
            principals.Add(principals[0]!.DeepClone());
        }
        if (intuneDenied) tenant.Forbidden.Add("/deviceManagement/managedDevices");
        var ids = Enumerable.Range(8, 5).Select(n => $"M365-{n:000}").ToArray();
        var policy = await host.NewPolicyAsync(p =>
        {
            var active = p["activeCheckIds"]!.AsArray();
            foreach (var id in ids)
            {
                if (!active.Any(x => x!.GetValue<string>() == id)) active.Add(id);
                p["checks"]![id]!["assessmentMode"] = "informational";
            }
        });
        Assert.Equal(HttpStatusCode.Created, policy.Status);
        var prefix = $"/api/v1/organizations/{host.Org}";
        Assert.Equal(HttpStatusCode.Created, (await host.Admin.PostAsync(prefix + "/m365-connection/consent", new { tenantHint = tenant.TenantId.ToString() })).Status);
        Assert.Equal(HttpStatusCode.OK, (await host.Admin.PostAsync(prefix + "/m365-connection/verify", new { })).Status);
        await host.RunJobsAsync();
        var savedChecks = await host.ReadAsync(s => s.Db.Observations.AsNoTracking().Where(o => ids.Contains(o.CheckId)).Select(o => new { o.CheckId, o.CollectionStatus, o.ReasonCode, o.Evidence }).ToListAsync(AgentHost.Ct));
        foreach (var id in ids)
        {
            var observation = Assert.Single(savedChecks, o => o.CheckId == id);
            Assert.Equal(intuneDenied && id == "M365-008" ? "unavailable" : "collected", observation.CollectionStatus);
            if (intuneDenied && id == "M365-008") Assert.Equal("permission_denied", observation.ReasonCode);
        }
        foreach (var observation in savedChecks.Where(o => o.Evidence is not null))
        {
            Assert.DoesNotContain("private-canary", observation.Evidence!, StringComparison.Ordinal);
            Assert.DoesNotContain("private-secret-canary", observation.Evidence!, StringComparison.Ordinal);
            Assert.DoesNotContain("private-owner-canary", observation.Evidence!, StringComparison.Ordinal);
        }
        if (!intuneDenied)
        {
            using var intune = JsonDocument.Parse(savedChecks.Single(o => o.CheckId == "M365-008").Evidence!);
            var devices = intune.RootElement.GetProperty("devices").EnumerateArray().ToArray();
            Assert.Equal(intuneMixed ? 3 : 1, devices.Length);
            var device = devices[0];
            Assert.Equal("compliant", device.GetProperty("complianceState").GetString());
            Assert.True(device.GetProperty("encrypted").GetBoolean());
            Assert.Equal(!intunePartial, intune.RootElement.GetProperty("complete").GetBoolean());
        }
        using (var mde = JsonDocument.Parse(savedChecks.Single(o => o.CheckId == "M365-009").Evidence!))
            Assert.Equal(defenderMixed ? 3 : 1, mde.RootElement.GetProperty("devices").GetArrayLength());
        using (var score = JsonDocument.Parse(savedChecks.Single(o => o.CheckId == "M365-010").Evidence!))
            Assert.Equal(70, score.RootElement.GetProperty("currentScore").GetDecimal());
        foreach (var id in new[] { "M365-011", "M365-012" })
        {
            using var apps = JsonDocument.Parse(savedChecks.Single(o => o.CheckId == id).Evidence!);
            var app = Assert.Single(apps.RootElement.GetProperty("applications").EnumerateArray());
            if (appPartial || duplicateOwner) Assert.Equal(JsonValueKind.Null, app.GetProperty("ownerCount").ValueKind);
            else Assert.Equal(1, app.GetProperty("ownerCount").GetInt32());
            Assert.Single(app.GetProperty("credentials").EnumerateArray());
            Assert.Equal(!appPartial, app.GetProperty("credentialsComplete").GetBoolean());
            Assert.Equal(!(permissionPartial || delegatedPartial || duplicatePrincipal), app.GetProperty("permissionsComplete").GetBoolean());
            Assert.Equal(!(delegatedPartial || duplicatePrincipal), apps.RootElement.GetProperty("complete").GetBoolean());
            if (id == "M365-011" && permissionObserved)
            {
                Assert.Single(app.GetProperty("applicationPermissions").EnumerateArray());
                Assert.Single(app.GetProperty("delegatedPermissions").EnumerateArray());
            }
        }
        Assert.Equal(1, defender.Requests);
        Assert.DoesNotContain(host.Factory.Graph.Requests, request => request.Contains("unsafe-should-not-be-called", StringComparison.Ordinal) || request.Contains("unsafe-delegated-should-not-be-called", StringComparison.Ordinal));
        var assessmentPage = await host.Admin.GetAsync(prefix + "/assessments?checkId=M365-010", "AssessmentPage");
        Assert.Equal(HttpStatusCode.OK, assessmentPage.Status);
        var infoAssessment = Assert.Single(assessmentPage.Body.GetProperty("items").EnumerateArray());
        Assert.Equal("informational", infoAssessment.GetProperty("assessmentMode").GetString());
        Assert.Equal(JsonValueKind.Null, infoAssessment.GetProperty("result").ValueKind);
        Assert.Equal(Sikkerheit.Host.Assessment.Texts.Explanation("{\"explanation\":\"common.informational_source\"}", "nb"),
            infoAssessment.GetProperty("explanation").GetString());
        var assessedPage = await host.Admin.GetAsync(prefix + "/assessments?checkId=M365-005", "AssessmentPage");
        Assert.Equal(HttpStatusCode.OK, assessedPage.Status);
        var assessed = Assert.Single(assessedPage.Body.GetProperty("items").EnumerateArray());
        Assert.Equal("assessed", assessed.GetProperty("assessmentMode").GetString());
        var assessedBasis = await host.ReadAsync(s => s.Db.Assessments.AsNoTracking()
            .Where(a => a.CheckId == "M365-005").Select(a => a.BasisSnapshot).SingleAsync(AgentHost.Ct));
        Assert.Equal(Sikkerheit.Host.Assessment.Texts.Explanation(assessedBasis, "nb"), assessed.GetProperty("explanation").GetString());
        if (permissionPartial || delegatedPartial || duplicatePrincipal)
        {
            var permissionPage = await host.Admin.GetAsync(prefix + "/assessments?checkId=M365-011", "AssessmentPage");
            Assert.Equal(HttpStatusCode.OK, permissionPage.Status);
            var permissionAssessment = Assert.Single(permissionPage.Body.GetProperty("items").EnumerateArray());
            Assert.Equal("partial_data", permissionAssessment.GetProperty("reasonCode").GetString());
            Assert.Equal(Sikkerheit.Host.Assessment.Texts.Explanation("{\"explanation\":\"common.informational_partial\"}", "nb"),
                permissionAssessment.GetProperty("explanation").GetString());
        }
        if (appPartial || duplicateOwner)
        {
            var appPage = await host.Admin.GetAsync(prefix + "/assessments?checkId=M365-012", "AssessmentPage");
            Assert.Equal(HttpStatusCode.OK, appPage.Status);
            var appAssessment = Assert.Single(appPage.Body.GetProperty("items").EnumerateArray());
            Assert.Equal("partial_data", appAssessment.GetProperty("reasonCode").GetString());
            Assert.Equal(Sikkerheit.Host.Assessment.Texts.Explanation("{\"explanation\":\"common.informational_partial\"}", "nb"),
                appAssessment.GetProperty("explanation").GetString());
        }
        if (intunePartial)
        {
            var partialPage = await host.Admin.GetAsync(prefix + "/assessments?checkId=M365-008", "AssessmentPage");
            Assert.Equal(HttpStatusCode.OK, partialPage.Status);
            var partial = Assert.Single(partialPage.Body.GetProperty("items").EnumerateArray());
            Assert.Equal("partial_data", partial.GetProperty("reasonCode").GetString());
            Assert.Equal(JsonValueKind.Null, partial.GetProperty("result").ValueKind);
        }
        if (intuneDenied)
        {
            var unavailablePage = await host.Admin.GetAsync(prefix + "/assessments?checkId=M365-008", "AssessmentPage");
            Assert.Equal(HttpStatusCode.OK, unavailablePage.Status);
            var unavailable = Assert.Single(unavailablePage.Body.GetProperty("items").EnumerateArray());
            Assert.Equal("permission_denied", unavailable.GetProperty("reasonCode").GetString());
            var unavailableBasis = await host.ReadAsync(s => s.Db.Assessments.AsNoTracking()
                .Where(a => a.CheckId == "M365-008").Select(a => a.BasisSnapshot).SingleAsync(AgentHost.Ct));
            Assert.Equal(Sikkerheit.Host.Assessment.Texts.Explanation(unavailableBasis, "nb"), unavailable.GetProperty("explanation").GetString());
        }
        await host.MoveToAsync(DateTimeOffset.Parse("2026-10-19T07:00:00Z"));
        var response = await host.Admin.PostAsync(prefix + "/reports", new { periodStart = "2026-10-11T22:00:00Z", periodEnd = "2026-10-18T22:00:00Z", format = "html", kind = "weekly" });
        Assert.Equal(HttpStatusCode.Accepted, response.Status);
        await host.RunJobsAsync();
        var idReport = response.Body.GetProperty("id").GetGuid();
        var report = await host.ReadAsync(s => s.Db.Reports.AsNoTracking().SingleAsync(r => r.Id == idReport, AgentHost.Ct));
        var snapshot = JsonSerializer.Deserialize<ReportSnapshot>(report.Snapshot!, new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        var download = await host.Admin.DownloadAsync(prefix + "/reports/" + idReport + "/download");
        Assert.Equal(HttpStatusCode.OK, download.Status);
        foreach (var id in ids)
        {
            var row = Assert.Single(snapshot.InformationalChecks!, row => row.CheckId == id);
            if (intuneDenied && id == "M365-008") Assert.NotEmpty(row.Explanation);
            Assert.Contains(ReportTexts.Get("information." + id, snapshot.Language), download.Text, StringComparison.Ordinal);
            if ((id == "M365-011" && (permissionPartial || delegatedPartial || duplicatePrincipal)) ||
                (id == "M365-012" && (appPartial || duplicateOwner || delegatedPartial || duplicatePrincipal)))
            {
                var explanation = Sikkerheit.Host.Assessment.Texts.Explanation("{\"explanation\":\"common.informational_partial\"}", snapshot.Language);
                Assert.Equal(explanation, row.Explanation);
                Assert.Contains(System.Net.WebUtility.HtmlEncode(explanation), download.Text, StringComparison.Ordinal);
            }
        }
        if (delegatedPartial || duplicatePrincipal)
        {
            foreach (var checkId in new[] { "M365-011", "M365-012" })
            {
                var row = Assert.Single(snapshot.InformationalChecks!, r => r.CheckId == checkId);
                var complete = Assert.Single(row.Facts!, f => f.Label == ReportTexts.Get("fact.cloudSourceComplete", snapshot.Language));
                Assert.Equal(ReportTexts.Get("no", snapshot.Language), complete.Value);
                Assert.Contains(complete.Label, download.Text, StringComparison.Ordinal);
            }
            var permissions = Assert.Single(snapshot.InformationalChecks!, r => r.CheckId == "M365-011");
            Assert.Equal("1", Assert.Single(permissions.Facts!, f => f.Label == ReportTexts.Get("fact.appsIncompletePermissions", snapshot.Language)).Value);
            Assert.Equal("1", Assert.Single(permissions.Facts!, f => f.Label == ReportTexts.Get("fact.observedDelegatedPermissions", snapshot.Language)).Value);
        }
        if (duplicateOwner)
        {
            var applications = Assert.Single(snapshot.InformationalChecks!, r => r.CheckId == "M365-012");
            Assert.Equal("1", Assert.Single(applications.Facts!, f => f.Label == ReportTexts.Get("fact.localAppsUnknownOwner", snapshot.Language)).Value);
            Assert.Equal("0", Assert.Single(applications.Facts!, f => f.Label == ReportTexts.Get("fact.localAppsNoOwner", snapshot.Language)).Value);
        }
        foreach (var privateValue in new[] { "private-canary", "private-secret-canary", "private-owner-canary" })
        {
            Assert.DoesNotContain(privateValue, report.Snapshot!, StringComparison.Ordinal);
            Assert.DoesNotContain(privateValue, download.Text, StringComparison.Ordinal);
        }
        await host.MoveToAsync(DateTimeOffset.Parse("2026-11-02T07:00:00Z"));
        var monthly = await host.Admin.PostAsync(prefix + "/reports", new
        {
            periodStart = "2026-09-30T22:00:00Z", periodEnd = "2026-10-31T23:00:00Z", format = "html", kind = "monthly"
        });
        Assert.Equal(HttpStatusCode.Accepted, monthly.Status);
        await host.RunJobsAsync();
        var monthlyId = monthly.Body.GetProperty("id").GetGuid();
        var monthlyReport = await host.ReadAsync(s => s.Db.Reports.AsNoTracking().SingleAsync(r => r.Id == monthlyId, AgentHost.Ct));
        Assert.Equal("ready", monthlyReport.State);
        var monthlySnapshot = JsonSerializer.Deserialize<ReportSnapshot>(monthlyReport.Snapshot!, new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        var monthlyDownload = await host.Admin.DownloadAsync(prefix + "/reports/" + monthlyId + "/download");
        Assert.Equal(HttpStatusCode.OK, monthlyDownload.Status);
        foreach (var checkId in ids)
        {
            var row = Assert.Single(monthlySnapshot.InformationalChecks!, row => row.CheckId == checkId);
            if (intuneDenied && checkId == "M365-008") Assert.NotEmpty(row.Explanation);
            if ((checkId == "M365-011" && (permissionPartial || delegatedPartial || duplicatePrincipal)) ||
                (checkId == "M365-012" && (appPartial || duplicateOwner || delegatedPartial || duplicatePrincipal)))
            {
                var explanation = Sikkerheit.Host.Assessment.Texts.Explanation("{\"explanation\":\"common.informational_partial\"}", monthlySnapshot.Language);
                Assert.Equal(explanation, row.Explanation);
                Assert.Contains(System.Net.WebUtility.HtmlEncode(explanation), monthlyDownload.Text, StringComparison.Ordinal);
            }
            if (checkId == "M365-010") Assert.Equal(
                Sikkerheit.Host.Assessment.Texts.Explanation("{\"explanation\":\"common.informational_source\"}", monthlySnapshot.Language), row.Explanation);
            var expected = intuneDenied && checkId == "M365-008" ? null : checkId == "M365-010" ? "70" : "1";
            if (expected is not null) Assert.Contains(row.Facts!, fact => fact.Value == expected);
            if (expected is not null && checkId != "M365-010")
            {
                var completeness = Assert.Single(row.Facts!, fact => fact.Label == ReportTexts.Get("fact.cloudSourceComplete", monthlySnapshot.Language));
                Assert.Equal(ReportTexts.Get((intunePartial && checkId == "M365-008") || ((delegatedPartial || duplicatePrincipal) && checkId is "M365-011" or "M365-012") ? "no" : "yes", monthlySnapshot.Language), completeness.Value);
                Assert.Contains(completeness.Label, monthlyDownload.Text, StringComparison.Ordinal);
            }
            if (checkId == "M365-008" && !intuneDenied)
            {
                Assert.Equal("1", Assert.Single(row.Facts!, f => f.Label == ReportTexts.Get("fact.intuneCompliant", monthlySnapshot.Language)).Value);
                foreach (var key in new[] { "fact.intuneNoncompliant", "fact.intuneOtherUnknown", "fact.intuneUnencrypted", "fact.intuneUnknownEncryption" })
                    Assert.Equal(intuneMixed ? "1" : "0", Assert.Single(row.Facts!, f => f.Label == ReportTexts.Get(key, monthlySnapshot.Language)).Value);
            }
            if (checkId == "M365-009")
            {
                Assert.Equal(defenderMixed ? "1" : "0", Assert.Single(row.Facts!, f => f.Label == ReportTexts.Get("fact.defenderHighRisk", monthlySnapshot.Language)).Value);
                Assert.Equal(defenderMixed ? "1" : "0", Assert.Single(row.Facts!, f => f.Label == ReportTexts.Get("fact.defenderUnknownRisk", monthlySnapshot.Language)).Value);
                Assert.Equal(defenderMixed ? "1" : "0", Assert.Single(row.Facts!, f => f.Label == ReportTexts.Get("fact.defenderNotOnboarded", monthlySnapshot.Language)).Value);
                Assert.Equal("1", Assert.Single(row.Facts!, f => f.Label == ReportTexts.Get("fact.defenderMediumRisk", monthlySnapshot.Language)).Value);
                Assert.Equal(defenderMixed ? "1" : "0", Assert.Single(row.Facts!, f => f.Label == ReportTexts.Get("fact.defenderUnknownOnboarding", monthlySnapshot.Language)).Value);
            }
            if (checkId == "M365-011")
            {
                foreach (var factKey in new[] { "fact.appsIncompletePermissions", "fact.observedAppPermissions", "fact.observedDelegatedPermissions" })
                {
                    var fact = Assert.Single(row.Facts!, f => f.Label == ReportTexts.Get(factKey, monthlySnapshot.Language));
                    var expectedCount = ((permissionPartial || delegatedPartial || duplicatePrincipal) && factKey == "fact.appsIncompletePermissions")
                        || (permissionObserved && factKey != "fact.appsIncompletePermissions") ? "1" : "0";
                    Assert.Equal(expectedCount, fact.Value);
                    Assert.Contains(fact.Label, monthlyDownload.Text, StringComparison.Ordinal);
                }
            }
            if (checkId == "M365-012")
            {
                var localApps = Assert.Single(row.Facts!, fact => fact.Label == ReportTexts.Get("fact.localApps", monthlySnapshot.Language));
                Assert.Equal("1", localApps.Value);
                Assert.Contains(localApps.Label, monthlyDownload.Text, StringComparison.Ordinal);
                Assert.Equal("0", Assert.Single(row.Facts!, fact => fact.Label == ReportTexts.Get("fact.localAppsNoOwner", monthlySnapshot.Language)).Value);
                Assert.Equal(appPartial || duplicateOwner ? "1" : "0", Assert.Single(row.Facts!, fact => fact.Label == ReportTexts.Get("fact.localAppsUnknownOwner", monthlySnapshot.Language)).Value);
                Assert.Equal(appPartial ? "1" : "0", Assert.Single(row.Facts!, fact => fact.Label == ReportTexts.Get("fact.localAppsIncompleteCredentials", monthlySnapshot.Language)).Value);
                Assert.Equal(appPartial ? "1" : "0", Assert.Single(row.Facts!, fact => fact.Label == ReportTexts.Get("fact.credentialsUnknownExpiry", monthlySnapshot.Language)).Value);
            }
            if (intunePartial && checkId == "M365-008") Assert.NotEmpty(row.Explanation);
            if (intuneDenied && checkId == "M365-008")
                Assert.DoesNotContain(row.Facts!, fact => fact.Value == ReportTexts.Get("yes", monthlySnapshot.Language));
            Assert.Contains(ReportTexts.Get("information." + checkId, monthlySnapshot.Language), monthlyDownload.Text, StringComparison.Ordinal);
            if (expected is not null) Assert.Contains(">" + expected + "</dd>", monthlyDownload.Text, StringComparison.Ordinal);
        }
        if (permissionObserved)
        {
            Assert.DoesNotContain("Files.Read.All", monthlyDownload.Text, StringComparison.Ordinal);
            Assert.DoesNotContain("User.Read", monthlyDownload.Text, StringComparison.Ordinal);
        }
        foreach (var privateValue in new[] { "private-canary", "private-secret-canary", "private-owner-canary" })
        {
            Assert.DoesNotContain(privateValue, monthlyReport.Snapshot!, StringComparison.Ordinal);
            Assert.DoesNotContain(privateValue, monthlyDownload.Text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Cloud_report_aggregates_are_isolated_between_organizations()
    {
        await using var host = await AgentHost.StartAsync(postgres, factory =>
        {
            factory.Settings["M365:IntuneEnabled"] = "true";
            factory.Settings["M365:ApplicationGovernanceEnabled"] = "true";
        });
        var created = await host.Admin.PostAsync("/api/v1/organizations", new { name = "Synthetic second", timezone = "Europe/Oslo", reportLanguage = "en" }, "Organization");
        Assert.Equal(HttpStatusCode.Created, created.Status);
        var other = created.Body.GetProperty("id").GetGuid();
        async Task Activate(Guid org)
        {
            var prefix = $"/api/v1/organizations/{org}";
            var page = await host.Admin.GetAsync(prefix + "/policy-revisions", "PolicyRevisionPage");
            var latest = page.Body.GetProperty("items")[0];
            var config = JsonNode.Parse(latest.GetProperty("configuration").GetRawText())!.AsObject();
            var active = config["activeCheckIds"]!.AsArray();
            foreach (var id in new[] { "M365-008", "M365-011", "M365-012" })
            {
                if (!active.Any(x => x!.GetValue<string>() == id)) active.Add(id);
                config["checks"]![id]!["assessmentMode"] = "informational";
            }
            var policy = await host.Admin.SendAsync(HttpMethod.Post, prefix + "/policy-revisions",
                new JsonObject { ["configuration"] = config }.ToJsonString(), "PolicyRevision", ifMatch: $"\"{latest.GetProperty("version").GetInt32()}\"");
            Assert.Equal(HttpStatusCode.Created, policy.Status);
        }
        async Task Connect(Guid org, int count)
        {
            var tenant = host.Factory.Graph.AddTenant();
            var devices = new JsonArray();
            for (var i = 0; i < count; i++) devices.Add(new JsonObject { ["id"] = Guid.NewGuid().ToString(),
                ["lastSyncDateTime"] = "2026-10-14T07:00:00Z", ["complianceState"] = "compliant", ["isEncrypted"] = true });
            tenant.ExtraResponses["/deviceManagement/managedDevices"] = new JsonObject { ["value"] = devices };
            var applications = new JsonArray(); var principals = new JsonArray();
            for (var i = 0; i < count; i++)
            {
                var registrationId = Guid.NewGuid().ToString(); var appId = Guid.NewGuid().ToString();
                var principalId = Guid.NewGuid().ToString(); var roleId = Guid.NewGuid().ToString();
                applications.Add(new JsonObject { ["id"] = registrationId, ["appId"] = appId,
                    ["keyCredentials"] = new JsonArray(), ["passwordCredentials"] = new JsonArray() });
                principals.Add(new JsonObject { ["id"] = principalId, ["appId"] = appId, ["accountEnabled"] = true,
                    ["appRoles"] = new JsonArray(new JsonObject { ["id"] = roleId, ["value"] = "Synthetic.Read" }), ["oauth2PermissionScopes"] = new JsonArray() });
                tenant.ExtraResponses[$"/applications/{registrationId}/owners"] = new JsonObject { ["value"] = new JsonArray(new JsonObject { ["id"] = Guid.NewGuid().ToString() }) };
                tenant.ExtraResponses[$"/servicePrincipals/{principalId}/appRoleAssignments"] = new JsonObject { ["value"] = new JsonArray(new JsonObject { ["resourceId"] = principalId, ["appRoleId"] = roleId }) };
            }
            tenant.ExtraResponses["/applications"] = new JsonObject { ["value"] = applications };
            tenant.ExtraResponses["/servicePrincipals"] = new JsonObject { ["value"] = principals };
            tenant.ExtraResponses["/oauth2PermissionGrants"] = new JsonObject { ["value"] = new JsonArray() };
            var prefix = $"/api/v1/organizations/{org}";
            Assert.Equal(HttpStatusCode.Created, (await host.Admin.PostAsync(prefix + "/m365-connection/consent", new { tenantHint = tenant.TenantId.ToString() })).Status);
            Assert.Equal(HttpStatusCode.OK, (await host.Admin.PostAsync(prefix + "/m365-connection/verify", new { })).Status);
        }
        await Activate(host.Org); await Activate(other);
        await Connect(host.Org, 1); await Connect(other, 2); await host.RunJobsAsync();
        await host.MoveToAsync(DateTimeOffset.Parse("2026-10-19T07:00:00Z"));
        foreach (var (org, expected) in new[] { (host.Org, "1"), (other, "2") })
        {
            var prefix = $"/api/v1/organizations/{org}";
            var createdReport = await host.Admin.PostAsync(prefix + "/reports", new { periodStart = "2026-10-11T22:00:00Z", periodEnd = "2026-10-18T22:00:00Z", format = "html", kind = "weekly" });
            Assert.Equal(HttpStatusCode.Accepted, createdReport.Status);
            await host.RunJobsAsync();
            var reportId = createdReport.Body.GetProperty("id").GetGuid();
            await using var scope = await host.Scopes.OrganizationAsync(org, AgentHost.Ct);
            var saved = await scope.Db.Reports.AsNoTracking().SingleAsync(r => r.Id == reportId, AgentHost.Ct);
            Assert.Equal("ready", saved.State);
            var snapshot = JsonSerializer.Deserialize<ReportSnapshot>(saved.Snapshot!, new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
            var row = Assert.Single(snapshot.InformationalChecks!, r => r.CheckId == "M365-008");
            Assert.Equal(expected, Assert.Single(row.Facts!, f => f.Label == ReportTexts.Get("fact.cloudDevices", snapshot.Language)).Value);
            foreach (var id in new[] { "M365-011", "M365-012" })
            {
                var appRow = Assert.Single(snapshot.InformationalChecks!, r => r.CheckId == id);
                Assert.Equal(expected, Assert.Single(appRow.Facts!, f => f.Label == ReportTexts.Get("fact.cloudApplications", snapshot.Language)).Value);
                if (id == "M365-012") Assert.Equal(expected, Assert.Single(appRow.Facts!, f => f.Label == ReportTexts.Get("fact.localApps", snapshot.Language)).Value);
                else Assert.Equal(expected, Assert.Single(appRow.Facts!, f => f.Label == ReportTexts.Get("fact.observedAppPermissions", snapshot.Language)).Value);
            }
        }
    }

    private sealed class SyntheticTokens : IGraphTokenProvider
    {
        public Task<string> GetTokenAsync(Guid tenantId, CancellationToken ct) => Task.FromResult("synthetic");
    }
    private sealed class DefenderHandler(bool mixed) : HttpMessageHandler
    {
        public int Requests { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Assert.Equal("api.security.microsoft.com", request.RequestUri!.Host);
            Requests++;
            var body = mixed
                ? """{"value":[{"id":"synthetic-1","lastSeen":"2026-10-14T07:00:00Z","healthStatus":"Inactive","riskScore":"High","onboardingStatus":"Offboarded"},{"id":"synthetic-2","lastSeen":"2026-10-14T07:00:00Z","healthStatus":"Active","riskScore":"Medium","onboardingStatus":"Onboarded"},{"id":"synthetic-3","lastSeen":"2026-10-14T07:00:00Z","lastIpAddress":"private-canary"}]}"""
                : """{"value":[{"id":"synthetic-device","aadDeviceId":"22222222-2222-4222-8222-222222222222","lastSeen":"2026-10-14T07:00:00Z","healthStatus":"Active","riskScore":"Medium","onboardingStatus":"Onboarded","lastIpAddress":"private-canary"}]}""";
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
        }
    }
}
