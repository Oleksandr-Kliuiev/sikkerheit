using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class FindingAteraLinkTests(PostgresFixture postgres)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string Url = "https://app.atera.com/new/ticket/12345"; // Synthetic reference, no request is made.

    private static async Task<(Guid Org, Guid Finding)> Seed(ApiFactory factory, StaffClient admin)
    {
        var response = await admin.PostAsync("/api/v1/organizations",
            new { name = "Manual link lab", timezone = "Europe/Oslo", reportLanguage = "en" }, "Organization");
        var org = response.Body.GetProperty("id").GetGuid();
        await using var scope = await factory.Services.GetRequiredService<DbScopes>().OrganizationAsync(org, Ct);
        var now = factory.Clock.GetUtcNow();
        var subject = new Subject { OrganizationId = org, Id = Guid.CreateVersion7(), Type = "tenant",
            Key = Guid.NewGuid().ToString(), FirstSeenAt = now, LastSeenAt = now };
        var finding = new Finding { OrganizationId = org, Id = Guid.CreateVersion7(), SubjectId = subject.Id,
            CheckId = "M365-010", OpenedAt = now, LatestObservedAt = now };
        scope.Db.Subjects.Add(subject);
        scope.Db.Findings.Add(finding);
        await scope.CommitAsync(Ct);
        return (org, finding.Id);
    }

    [Fact]
    public async Task Confirming_the_previous_ticket_moves_its_timestamp_past_the_reopening_once()
    {
        await using var factory = await ApiFactory.CreateAsync(postgres);
        var admin = await StaffClient.SignInAsync(factory, "Admin");
        var (org, id) = await Seed(factory, admin);
        var path = $"/api/v1/organizations/{org}/findings/{id}";
        var body = new { url = Url, customerAndFindingConfirmed = true };
        var before = await admin.GetAsync(path, "Finding");
        var linked = await admin.PostAsync(path + "/atera-link", body, ifMatch: before.ETag);
        var reopening = factory.Clock.GetUtcNow().AddMinutes(5);
        await using (var scope = await factory.Services.GetRequiredService<DbScopes>().OrganizationAsync(org, Ct))
        {
            scope.Db.FindingEvents.Add(new FindingEvent { OrganizationId = org, Id = Guid.CreateVersion7(), FindingId = id,
                OccurredAt = reopening, Cause = "source_change", EventType = "reopened" });
            await scope.Db.SaveChangesAsync(Ct);
            await scope.CommitAsync(Ct);
        }
        factory.Clock.Set(reopening.AddMinutes(1));
        var renewed = await admin.PostAsync(path + "/atera-link", body, ifMatch: linked.ETag);
        Assert.Equal(HttpStatusCode.NoContent, renewed.Status);
        Assert.NotEqual(linked.ETag, renewed.ETag);
        var current = await admin.GetAsync(path, "Finding");
        Assert.True(current.Body.GetProperty("ateraTicket").GetProperty("linkedAt").GetDateTimeOffset() > reopening);
        Assert.Equal(renewed.ETag, (await admin.PostAsync(path + "/atera-link", body, ifMatch: renewed.ETag)).ETag);
    }

    [Fact]
    public async Task Manual_reference_is_audited_repeatable_and_does_not_change_security_or_workflow()
    {
        await using var factory = await ApiFactory.CreateAsync(postgres);
        var admin = await StaffClient.SignInAsync(factory, "Admin");
        var (org, id) = await Seed(factory, admin);
        var path = $"/api/v1/organizations/{org}/findings/{id}";
        var before = await admin.GetAsync(path, "Finding");
        var added = await admin.PostAsync(path + "/atera-link", new { url = Url, customerAndFindingConfirmed = true },
            ifMatch: before.ETag);
        Assert.Equal(HttpStatusCode.NoContent, added.Status);
        var linked = await admin.GetAsync(path, "Finding");
        Assert.Equal(Url, linked.Body.GetProperty("ateraTicket").GetProperty("url").GetString());
        Assert.Equal(admin.EntraUserId, linked.Body.GetProperty("ateraTicket").GetProperty("linkedBy").GetGuid());
        foreach (var field in new[] { "technicalState", "workflowState", "assessmentResult", "freshness", "latestObservedAt", "openedAt" })
            Assert.Equal(before.Body.GetProperty(field).GetRawText(), linked.Body.GetProperty(field).GetRawText());
        var repeated = await admin.PostAsync(path + "/atera-link", new { url = Url, customerAndFindingConfirmed = true },
            ifMatch: linked.ETag);
        Assert.Equal(linked.ETag, repeated.ETag);
        var removed = await admin.PostAsync(path + "/atera-link", new { url = (string?)null, customerAndFindingConfirmed = false },
            ifMatch: linked.ETag);
        Assert.Equal(HttpStatusCode.NoContent, removed.Status);
        Assert.Equal(JsonValueKind.Null, (await admin.GetAsync(path, "Finding")).Body.GetProperty("ateraTicket").ValueKind);
        await using var scope = await factory.Services.GetRequiredService<DbScopes>().OrganizationAsync(org, Ct);
        await using var audit = new NpgsqlCommand("select count(*) from audit_event where action='finding.atera_link_change'",
            scope.Connection, scope.Transaction);
        Assert.Equal(2L, await audit.ExecuteScalarAsync(Ct));
    }

    [Fact]
    public async Task A_saved_link_is_recorded_work_for_the_report_and_a_removed_one_is_not()
    {
        await using var factory = await ApiFactory.CreateAsync(postgres);
        var admin = await StaffClient.SignInAsync(factory, "Admin");
        var (org, id) = await Seed(factory, admin);
        var path = $"/api/v1/organizations/{org}/findings/{id}";
        async Task<IReadOnlyList<DateTimeOffset>> Signals(DateTimeOffset end)
        {
            await using var scope = await factory.Services.GetRequiredService<DbScopes>().OrganizationAsync(org, Ct);
            return (await MonthlyFindingReads.ReadAsync(scope, org, end, Ct)).Single(work => work.FindingId == id).Signals;
        }
        var before = await admin.GetAsync(path, "Finding");
        var now = factory.Clock.GetUtcNow();
        Assert.Empty(await Signals(now.AddHours(1)));
        await admin.PostAsync(path + "/atera-link", new { url = Url, customerAndFindingConfirmed = true }, ifMatch: before.ETag);
        var linked = await admin.GetAsync(path, "Finding");
        Assert.Single(await Signals(now.AddHours(1)));
        // A link saved after the period is no work in the period.
        Assert.Empty(await Signals(now.AddHours(-1)));
        await admin.PostAsync(path + "/atera-link", new { url = (string?)null, customerAndFindingConfirmed = false }, ifMatch: linked.ETag);
        Assert.Empty(await Signals(now.AddHours(1)));
    }

    [Fact]
    public async Task Confirmation_revision_csrf_and_roles_are_required()
    {
        await using var factory = await ApiFactory.CreateAsync(postgres);
        var admin = await StaffClient.SignInAsync(factory, "Admin");
        var (org, id) = await Seed(factory, admin);
        var path = $"/api/v1/organizations/{org}/findings/{id}";
        var before = await admin.GetAsync(path, "Finding");
        var body = new { url = Url, customerAndFindingConfirmed = true };
        Assert.Equal(ProblemCodes.IfMatchRequired, (await admin.PostAsync(path + "/atera-link", body)).Code);
        Assert.Equal(ProblemCodes.RevisionMismatch, (await admin.PostAsync(path + "/atera-link", body, ifMatch: "\"99\"")).Code);
        Assert.Equal(ProblemCodes.ValidationFailed, (await admin.PostAsync(path + "/atera-link",
            new { url = Url, customerAndFindingConfirmed = false }, ifMatch: before.ETag)).Code);
        Assert.Equal(HttpStatusCode.Forbidden, (await admin.PostAsync(path + "/atera-link", body,
            ifMatch: before.ETag, csrf: false)).Status);
        var reader = await StaffClient.SignInAsync(factory, "Reader");
        Assert.Equal(ProblemCodes.Forbidden, (await reader.PostAsync(path + "/atera-link", body, ifMatch: before.ETag)).Code);
        var tech = await StaffClient.SignInAsync(factory, "Technician");
        Assert.Equal(HttpStatusCode.NoContent, (await tech.PostAsync(path + "/atera-link", body, ifMatch: before.ETag)).Status);
        Assert.Equal(Url, (await reader.GetAsync(path, "Finding")).Body.GetProperty("ateraTicket").GetProperty("url").GetString());
    }

    [Fact]
    public async Task Another_customer_cannot_read_or_change_the_link_and_archived_customer_is_read_only()
    {
        await using var factory = await ApiFactory.CreateAsync(postgres);
        var admin = await StaffClient.SignInAsync(factory, "Admin");
        var (org, id) = await Seed(factory, admin);
        var (other, _) = await Seed(factory, admin);
        var path = $"/api/v1/organizations/{org}/findings/{id}";
        var before = await admin.GetAsync(path, "Finding");
        var body = new { url = Url, customerAndFindingConfirmed = true };
        var foreign = $"/api/v1/organizations/{other}/findings/{id}";
        Assert.Equal(ProblemCodes.NotFound, (await admin.PostAsync(foreign + "/atera-link", body, ifMatch: before.ETag)).Code);
        Assert.Equal(ProblemCodes.NotFound, (await admin.GetAsync(foreign)).Code);
        await using (var scope = await factory.Services.GetRequiredService<DbScopes>().OrganizationAsync(org, Ct))
        {
            await using var command = new NpgsqlCommand("update organization set status='disabled'", scope.Connection, scope.Transaction);
            await command.ExecuteNonQueryAsync(Ct);
            await scope.CommitAsync(Ct);
        }
        Assert.NotEqual(HttpStatusCode.NoContent, (await admin.PostAsync(path + "/atera-link", body, ifMatch: before.ETag)).Status);
        Assert.Equal(JsonValueKind.Null, (await admin.GetAsync(path, "Finding")).Body.GetProperty("ateraTicket").ValueKind);
    }
}
