using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Reports;

public sealed record ReportPreviewBody(DateTimeOffset PeriodStart, DateTimeOffset PeriodEnd, string Kind, ReportComposition? Composition = null);
public sealed record ReportPreviewBlock(string Id, bool Included, bool Locked, int? Count);
public sealed record ReportPreviewDto(string Href, DateTimeOffset ExpiresAt, IReadOnlyList<ReportPreviewBlock> Blocks);

/// <summary>
/// The draft of a report (05 «Состав отчёта»): previewReport says what the draft will hold and hands out an encrypted link, getReportPreview
/// renders the same HTML as the final report from live data, with the headers of printReport so the portal can frame it. Nothing is stored.
/// </summary>
public static class ReportPreviews
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(30);

    private sealed record Token(Guid OrganizationId, Guid ActorId, string Kind, DateTimeOffset Start, DateTimeOffset End,
        ReportComposition? Composition, DateTimeOffset ExpiresAt);

    private static IDataProtector Protector(IDataProtectionProvider protection) => protection.CreateProtector("ReportPreview");

    public static async Task<IResult> Create(Guid organizationId, HttpContext http, RequestBodies bodies, DbScopes scopes, TimeProvider clock,
        IDataProtectionProvider protection, CancellationToken ct)
    {
        var body = (await bodies.ReadAsync<ReportPreviewBody>(http, "ReportPreviewRequest")).Value;
        if (body.Composition is { } composition) ReportBlocks.Validate(body.Kind, composition);
        var now = clock.GetUtcNow();
        var actor = Actor.From(http.User);
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        var organization = await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: false, ct);
        OrganizationEndpoints.RequireActive(organization);
        var start = body.PeriodStart.ToUniversalTime();
        var end = body.PeriodEnd.ToUniversalTime();
        ReportEndpoints.RequirePeriod(organization, body.Kind, start, end, now);
        var snapshot = await ReportBuilder.BuildAsync(scope, organization, Draft(organization, body.Kind, start, end, actor.EntraUserId, now), now, ct);
        var facts = new ReportFacts(snapshot);
        var applied = ReportBlocks.Effective(body.Kind, body.Composition, facts.AskItems);
        var included = applied.Blocks.Select(b => b.Id).ToList();
        var blocks = included.Concat(Catalog.ReportBlocks[body.Kind].Where(id => !included.Contains(id))).Select(id =>
            new ReportPreviewBlock(id, included.Contains(id),
                ReportBlocks.IsAlways(body.Kind, id) || (id == ReportBlocks.Asks && facts.AskItems > 0), Count(id, snapshot, facts))).ToList();
        var expires = now.Add(Lifetime);
        var token = WebEncoders.Base64UrlEncode(Protector(protection).Protect(JsonSerializer.SerializeToUtf8Bytes(
            new Token(organizationId, actor.EntraUserId, body.Kind, start, end, body.Composition, expires), ApiJson.Options)));
        return Results.Json(new ReportPreviewDto($"/api/v1/organizations/{organizationId}/reports/preview?token={token}", expires, blocks), ApiJson.Options);
    }

    public static async Task Get(Guid organizationId, string? token, HttpContext http, DbScopes scopes, TimeProvider clock,
        IDataProtectionProvider protection, IConfiguration configuration, CancellationToken ct)
    {
        var actor = Actor.From(http.User);
        var now = clock.GetUtcNow();
        var preview = Read(Protector(protection), token);
        if (preview.OrganizationId != organizationId || preview.ActorId != actor.EntraUserId || now >= preview.ExpiresAt)
            throw new ApiProblemException(ProblemCodes.InvalidCursor);
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        var organization = await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: false, ct);
        OrganizationEndpoints.RequireActive(organization);
        var draft = Draft(organization, preview.Kind, preview.Start, preview.End, actor.EntraUserId, now);
        // A draft for a period that has a ready report becomes its correction: the cover says so before the technician creates it.
        var latest = await scope.Db.Reports.AsNoTracking().Where(r => r.OrganizationId == organizationId && r.Kind == preview.Kind && r.PeriodStart == preview.Start
                && r.Language == organization.ReportLanguage)
            .OrderByDescending(r => r.Version).Select(r => new { r.Id, r.Version, r.State }).FirstOrDefaultAsync(ct);
        if (latest is { State: "ready" })
        {
            draft.Version = latest.Version + 1;
            draft.ReplacesReportId = latest.Id;
        }
        var snapshot = await ReportBuilder.CompleteAsync(scope, organization, draft, now, ReportService.Contact(configuration), preview.Composition, ct);
        if (ReportHtml.MissingTranslations(snapshot).Count > 0)
            throw new ApiProblemException(ProblemCodes.ResourceNotReady, "translation_missing");
        var html = ReportHtml.Render(snapshot, draft: true);
        // A draft is read like a report (04 «Аудит»): the same customer data leaves the service.
        AuditLog.Staff(scope, actor, "report.preview", "report", preview.Kind + ":" + snapshot.PeriodKey, http.TraceIdentifier);
        await scope.Db.SaveChangesAsync(ct);
        await scope.CommitAsync(ct);
        await ReportEndpoints.WriteAsync(http, Encoding.UTF8.GetBytes(html), ReportService.ContentType, true, "report-preview.html", ct);
    }

    private static Token Read(IDataProtector protector, string? token)
    {
        try
        {
            return JsonSerializer.Deserialize<Token>(protector.Unprotect(WebEncoders.Base64UrlDecode(token ?? "")), ApiJson.Options)
                ?? throw new ApiProblemException(ProblemCodes.InvalidCursor);
        }
        catch (Exception error) when (error is System.Security.Cryptography.CryptographicException or FormatException or JsonException)
        {
            throw new ApiProblemException(ProblemCodes.InvalidCursor);
        }
    }

    /// <summary>The report row of a draft; never added to the database context.</summary>
    private static Report Draft(Organization organization, string kind, DateTimeOffset start, DateTimeOffset end, Guid actor, DateTimeOffset now) => new()
    {
        OrganizationId = organization.Id, Id = Guid.CreateVersion7(), Kind = kind, PeriodStart = start, PeriodEnd = end,
        Timezone = organization.Timezone, Language = organization.ReportLanguage, Format = "html", State = "queued", CreatedAt = now, CreatedBy = actor,
    };

    /// <summary>What each block holds in this period; blocks whose numbers need the HTML data say nothing (a monthly daily grid).</summary>
    internal static int? Count(string block, ReportSnapshot s, ReportFacts f) => block switch
    {
        "wnew" => f.New.Count, "wfixed" => f.Improved.Count, "wopen" => f.StillOpen.Count, "wunknown" => f.UnknownPoints,
        "wdecisions" => f.Decisions.Count, "glance" => s.OpenAtEnd.Count(o => o.Severity == "critical"), "asks" => f.AskItems,
        "done" => f.Improved.Count, "open" => s.OpenAtEnd.Count, "checks" => ReportChecklist.Build(s).Count,
        "coverage" => (s.Connection.Status != "not_connected" ? 1 : 0) + (s.Monitoring is { Devices.Count: > 0 } ? 1 : 0) + (s.Backups is { Jobs.Count: > 0 } ? 1 : 0),
        _ => null,
    };
}
