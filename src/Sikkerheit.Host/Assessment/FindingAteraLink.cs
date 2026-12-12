using Microsoft.EntityFrameworkCore;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Assessment;

public sealed record AteraFindingLink(string Url, DateTimeOffset LinkedAt, Guid LinkedBy);
public sealed record AteraFindingLinkBody(string? Url, bool CustomerAndFindingConfirmed);

/// <summary>Manual reference only. No Atera request, ticket status import or technical/workflow transition.</summary>
public static class FindingAteraLink
{
    public static string? Normalize(string? value)
    {
        if (value is null) return null;
        if (value.Length > 1000 || value.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || c == '\\')
            || !Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme != "https"
            || uri.Host != "app.atera.com" || !uri.IsDefaultPort || uri.UserInfo.Length != 0
            || uri.Query.Length != 0 || uri.Fragment.Length != 0 || uri.AbsolutePath == "/")
            throw new ApiProblemException(ProblemCodes.ValidationFailed,
                "Use an HTTPS page link on app.atera.com without credentials, query or fragment");
        return uri.AbsoluteUri;
    }

    public static async Task<IResult> Change(Guid organizationId, Guid findingId, HttpContext http,
        RequestBodies bodies, DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        var body = (await bodies.ReadAsync<AteraFindingLinkBody>(http, "AteraFindingLinkChange")).Value;
        var url = Normalize(body.Url);
        if (url is not null && !body.CustomerAndFindingConfirmed)
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "Confirm the ticket customer and finding first");
        var actor = Actor.From(http.User);
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        var organization = await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: false, ct);
        OrganizationEndpoints.RequireActive(organization);
        var finding = await scope.Db.Findings.FromSqlInterpolated(
            $"select * from finding where id = {findingId} for update").SingleOrDefaultAsync(ct)
            ?? throw new ApiProblemException(ProblemCodes.NotFound);
        var match = http.Request.Headers.IfMatch.ToString();
        if (match.Length == 0) throw new ApiProblemException(ProblemCodes.IfMatchRequired);
        if (match != $"\"{finding.Revision}\"") throw new ApiProblemException(ProblemCodes.RevisionMismatch);
        // Reconfirming an earlier episode with the same URL is a real, audited change.
        var reconfirm = url != null && url == finding.AteraTicketUrl &&
            await scope.Db.FindingEvents.AnyAsync(e => e.FindingId == finding.Id && e.EventType == "reopened"
                && e.OccurredAt > finding.AteraTicketLinkedAt, ct);
        if (url != finding.AteraTicketUrl || reconfirm)
        {
            var before = finding.AteraTicketUrl;
            finding.AteraTicketUrl = url;
            finding.AteraTicketLinkedAt = url is null ? null : clock.GetUtcNow();
            finding.AteraTicketLinkedBy = url is null ? null : actor.EntraUserId;
            finding.Revision++;
            AuditLog.Staff(scope, actor, "finding.atera_link_change", "finding", findingId.ToString(),
                http.TraceIdentifier, new { before, after = url, customerAndFindingConfirmed = url is not null });
        }
        await scope.CommitAsync(ct);
        http.Response.Headers.ETag = $"\"{finding.Revision}\"";
        return Results.NoContent();
    }
}
