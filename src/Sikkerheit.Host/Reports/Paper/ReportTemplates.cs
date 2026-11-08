using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using Npgsql;
using NpgsqlTypes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.Reports;

public sealed record ReportBlockCatalogDto(IReadOnlyList<ReportKindBlocksDto> Kinds);
public sealed record ReportKindBlocksDto(string Kind, IReadOnlyList<ReportBlockInfoDto> Blocks, IReadOnlyList<ReportBlockChoice> DefaultBlocks);
public sealed record ReportBlockInfoDto(string Id, ReportLocalizedText Name, ReportLocalizedText Description, string? Lock,
    ReportLocalizedText? LockNote, bool Tail, IReadOnlyList<ReportBlockOptionDto> Options);
public sealed record ReportBlockOptionDto(string Id, ReportLocalizedText Label, IReadOnlyList<ReportBlockOptionValueDto> Values);
public sealed record ReportBlockOptionValueDto(string Value, ReportLocalizedText Label);
public sealed record ReportLocalizedText(string Nb, string Nn, string En);

public sealed record ReportTemplateDto(Guid Id, string Kind, string Name, string Description, ReportTemplateComposition Composition,
    bool BuiltIn, bool Archived, int Revision, DateTimeOffset? CreatedAt, Guid? CreatedBy);
public sealed record ReportTemplateCreate(string Kind, string Name, string Description, ReportTemplateComposition Composition);
public sealed record ReportTemplateUpdate(string Name, string Description, ReportTemplateComposition Composition, bool Archived);
public sealed record OrganizationReportSettingsDto(Guid? WeeklyTemplateId);

/// <summary>Named compositions (05 «Состав отчёта»): the catalog, built-in templates from code and the stored library, as with policy templates.</summary>
public static class ReportTemplates
{
    private const string Columns = "id, kind, name, description, composition::text, archived, revision, created_at, created_by";

    public static void Map(IEndpointRouteBuilder app)
    {
        app.MapGet("/api/v1/report-blocks", Blocks).RequireStaff(StaffRoles.All);
        var api = app.MapGroup("/api/v1/report-templates");
        api.MapGet("", List).RequireStaff(StaffRoles.All);
        api.MapPost("", Create).RequireStaff(StaffRoles.AdminOnly);
        api.MapGet("/{templateId:guid}", Get).RequireStaff(StaffRoles.All);
        api.MapPut("/{templateId:guid}", Update).RequireStaff(StaffRoles.AdminOnly);
        var org = app.MapGroup("/api/v1/organizations/{organizationId:guid}/report-settings");
        org.MapGet("", GetSettings).RequireStaff(StaffRoles.All);
        org.MapPut("", UpdateSettings).RequireStaff(StaffRoles.AdminOnly);
    }

    private static ReportLocalizedText Text(string key) =>
        new(ReportTexts.Get(key, "nb"), ReportTexts.Get(key, "nn"), ReportTexts.Get(key, "en"));

    private static IResult Blocks() => Results.Json(new ReportBlockCatalogDto(Catalog.ReportBlocks.Select(kind => new ReportKindBlocksDto(kind.Key,
            kind.Value.Select(id => new ReportBlockInfoDto(id, Text($"block.{id}.name"), Text($"block.{id}.desc"),
                ReportBlocks.IsAlways(kind.Key, id) ? "always" : id == Catalog.ReportAsksBlock ? "has_items" : null,
                ReportBlocks.IsAlways(kind.Key, id) || id == Catalog.ReportAsksBlock ? Text($"block.{id}.lock") : null,
                Catalog.ReportTailBlocks.Contains(id),
                Catalog.ReportBlockOptions.TryGetValue(id, out var options)
                    ? options.Select(o => new ReportBlockOptionDto(o.Key, Text($"block.option.{o.Key}"),
                        o.Value.Select(v => new ReportBlockOptionValueDto(v, Text($"block.option.{o.Key}.{v}"))).ToList())).ToList()
                    : [])).ToList(),
            ReportBlocks.Default(kind.Key).Blocks)).ToList()), ApiJson.Options);

    /// <summary>A built-in template as the API shows it, named in the requested language.</summary>
    private static ReportTemplateDto BuiltIn(ReportBuiltInTemplate t, string language) => new(Guid.Parse(t.Id), t.Kind,
        ReportTexts.Get($"template.{t.Slug}.name", language), ReportTexts.Get($"template.{t.Slug}.desc", language),
        new(t.Blocks.Select(id => new ReportBlockChoice(id, t.Options.Any(o => o.Block == id)
            ? t.Options.Where(o => o.Block == id).ToDictionary(o => o.Option, o => o.Value) : null)).ToList()),
        true, false, 1, null, null);

    private static async Task<IResult> List(HttpContext http, DbScopes scopes, Cursors cursors, string? cursor, string? limit, string? kind,
        string? includeArchived, CancellationToken ct)
    {
        if (kind is not null && !Catalog.ReportKinds.Contains(kind)) throw new ApiProblemException(ProblemCodes.ValidationFailed, "unknown report kind");
        if (includeArchived is not (null or "true")) throw new ApiProblemException(ProblemCodes.ValidationFailed, "includeArchived must be true");
        var language = Texts.Language(http.Request.Headers.AcceptLanguage);
        http.Response.Headers.ContentLanguage = language;
        var filter = kind + "/" + includeArchived;
        var position = cursors.Read(cursor, "listReportTemplates", null, filter);
        var size = OrganizationEndpoints.Limit(limit);
        var items = position is null
            ? Catalog.ReportBuiltInTemplates.Where(t => kind is null || t.Kind == kind).Select(t => BuiltIn(t, language)).ToList()
            : [];
        await using var scope = await scopes.PlatformAsync(ct);
        await using var command = new NpgsqlCommand($"""
            select {Columns} from report_template
            where (@kind::text is null or kind = @kind) and (@archived or not archived) and (@before::uuid is null or id < @before)
            order by id desc limit @take
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("kind", NpgsqlDbType.Text, (object?)kind ?? DBNull.Value);
        command.Parameters.AddWithValue("archived", includeArchived == "true");
        command.Parameters.AddWithValue("before", NpgsqlDbType.Uuid, position is null ? DBNull.Value : Guid.Parse(position[0]));
        command.Parameters.AddWithValue("take", size + 1);
        var stored = new List<ReportTemplateDto>();
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct)) stored.Add(Read(reader));
        }
        string? next = null;
        if (stored.Count > size)
        {
            stored.RemoveAt(size);
            next = cursors.Create("listReportTemplates", null, filter, [stored[^1].Id.ToString()]);
        }
        items.AddRange(stored);
        return Results.Json(new Page<ReportTemplateDto>(items, next), ApiJson.Options);
    }

    private static async Task<IResult> Get(Guid templateId, HttpContext http, DbScopes scopes, CancellationToken ct)
    {
        var language = Texts.Language(http.Request.Headers.AcceptLanguage);
        http.Response.Headers.ContentLanguage = language;
        if (Catalog.ReportBuiltInTemplates.FirstOrDefault(t => Guid.Parse(t.Id) == templateId) is { } builtIn) return Response(http, BuiltIn(builtIn, language), 200);
        await using var scope = await scopes.PlatformAsync(ct);
        return Response(http, await GetAsync(scope, templateId, false, ct), 200);
    }

    private static async Task<IResult> Create(HttpContext http, RequestBodies bodies, DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        var body = (await bodies.ReadAsync<ReportTemplateCreate>(http, "ReportTemplateCreate")).Value;
        Validate(body.Kind, body.Name, body.Composition);
        var name = body.Name.Trim();
        var id = Guid.CreateVersion7();
        var now = clock.GetUtcNow();
        var actor = Actor.From(http.User).EntraUserId;
        await using var scope = await scopes.PlatformAsync(ct);
        await using var insert = new NpgsqlCommand("""
            insert into report_template (id, kind, name, description, composition, archived, revision, created_at, created_by, updated_at)
            values (@id, @kind, @name, @description, @composition, false, 1, @now, @actor, @now)
            """, scope.Connection, scope.Transaction);
        insert.Parameters.AddWithValue("id", id);
        insert.Parameters.AddWithValue("kind", body.Kind);
        insert.Parameters.AddWithValue("name", name);
        insert.Parameters.AddWithValue("description", body.Description.Trim());
        insert.Parameters.AddWithValue("composition", NpgsqlDbType.Jsonb, JsonSerializer.Serialize(body.Composition, ApiJson.Options));
        insert.Parameters.AddWithValue("now", now);
        insert.Parameters.AddWithValue("actor", actor);
        await WriteAsync(insert, ct);
        await scope.CommitAsync(ct);
        return Response(http, new(id, body.Kind, name, body.Description.Trim(), body.Composition, false, false, 1, now, actor), 201);
    }

    private static async Task<IResult> Update(Guid templateId, HttpContext http, RequestBodies bodies, DbScopes scopes, TimeProvider clock, CancellationToken ct)
    {
        if (Catalog.ReportBuiltInTemplates.Any(t => Guid.Parse(t.Id) == templateId))
            throw new ApiProblemException(ProblemCodes.WorkflowTransitionForbidden, "a built-in template cannot be changed");
        var ifMatch = http.Request.Headers.IfMatch.ToString();
        if (ifMatch.Length == 0) throw new ApiProblemException(ProblemCodes.IfMatchRequired);
        var body = (await bodies.ReadAsync<ReportTemplateUpdate>(http, "ReportTemplateUpdate")).Value;
        await using var scope = await scopes.PlatformAsync(ct);
        var current = await GetAsync(scope, templateId, forUpdate: true, ct);
        PolicyTemplateStore.RequireVersion(ifMatch, current.Revision);
        var name = body.Name.Trim();
        Validate(current.Kind, name, body.Composition);
        var revision = current.Revision + 1;
        await using var update = new NpgsqlCommand("""
            update report_template set name = @name, description = @description, composition = @composition, archived = @archived,
                revision = @revision, updated_at = @now where id = @id
            """, scope.Connection, scope.Transaction);
        update.Parameters.AddWithValue("id", templateId);
        update.Parameters.AddWithValue("name", name);
        update.Parameters.AddWithValue("description", body.Description.Trim());
        update.Parameters.AddWithValue("composition", NpgsqlDbType.Jsonb, JsonSerializer.Serialize(body.Composition, ApiJson.Options));
        update.Parameters.AddWithValue("archived", body.Archived);
        update.Parameters.AddWithValue("revision", revision);
        update.Parameters.AddWithValue("now", clock.GetUtcNow());
        await WriteAsync(update, ct);
        await scope.CommitAsync(ct);
        return Response(http, current with { Name = name, Description = body.Description.Trim(), Composition = body.Composition, Archived = body.Archived, Revision = revision }, 200);
    }

    private static void Validate(string kind, string name, ReportTemplateComposition composition)
    {
        if (string.IsNullOrWhiteSpace(name)) throw new ApiProblemException(ProblemCodes.ValidationFailed, "a template needs a name");
        ReportBlocks.ValidateBlocks(kind, composition.Blocks);
        // A stored template cannot take the name of a built-in one in any report language.
        if (Catalog.ReportBuiltInTemplates.Where(t => t.Kind == kind).SelectMany(t => Catalog.Languages.Select(l => ReportTexts.Get($"template.{t.Slug}.name", l)))
            .Any(builtIn => string.Equals(builtIn, name.Trim(), StringComparison.OrdinalIgnoreCase)))
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "a template with this name already exists");
    }

    private static async Task WriteAsync(NpgsqlCommand command, CancellationToken ct)
    {
        try
        {
            await command.ExecuteNonQueryAsync(ct);
        }
        catch (PostgresException error) when (error.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            throw new ApiProblemException(ProblemCodes.ValidationFailed, "a template with this name already exists");
        }
    }

    private static IResult Response(HttpContext http, ReportTemplateDto dto, int status)
    {
        http.Response.Headers.ETag = $"\"{dto.Revision}\"";
        return Results.Json(dto, ApiJson.Options, statusCode: status);
    }

    private static async Task<ReportTemplateDto> GetAsync(DbScope scope, Guid id, bool forUpdate, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand($"select {Columns} from report_template where id = @id" + (forUpdate ? " for update" : ""),
            scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("id", id);
        await using var reader = await command.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct)) throw new ApiProblemException(ProblemCodes.NotFound);
        return Read(reader);
    }

    private static ReportTemplateDto Read(NpgsqlDataReader reader) => new(reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
        JsonSerializer.Deserialize<ReportTemplateComposition>(reader.GetString(4), ApiJson.Options)!, false, reader.GetBoolean(5), reader.GetInt32(6),
        reader.GetFieldValue<DateTimeOffset>(7), reader.GetGuid(8));

    /// <summary>
    /// The composition of the scheduled weekly report: the customer's template while it exists, is weekly and not archived and still
    /// fits the catalog; otherwise null, which is the built-in composition.
    /// </summary>
    public static async Task<ReportComposition?> WeeklyCompositionAsync(DbScope scope, Organization organization, CancellationToken ct)
    {
        if (organization.WeeklyReportTemplateId is not { } id) return null;
        await using var command = new NpgsqlCommand($"select {Columns} from report_template where id = @id", scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("id", id);
        await using var reader = await command.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct)) return null;
        var template = Read(reader);
        if (template.Archived || template.Kind != "weekly") return null;
        try
        {
            ReportBlocks.ValidateBlocks("weekly", template.Composition.Blocks);
        }
        catch (ApiProblemException)
        {
            return null;
        }
        return new ReportComposition(template.Composition.Blocks);
    }

    private static async Task<IResult> GetSettings(Guid organizationId, DbScopes scopes, CancellationToken ct)
    {
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        var organization = await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: false, ct);
        return Results.Json(new OrganizationReportSettingsDto(organization.WeeklyReportTemplateId), ApiJson.Options);
    }

    private static async Task<IResult> UpdateSettings(Guid organizationId, HttpContext http, RequestBodies bodies, DbScopes scopes, CancellationToken ct)
    {
        var body = (await bodies.ReadAsync<OrganizationReportSettingsDto>(http, "OrganizationReportSettings")).Value;
        var actor = Actor.From(http.User);
        await using var scope = await scopes.OrganizationAsync(organizationId, ct);
        var organization = await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: true, ct);
        OrganizationEndpoints.RequireActive(organization);
        Guid? stored = null;
        if (body.WeeklyTemplateId is { } id)
        {
            var builtIn = Catalog.ReportBuiltInTemplates.FirstOrDefault(t => Guid.Parse(t.Id) == id);
            if (builtIn is { Kind: not "weekly" }) throw new ApiProblemException(ProblemCodes.ValidationFailed, "the template is not a weekly template");
            if (builtIn is null)
            {
                await using var command = new NpgsqlCommand("select kind, archived from report_template where id = @id", scope.Connection, scope.Transaction);
                command.Parameters.AddWithValue("id", id);
                await using var reader = await command.ExecuteReaderAsync(ct);
                if (!await reader.ReadAsync(ct) || reader.GetString(0) != "weekly" || reader.GetBoolean(1))
                    throw new ApiProblemException(ProblemCodes.ValidationFailed, "the template is not an available weekly template");
                stored = id;
            }
        }
        organization.WeeklyReportTemplateId = stored;
        AuditLog.Staff(scope, actor, "organization.report_settings_change", "organization", organizationId.ToString(), http.TraceIdentifier);
        await scope.Db.SaveChangesAsync(ct);
        await scope.CommitAsync(ct);
        return Results.Json(new OrganizationReportSettingsDto(stored), ApiJson.Options);
    }
}
