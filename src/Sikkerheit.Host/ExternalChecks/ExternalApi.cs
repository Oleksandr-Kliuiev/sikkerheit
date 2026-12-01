using System.Globalization;
using System.Text.Json;
using Npgsql;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalAssetCreate(Guid IdempotencyKey, ExternalTarget Target);
public sealed record ExternalProfileCreate(Guid IdempotencyKey, string Adapter, string ToolVersion, string ToolSha256,
    string RulesRevision, IReadOnlyList<string> Checks);
public sealed record ExternalScopeCreate(Guid IdempotencyKey, Guid AssetId, int AssetRevision, Guid ProfileId,
    int ProfileRevision, DateTimeOffset AuthorizedFrom, DateTimeOffset ExpiresAt, string AuthorityReference);
public sealed record ExternalRunCreate(Guid Id, Guid ScopeId, int ScopeRevision);

/// <summary>Portal boundary helpers. Authorization and audit commit with the owner mutation.</summary>
internal static class ExternalApi
{
    internal static async Task<DbScope> OpenAsync(DbScopes scopes, Guid org, bool write, CancellationToken ct)
    {
        var scope = await scopes.OrganizationAsync(org, ct);
        try
        {
            var organization = await OrganizationEndpoints.RequireOrganizationAsync(scope, forUpdate: write, ct);
            if (write) OrganizationEndpoints.RequireActive(organization);
            return scope;
        }
        catch { await scope.DisposeAsync(); throw; }
    }

    internal static async Task<ValidatedBody<T>> BodyAsync<T>(RequestBodies bodies, HttpContext http, string component)
    {
        var body = await bodies.ReadAsync<T>(http, component);
        UniqueKeys(body.Json);
        return body;
    }

    private static void UniqueKeys(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Object)
        {
            var keys = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in value.EnumerateObject())
            {
                if (!keys.Add(property.Name)) throw new ApiProblemException(ProblemCodes.SchemaViolation);
                UniqueKeys(property.Value);
            }
        }
        else if (value.ValueKind == JsonValueKind.Array)
            foreach (var item in value.EnumerateArray()) UniqueKeys(item);
    }

    internal static async Task<IResult> CreateAsync<T>(DbScope scope, HttpContext http, string operation,
        Guid key, string hash, DateTimeOffset now, Func<Task<T>> create, CancellationToken ct)
    {
        if (key == Guid.Empty) throw new ApiProblemException(ProblemCodes.ValidationFailed);
        var replay = await Idempotency.FindReplayAsync(scope, operation, key, hash, now, ct);
        if (replay is not null) return Results.Content(replay.ResponseBody, "application/json", statusCode: replay.ResponseStatus);
        var value = await create();
        var json = ApiJson.Serialize(value);
        await Idempotency.RecordAsync(scope, operation, key, hash, 201, null, json, now, ct);
        await scope.CommitAsync(ct);
        return Results.Content(json, "application/json", statusCode: 201);
    }

    internal static T Found<T>(T? value) where T : class => value ?? throw new ApiProblemException(ProblemCodes.NotFound);

    internal static void MatchRevision(HttpContext http, int revision)
    {
        var header = http.Request.Headers.IfMatch.ToString();
        if (header.Length == 0) throw new ApiProblemException(ProblemCodes.IfMatchRequired);
        if (header != "\"" + revision.ToString(CultureInfo.InvariantCulture) + "\"")
            throw new ApiProblemException(ProblemCodes.RevisionMismatch);
    }

    internal static async ValueTask<object?> Errors(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        try { return await next(context); }
        catch (ExternalValidationException error)
        {
            var code = error.Code switch
            {
                "run_not_found" or "scope_not_found" or "profile_not_found" => ProblemCodes.NotFound,
                "run_receipt_conflict" or "report_receipt_conflict" => ProblemCodes.IdempotencyConflict,
                _ => ProblemCodes.ValidationFailed,
            };
            return Problems.Result(context.HttpContext, code);
        }
        catch (PostgresException error) when (error.SqlState is PostgresErrorCodes.UniqueViolation
                                                  or PostgresErrorCodes.CheckViolation or PostgresErrorCodes.ForeignKeyViolation)
        {
            return Problems.Result(context.HttpContext, ProblemCodes.ValidationFailed);
        }
    }
}
