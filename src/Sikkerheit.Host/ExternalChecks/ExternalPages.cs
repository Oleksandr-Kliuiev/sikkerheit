using System.Globalization;
using Npgsql;
using NpgsqlTypes;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

/// <summary>Stable keyset pages bound to one organization, operation and canonical filter.</summary>
internal sealed record ExternalPageQuery(int Limit, string? Cursor, string? FilterValue)
{
    internal static ExternalPageQuery Read(HttpContext http, string? filterName = null)
    {
        var query = http.Request.Query;
        if (query.Keys.Any(k => k is not ("limit" or "cursor") && k != filterName)
            || query.Any(p => p.Value.Count != 1)) throw new ApiProblemException(ProblemCodes.ValidationFailed);
        var limit = 50;
        if (query.TryGetValue("limit", out var raw) && (!int.TryParse(raw, NumberStyles.None,
                CultureInfo.InvariantCulture, out limit) || limit is < 1 or > 100))
            throw new ApiProblemException(ProblemCodes.ValidationFailed);
        return new(limit, query["cursor"], filterName is not null && query.TryGetValue(filterName, out var filter) ? filter.ToString() : null);
    }

    internal Guid? GuidFilter()
    {
        if (FilterValue is null) return null;
        if (!Guid.TryParseExact(FilterValue, "D", out var id)) throw new ApiProblemException(ProblemCodes.ValidationFailed);
        return id;
    }

    internal (Guid Id, int Revision)? Position(Cursors cursors, Guid org, string operation, string filter, bool revisions)
    {
        var position = cursors.Read(Cursor, operation, org, filter);
        if (position is null) return null;
        if (position.Count != (revisions ? 2 : 1) || !Guid.TryParseExact(position[0], "D", out var id))
            throw new ApiProblemException(ProblemCodes.InvalidCursor);
        var revision = 0;
        if (revisions && (!int.TryParse(position[1], NumberStyles.None, CultureInfo.InvariantCulture, out revision) || revision < 1))
            throw new ApiProblemException(ProblemCodes.InvalidCursor);
        return (id, revision);
    }

    internal Page<T> Page<T>(IReadOnlyList<T> rows, Cursors cursors, Guid org, string operation, string filter,
        Func<T, string[]> position)
    {
        var items = rows.Take(Limit).ToArray();
        var next = rows.Count > Limit ? cursors.Create(operation, org, filter, position(items[^1])) : null;
        return new(items, next);
    }
}

internal static class ExternalPageSql
{
    internal static void Bind(NpgsqlCommand command, int take, (Guid Id, int Revision)? position, bool revisions = true)
    {
        if (take is < 1 or > 101) throw new ExternalValidationException("invalid_page");
        command.Parameters.AddWithValue("take", take);
        command.Parameters.AddWithValue("after", NpgsqlDbType.Uuid, (object?)position?.Id ?? DBNull.Value);
        if (revisions) command.Parameters.AddWithValue("revision", position?.Revision ?? 0);
    }
}
