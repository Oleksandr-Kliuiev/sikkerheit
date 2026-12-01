// Full evidence stays in a private local receipt. Never queries sessions or authentication caches.
using Npgsql;
using Sikkerheit.Host.Data;

static class RestoreLabHistory
{
    public static async Task<string> CaptureAsync(NpgsqlDataSource source)
    {
        var scopes = new DbScopes(source);
        await using var scope = await scopes.ReadAllAsync(CancellationToken.None);
        await using var command = new NpgsqlCommand("""
            select json_build_object(
              'runs',(select coalesce(json_agg(t order by queued_at),'[]') from collection_run t),
              'subjects',(select coalesce(json_agg(t order by id),'[]') from subject t),
              'observations',(select coalesce(json_agg(t order by id),'[]') from observation t),
              'assessments',(select coalesce(json_agg(t order by id),'[]') from assessment t),
              'findings',(select count(*) from finding),
              'findingEvents',(select count(*) from finding_event))::text
            """, scope.Connection, scope.Transaction);
        return (string)(await command.ExecuteScalarAsync())!;
    }
}
