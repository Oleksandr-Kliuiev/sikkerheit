using Microsoft.EntityFrameworkCore;
using Npgsql;
using Sikkerheit.Host.Data;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class RlsCancellationStressTests(PostgresFixture postgres)
{
    [Fact]
    public async Task Two_pooled_connections_survive_concurrent_cancellation_rollback_and_read_workers()
    {
        var builder = new NpgsqlConnectionStringBuilder(await postgres.CreateDatabaseAsync()) { MaxPoolSize = 2, MinPoolSize = 0 };
        await using var source = NpgsqlDataSource.Create(builder.ConnectionString);
        var scopes = new DbScopes(source); var ct = TestContext.Current.CancellationToken;
        var orgs = Enumerable.Range(0, 8).Select(_ => Guid.NewGuid()).ToArray();
        foreach (var id in orgs)
        {
            await using var scope = await scopes.OrganizationAsync(id, ct);
            scope.Db.Organizations.Add(new Organization { Id = id, Name = id.ToString(), Status = "active", Timezone = "UTC", ReportLanguage = "en", CreatedAt = DateTimeOffset.UtcNow });
            await scope.CommitAsync(ct);
        }
        await Parallel.ForEachAsync(Enumerable.Range(0, 96), new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = ct }, async (n, token) =>
        {
            var org = orgs[n % orgs.Length];
            await using (var scope = await scopes.OrganizationAsync(org, token))
            {
                Assert.Equal([org], await scope.Db.Organizations.Select(o => o.Id).ToArrayAsync(token));
                if (n % 3 == 0)
                {
                    using var cancel = CancellationTokenSource.CreateLinkedTokenSource(token);
                    cancel.CancelAfter(TimeSpan.FromMilliseconds(20));
                    await using var slow = new NpgsqlCommand("select pg_sleep(2)", scope.Connection, scope.Transaction);
                    await Assert.ThrowsAnyAsync<OperationCanceledException>(() => slow.ExecuteNonQueryAsync(cancel.Token));
                }
                else
                {
                    await scope.Db.Database.ExecuteSqlInterpolatedAsync($"update organization set name='rolled-back' where id={org}", token);
                    // Disposing rolls back the write and its transaction-local RLS scope.
                }
            }
            await using (var plain = await scopes.PlatformAsync(token)) Assert.Equal(0, await plain.Db.Organizations.CountAsync(token));
            await using (var read = await scopes.OrganizationReadSnapshotAsync(org, token))
                Assert.Equal(org.ToString(), await read.Db.Organizations.Select(o => o.Name).SingleAsync(token));
        });
    }
}
