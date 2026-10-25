using Npgsql;
using Microsoft.AspNetCore.DataProtection;
using Sikkerheit.Host.Operations;

namespace Sikkerheit.Host.Platform;

public static class VpsReadiness
{
    public static async Task CheckAsync(IServiceProvider services, CancellationToken ct)
    {
        await using var connection = await services.GetRequiredService<NpgsqlDataSource>().OpenConnectionAsync(ct);
        await using var command = new NpgsqlCommand("""
            select r.rolsuper or r.rolbypassrls or r.rolcreaterole or r.rolcreatedb
                or pg_has_role(current_user, 'sikkerheit_owner', 'MEMBER')
                or exists (select 1 from pg_class c where c.relowner=r.oid and c.relkind in ('r','p','S'))
            from pg_roles r where r.rolname=current_user
            """, connection);
        if (await command.ExecuteScalarAsync(ct) is not false)
            throw new InvalidOperationException("VPS runtime database role has excessive privileges");
        await ((S3SecurityLog)services.GetRequiredService<ISecurityLog>()).CheckPolicyAsync(ct);
        var protector = services.GetRequiredService<IDataProtectionProvider>().CreateProtector("VpsReadiness");
        var probe = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        if (!probe.SequenceEqual(protector.Unprotect(protector.Protect(probe))))
            throw new InvalidOperationException("Data Protection roundtrip failed");
    }
}
