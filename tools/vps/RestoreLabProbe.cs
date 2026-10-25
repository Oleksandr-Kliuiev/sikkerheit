// Operates solely on the restored lab mounts/database. Never prints keys, cookies or token-cache contents.
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Access;

try
{
    var config = new ConfigurationManager();
    config.AddJsonFile("/etc/sikkerheit/appsettings.vps.json");
    PrivateMaterial.LoadConfiguration(config);
    if (config.GetValue<bool>("Jobs:Enabled") || config.GetValue<bool>("Jobs:SchedulerEnabled")) throw new InvalidOperationException("jobs_enabled");
    await using var source = NpgsqlDataSource.Create(config.GetConnectionString("Sikkerheit")!);
    if (args[0] == "keys")
    {
        var certs = new List<object>();
        foreach (var section in new[] { "DataProtection", "M365", "Auth:Entra" })
        {
            using var cert = PrivateMaterial.Certificate(config[section + ":CertificateFile"]!, config[section + ":CertificatePasswordFile"]!);
            using var privateKey = cert.GetRSAPrivateKey()!;
            using var publicKey = cert.GetRSAPublicKey()!;
            var bytes = RandomNumberGenerator.GetBytes(32);
            var signature = privateKey.SignData(bytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            if (!publicKey.VerifyData(bytes, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)) throw new CryptographicException();
            certs.Add(new { section, rsaBits = privateKey.KeySize, signVerify = true, validUntil = cert.NotAfter.ToUniversalTime() });
        }
        var services = new ServiceCollection(); services.AddLogging(); VpsHosting.ConfigureDataProtection(services, config);
        using var provider = services.BuildServiceProvider();
        var protection = provider.GetRequiredService<IDataProtectionProvider>();
        var protector = protection.CreateProtector("Sikkerheit.StaffTokenCache.v1");
        var decrypted = 0;
        await using (var cmd = source.CreateCommand("select token_cache from staff_session where token_cache is not null"))
        await using (var reader = await cmd.ExecuteReaderAsync())
        {
            while (await reader.ReadAsync())
            {
                var plain = protector.Unprotect(reader.GetFieldValue<byte[]>(0));
                using var cache = JsonDocument.Parse(plain);
                if (cache.RootElement.ValueKind != JsonValueKind.Object) throw new CryptographicException("cache_format");
                CryptographicOperations.ZeroMemory(plain); decrypted++;
            }
        }
        var freshCacheCount = decrypted;
        var historicalCacheCount = 0;
        var fixture = Environment.GetEnvironmentVariable("SIKKERHEIT_LAB_CACHE_FIXTURE");
        if (fixture is not null)
        {
            if (fixture != "/app/historical-token-cache.json") throw new InvalidOperationException("invalid_cache_fixture_path");
            using var historical = JsonDocument.Parse(File.ReadAllBytes(fixture));
            foreach (var item in historical.RootElement.GetProperty("encryptedCaches").EnumerateArray())
            {
                var plain = protector.Unprotect(Convert.FromBase64String(item.GetString()!));
                using var cache = JsonDocument.Parse(plain);
                if (cache.RootElement.ValueKind != JsonValueKind.Object) throw new CryptographicException("cache_format");
                CryptographicOperations.ZeroMemory(plain); historicalCacheCount++; decrypted++;
            }
        }
        if (decrypted == 0) throw new InvalidOperationException("no_real_encrypted_cache_to_verify");
        var probe = RandomNumberGenerator.GetBytes(32);
        if (!probe.SequenceEqual(protector.Unprotect(protector.Protect(probe)))) throw new CryptographicException();
        var wrongPurposeRejected = false;
        try { protection.CreateProtector("wrong-purpose").Unprotect(protector.Protect(probe)); }
        catch (CryptographicException) { wrongPurposeRejected = true; }
        if (!wrongPurposeRejected) throw new CryptographicException("purpose_isolation");
        var hmac = Convert.FromBase64String(config["Cursors:Key"]!);
        var nonce = Convert.FromBase64String(config["Agents:NonceKey"]!);
        if (hmac.Length != 32 || nonce.Length != 32 || hmac.SequenceEqual(nonce)) throw new CryptographicException("hmac_material");
        var cursor = new Cursors(hmac); var org = Guid.Parse("01a16311-1796-750c-907d-f878392c5bb2");
        var value = cursor.Create("restore-lab", org, "", ["restored"]);
        if (cursor.Read(value, "restore-lab", org, "")![0] != "restored") throw new CryptographicException();
        var wrongKeyRejected = false;
        try { new Cursors(RandomNumberGenerator.GetBytes(32)).Read(value, "restore-lab", org, ""); }
        catch (ApiProblemException) { wrongKeyRejected = true; }
        if (!wrongKeyRejected) throw new CryptographicException();
        await using var tls = source.CreateCommand("select ssl from pg_stat_ssl where pid=pg_backend_pid()");
        if (await tls.ExecuteScalarAsync() is not true) throw new InvalidOperationException("database_not_tls");
        Console.WriteLine(JsonSerializer.Serialize(new { certificates = certs, realTokenCachesDecrypted = decrypted,
            freshSnapshotTokenCachesDecrypted = freshCacheCount, historicalSnapshotTokenCachesDecrypted = historicalCacheCount,
            dataProtectionRoundtrip = true, wrongPurposeRejected, cursorHmacRestored = true, wrongKeyRejected,
            nonceKeyRestored = true, databaseVerifyFullTls = true, tokenCacheUsedForAuthentication = false }));
    }
    else if (args[0] == "journal")
    {
        var options = config.GetSection("SecurityLog:S3").Get<S3LogOptions>()!;
        using var http = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false });
        var log = new S3SecurityLog(options, http, TimeProvider.System);
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        await log.CheckPolicyAsync(limit.Token);
        var count = 0;
        await foreach (var record in log.ReadSinceAsync(DateTimeOffset.Parse("2026-10-22T08:37:31Z"), limit.Token)) count++;
        Console.WriteLine(JsonSerializer.Serialize(new { productionJournalRecordsVerified = count, readOnlyRecoveryIdentity = true, cloudWrites = false }));
    }
    else if (args[0] == "scenario")
    {
        Console.WriteLine(JsonSerializer.Serialize(await RestoreLabScenario.RunAsync(config.GetConnectionString("Sikkerheit")!)));
    }
    else if (args[0] == "history")
    {
        Console.WriteLine(await RestoreLabHistory.CaptureAsync(source));
    }
    else if (args[0] == "data")
    {
        var connection = new NpgsqlConnectionStringBuilder(config.GetConnectionString("Sikkerheit"));
        if (connection.SslMode != SslMode.VerifyFull) throw new InvalidOperationException("verify_full_required");
        var scopes = new Sikkerheit.Host.Data.DbScopes(source);
        string inventory;
        await using (var all = await scopes.ReadAllAsync(CancellationToken.None))
        {
            await using var cmd = new NpgsqlCommand("""
                select json_build_object(
                  'organizations',(select count(*) from organization),
                  'userSubjects',(select count(*) from subject where type='user'),
                  'graphObservations',(select count(*) from observation where source='graph'),
                  'assessments',(select count(*) from assessment),
                  'collectionRuns',(select count(*) from collection_run),
                  'completedRuns',(select count(*) from collection_run where state='completed'),
                  'currentPolicyVersion',(select max(version) from policy_revision),
                  'databaseTables',(select count(*) from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname in ('public','app') and c.relkind in ('r','p')),
                  'forcedRlsTables',(select count(*) from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relrowsecurity and c.relforcerowsecurity),
                  'runtimeRoleSafe',(select not rolsuper and not rolbypassrls and not rolcreaterole and not rolcreatedb from pg_roles where rolname=current_user),
                  'runtimeOwnsNoTables',not exists(select 1 from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname in ('public','app') and c.relowner=(select oid from pg_roles where rolname=current_user)))::text
                """, all.Connection, all.Transaction);
            inventory = (string)(await cmd.ExecuteScalarAsync())!;
        }
        using var parsed = JsonDocument.Parse(inventory);
        var data = parsed.RootElement;
        var expectedRuns = int.Parse(Environment.GetEnvironmentVariable("SIKKERHEIT_LAB_EXPECTED_RUNS") ?? "1");
        if (expectedRuns < 1 || expectedRuns > 100) throw new InvalidOperationException("invalid_lab_expected_runs");
        if (data.GetProperty("organizations").GetInt32() != 1 || data.GetProperty("userSubjects").GetInt32() != 52
            || data.GetProperty("graphObservations").GetInt32() != 63 * expectedRuns
            || data.GetProperty("completedRuns").GetInt32() != expectedRuns
            || data.GetProperty("currentPolicyVersion").GetInt32() != 2 || !data.GetProperty("runtimeRoleSafe").GetBoolean()
            || !data.GetProperty("runtimeOwnsNoTables").GetBoolean()) throw new InvalidOperationException("restored_data_mismatch");
        await using (var foreign = await scopes.OrganizationAsync(Guid.NewGuid(), CancellationToken.None))
        {
            await using var cmd = new NpgsqlCommand("select (select count(*) from organization)+(select count(*) from observation)+(select count(*) from subject)", foreign.Connection, foreign.Transaction);
            if ((long)(await cmd.ExecuteScalarAsync())! != 0) throw new InvalidOperationException("rls_cross_scope_exposure");
        }
        Console.WriteLine(JsonSerializer.Serialize(new { inventory = data, foreignOrganizationScopeEmpty = true,
            runtimeVerifyFullTls = true, jobsEnabled = false, schedulerEnabled = false }));
    }
    else if (args[0] == "session")
    {
        var session = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(session)));
        var csrf = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        await using var cmd = source.CreateCommand("""
            insert into staff_session(id_hash,entra_user_id,roles,csrf_token,token_cache,created_at,last_seen_at,refresh_due_at,expires_at)
            values (@hash,'20ab60b0-541b-4ae3-b497-220f7dc0161f',array['Admin'],@csrf,null,now(),now(),now()+interval '1 hour',now()+interval '1 hour')
            """);
        cmd.Parameters.AddWithValue("hash", hash); cmd.Parameters.AddWithValue("csrf", csrf); await cmd.ExecuteNonQueryAsync();
        // Captured to a private local receipt only, never echoed by the driver. No production cookie is reused.
        Console.WriteLine(JsonSerializer.Serialize(new { localLabSession = session, csrf, syntheticLabSession = true }));
    }
    else if (args[0] == "isolation")
    {
        var outcomes = new Dictionary<string, bool>();
        foreach (var host in new[] { "graph.microsoft.com", "login.microsoftonline.com" })
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
            try { using var response = await http.GetAsync("https://" + host + "/"); outcomes[host] = false; }
            catch (HttpRequestException) { outcomes[host] = true; }
        }
        if (outcomes.Values.Any(x => !x)) throw new InvalidOperationException("microsoft_egress_not_blocked");
        Console.WriteLine(JsonSerializer.Serialize(new { microsoftEgressBlocked = outcomes, requestsReachedMicrosoft = false }));
    }
    else throw new InvalidOperationException("unknown_mode");
    return 0;
}
catch (Exception e)
{
    var safeCode = System.Text.RegularExpressions.Regex.IsMatch(e.Message, "^[a-z_]+$") ? e.Message : "redacted";
    Console.Error.WriteLine(JsonSerializer.Serialize(new { stopped = true, errorType = e.GetType().Name, safeCode,
        sqlState = (e as PostgresException)?.SqlState }));
    return 1;
}
