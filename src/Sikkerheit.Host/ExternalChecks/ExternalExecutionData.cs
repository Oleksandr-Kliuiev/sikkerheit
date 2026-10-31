using Npgsql;
using NpgsqlTypes;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalExecutionRecord(Guid RunId, string RunnerId, string ImageId, string ApprovalSha256,
    string State, Guid? JobId, long? LeaseToken, DateTimeOffset? StartedAt, DateTimeOffset? DeadlineAt,
    DateTimeOffset? FinishedAt, string? ReasonCode, int DnsRequests, int PolicyRequests, int Normalizations,
    DateTimeOffset? CancelRequestedAt=null,Guid? CancelRequestedBy=null)
{
    [System.Text.Json.Serialization.JsonIgnore] public int TcpConnections { get; init; }
    [System.Text.Json.Serialization.JsonIgnore] public long TransferBytes { get; init; }
}

public static class ExternalExecutionData
{
    public static async Task<ExternalExecutionRecord?> FindAsync(DbScope scope, Guid runId, CancellationToken ct, bool forUpdate=false)
    {
        await using var command=new NpgsqlCommand("""
            select run_id,runner_id,image_id,approval_sha256,state,job_id,lease_token,started_at,deadline_at,
                finished_at,reason_code,dns_requests,policy_requests,normalizations,cancel_requested_at,cancel_requested_by,
                tcp_connections,transfer_bytes
            from external_execution where organization_id=@org and run_id=@run
            """+(forUpdate ? " for update" : ""),scope.Connection,scope.Transaction);
        Bind(command,scope,runId);
        await using var r=await command.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? new(r.GetGuid(0),r.GetString(1),r.GetString(2),r.GetString(3),r.GetString(4),
            r.IsDBNull(5) ? null : r.GetGuid(5),r.IsDBNull(6) ? null : r.GetInt64(6),
            r.IsDBNull(7) ? null : r.GetFieldValue<DateTimeOffset>(7),r.IsDBNull(8) ? null : r.GetFieldValue<DateTimeOffset>(8),
            r.IsDBNull(9) ? null : r.GetFieldValue<DateTimeOffset>(9),r.IsDBNull(10) ? null : r.GetString(10),
            r.GetInt32(11),r.GetInt32(12),r.GetInt32(13),r.IsDBNull(14) ? null : r.GetFieldValue<DateTimeOffset>(14),
            r.IsDBNull(15) ? null : r.GetGuid(15)) { TcpConnections=r.GetInt32(16),TransferBytes=r.GetInt64(17) } : null;
    }

    internal static async Task<bool> RequestCancellationAsync(DbScope scope,Guid runId,Guid actor,DateTimeOffset now,CancellationToken ct)
    {
        if (actor==Guid.Empty) throw new ExternalValidationException("invalid_run");
        await using var command=new NpgsqlCommand("""
            update external_execution set cancel_requested_at=@now,cancel_requested_by=@actor
            where organization_id=@org and run_id=@run and state in ('queued','running') and cancel_requested_at is null
            """,scope.Connection,scope.Transaction);
        Bind(command,scope,runId);command.Parameters.AddWithValue("actor",actor);command.Parameters.AddWithValue("now",now);
        return await command.ExecuteNonQueryAsync(ct)==1;
    }

    internal static async Task ReserveOrganizationAsync(DbScope scope,string operation,DateTimeOffset now,CancellationToken ct,int amount=1)
    {
        var maximum=operation switch { "start"=>40,"dns"=>1024,"policy"=>20,"normalize"=>128,"tcp"=>1024,"bytes"=>134217728,
            _=>throw new ExternalValidationException("invalid_execution_operation") };
        if (amount<1 || amount>(operation=="bytes" ? ExternalTransportLimits.ChunkBytes : 1))
            throw new ExternalValidationException("invalid_execution_operation");
        var utc=now.ToUniversalTime(); var hour=new DateTimeOffset(utc.Year,utc.Month,utc.Day,utc.Hour,0,0,TimeSpan.Zero);
        await using var command=new NpgsqlCommand("""
            insert into external_budget(organization_id,window_start,operation,used) values (@org,@hour,@op,@amount)
            on conflict (organization_id,window_start,operation) do update set used=external_budget.used+@amount
                where external_budget.used<=@maximum-@amount returning used
            """,scope.Connection,scope.Transaction);
        command.Parameters.AddWithValue("org",ExternalAssets.Organization(scope)); command.Parameters.AddWithValue("hour",hour);
        command.Parameters.AddWithValue("op",operation); command.Parameters.AddWithValue("maximum",maximum);
        command.Parameters.AddWithValue("amount",amount);
        if (await command.ExecuteScalarAsync(ct) is null) throw new ExternalValidationException("execution_budget");
    }

    internal static void Bind(NpgsqlCommand command,DbScope scope,Guid run)
    { command.Parameters.AddWithValue("org",ExternalAssets.Organization(scope)); command.Parameters.AddWithValue("run",run); }

    internal static void Nullable(NpgsqlCommand command,string key,NpgsqlDbType type,object? value) =>
        command.Parameters.AddWithValue(key,type,value ?? DBNull.Value);
}
