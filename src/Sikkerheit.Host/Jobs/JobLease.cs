using Npgsql;
using Sikkerheit.Host.Data;

namespace Sikkerheit.Host.Jobs;

/// <summary>A captured job. The lease token fences effects: a transaction holds the lease before it writes.</summary>
public sealed record JobLease(Guid JobId, long Token, string Type, Guid? OrganizationId, string? InputId, string? PeriodKey,
    int Attempts = 1, DateTimeOffset? EnqueuedAt = null)
{
    /// <summary>Locks the job row in the transaction of the effect; false if the lease was lost (external review F14).</summary>
    public async Task<bool> HoldAsync(DbScope scope, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand(
            "select 1 from job where id = @id and lease_token = @token and state = 'running' for update",
            scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("id", JobId);
        command.Parameters.AddWithValue("token", Token);
        return await command.ExecuteScalarAsync(ct) is not null;
    }

    /// <summary>Fences external effects against expiry as well as recapture, with exact job metadata binding.</summary>
    public async Task<bool> HoldActiveAsync(DbScope scope, DateTimeOffset now, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select 1 from job where id=@id and lease_token=@token and state='running' and lease_until>@now
                and type=@type and organization_id is not distinct from @org::uuid
                and input_id is not distinct from @input::text and period_key is not distinct from @period::text for update
            """, scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("id", JobId); command.Parameters.AddWithValue("token", Token);
        command.Parameters.AddWithValue("now", now); command.Parameters.AddWithValue("type", Type);
        command.Parameters.AddWithValue("org", NpgsqlTypes.NpgsqlDbType.Uuid, (object?)OrganizationId ?? DBNull.Value);
        command.Parameters.AddWithValue("input", NpgsqlTypes.NpgsqlDbType.Text, (object?)InputId ?? DBNull.Value);
        command.Parameters.AddWithValue("period", NpgsqlTypes.NpgsqlDbType.Text, (object?)PeriodKey ?? DBNull.Value);
        return await command.ExecuteScalarAsync(ct) is not null;
    }

    /// <summary>The last attempt before the job turns failed: handlers record a business failure instead of retrying.</summary>
    public bool IsLastAttempt => Attempts >= JobRunner.MaxAttempts;

    /// <summary>Return a fresh claim to its queue before execution admission; the caller commits then signals deferred.</summary>
    public async Task DeferAsync(DbScope scope,DateTimeOffset now,TimeSpan delay,CancellationToken ct)
    {
        if(delay<TimeSpan.FromSeconds(1) || delay>TimeSpan.FromSeconds(30) || scope.OrganizationId!=OrganizationId
            || !await HoldActiveAsync(scope,now,ct)) throw new JobLeaseLostException();
        await using var command=new NpgsqlCommand("""
            update job set state='queued',next_attempt_at=@next,lease_until=null,lease_owner=null,
                completed_at=null,attempts=greatest(0,attempts-1)
            where id=@id and lease_token=@token and state='running'
            """,scope.Connection,scope.Transaction);
        command.Parameters.AddWithValue("next",now+delay);command.Parameters.AddWithValue("id",JobId);command.Parameters.AddWithValue("token",Token);
        if(await command.ExecuteNonQueryAsync(ct)!=1) throw new JobLeaseLostException();
    }

    /// <summary>Marks the job succeeded in the same transaction as its effect.</summary>
    public async Task CompleteAsync(DbScope scope, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand(
            "update job set state = 'succeeded', completed_at = now(), lease_until = null where id = @id and lease_token = @token",
            scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue("id", JobId);
        command.Parameters.AddWithValue("token", Token);
        if (await command.ExecuteNonQueryAsync(ct) != 1)
        {
            throw new JobLeaseLostException();
        }
    }
}

public sealed class JobLeaseLostException : Exception;
public sealed class JobDeferredException(Guid jobId,long token) : Exception
{
    public Guid JobId { get; }=jobId;
    public long Token { get; }=token;
}

public interface IJobHandler
{
    string Type { get; }

    /// <summary>Runs the job; completes it with lease.CompleteAsync inside the transaction of its last effect.</summary>
    Task ExecuteAsync(JobLease lease, CancellationToken ct);
}
