using System.Security.Cryptography;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

public interface IExternalDnsSessionFactory
{
    ExternalDnsSession Open(ExternalDnsApproval approval,string executionBinding);
}

public sealed class ExternalDnsSessionFactory(ExternalManagedOptions options,TimeProvider clock) : IExternalDnsSessionFactory
{
    public ExternalDnsSession Open(ExternalDnsApproval approval,string executionBinding)
    {
        if (!options.Enabled || !options.Profiles.Any(p=>ExternalManagedRegistry.Hash(p)==ExternalManagedRegistry.Hash(approval)))
            throw new ExternalValidationException("approval_removed");
        byte[]? key=null;
        try
        {
            PrivateMaterial.CheckFile(options.AuthenticationKeyFile);
            if (new FileInfo(options.AuthenticationKeyFile).Length!=32) throw new ExternalValidationException("normalizer_unavailable");
            key=File.ReadAllBytes(options.AuthenticationKeyFile);
            if (key.Length!=32 || key.All(b=>b==0)) throw new ExternalValidationException("normalizer_unavailable");
            var client=new ExternalDnsSocketNormalizer(options.SocketPath,approval.ImageId,key,clock,executionBinding:executionBinding);
            return new(key,client.NormalizeAttestedAsync,client);
        }
        catch (Exception error) when(error is IOException or UnauthorizedAccessException or InvalidOperationException)
        { throw new ExternalValidationException("normalizer_unavailable"); }
        finally { if (key is not null) CryptographicOperations.ZeroMemory(key); }
    }
}

/// <summary>One job's key and bounded verified outputs. The key and raw snapshots never enter portal responses.</summary>
public sealed class ExternalDnsSession : IExternalDnsNormalizer,IDisposable
{
    private readonly byte[] key;
    private readonly Func<ExternalDnsWorkerInput,CancellationToken,Task<ExternalDnsAttestedOutput>> normalize;
    private readonly IDisposable? transport;
    private readonly List<ExternalDnsAttestedOutput> outputs=[];
    private long bytes;

    internal ExternalDnsSession(ReadOnlySpan<byte> authenticationKey,
        Func<ExternalDnsWorkerInput,CancellationToken,Task<ExternalDnsAttestedOutput>> normalize,IDisposable? transport=null)
    { key=authenticationKey.ToArray();this.normalize=normalize;this.transport=transport; }

    public async Task<ReadOnlyMemory<byte>> NormalizeAsync(ExternalDnsWorkerInput input,CancellationToken ct)
    {
        if (outputs.Count>=32) throw new ExternalValidationException("managed_evidence_invalid");
        var result=await normalize(input,ct);
        bytes+=result.Output.Length;
        if (result.Output.Length is <1 or >ExternalReports.MaximumBytes || bytes>2*ExternalReports.MaximumBytes)
            throw new ExternalValidationException("managed_evidence_invalid");
        var copy=new ExternalDnsAttestedOutput(result.Output.ToArray(),result.Proof);outputs.Add(copy);return copy.Output;
    }

    internal Task<ExternalImportReceipt> CompleteAsync(DbScope scope,JobLease lease,Guid runId,ExternalManagedRegistry registry,
        ReadOnlyMemory<byte> report,TimeProvider clock,CancellationToken ct)=>
        ExternalManagedCompletion.CompleteAsync(scope,lease,runId,registry,report,outputs.AsReadOnly(),key,clock,ct);

    public void Dispose() { transport?.Dispose();CryptographicOperations.ZeroMemory(key);outputs.Clear(); }
}
