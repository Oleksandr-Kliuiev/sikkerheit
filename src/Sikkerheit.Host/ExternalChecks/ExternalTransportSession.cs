using System.Buffers.Binary;
using System.Net.Sockets;
using System.Security.Cryptography;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

public interface IExternalTransportSessionFactory
{
    ExternalTransportSession Open(ExternalDnsApproval approval,string admissionBinding);
}

public sealed class ExternalTransportSessionFactory(ExternalManagedOptions options,TimeProvider clock) : IExternalTransportSessionFactory
{
    public ExternalTransportSession Open(ExternalDnsApproval approval,string admissionBinding)
    {
        if(!options.Enabled || approval.Adapter is not ("ssh-audit" or "testssl" or "nuclei")
            || !options.Profiles.Any(p=>ExternalManagedRegistry.Hash(p)==ExternalManagedRegistry.Hash(approval)))
            throw new ExternalValidationException("approval_removed");
        byte[]? key=null;
        try
        {
            PrivateMaterial.CheckFile(options.AuthenticationKeyFile);
            if(new FileInfo(options.AuthenticationKeyFile).Length!=32) throw new ExternalValidationException("normalizer_unavailable");
            key=File.ReadAllBytes(options.AuthenticationKeyFile);
            if(key.Length!=32 || key.All(b=>b==0) || !Path.IsPathFullyQualified(options.TransportSocketPath))
                throw new ExternalValidationException("normalizer_unavailable");
            return new(key,new ExternalTransportSocket(options.TransportSocketPath,approval.ImageId,key,clock,admissionBinding,options.TransportSlots));
        }
        catch(Exception error) when(error is IOException or UnauthorizedAccessException or InvalidOperationException)
        { throw new ExternalValidationException("normalizer_unavailable"); }
        finally { if(key is not null) CryptographicOperations.ZeroMemory(key); }
    }
}

/// <summary>One admitted attempt. Pending slots and cancellation never extend the persisted execution deadline.</summary>
public sealed class ExternalTransportSession : IDisposable
{
    private readonly byte[] key;
    private readonly ExternalTransportSocket transport;
    private ExternalTransportGrant? grant;
    private ExternalDnsAttestedOutput? output;
    internal ExternalTransportSession(ReadOnlySpan<byte> key,ExternalTransportSocket transport)
    { this.key=key.ToArray();this.transport=transport; }
    internal async Task<bool> AdmitAsync(CancellationToken ct)
    {
        if(grant is not null) throw new ExternalValidationException("managed_evidence_invalid");
        grant=await transport.AdmitAsync(ct);return grant is not null;
    }
    internal async Task<ReadOnlyMemory<byte>> ExecuteAsync(ExternalTransportWorkerInput input,string executionBinding,
        DateTimeOffset deadline,CancellationToken ct)
    {
        if(output is not null || grant is null) throw new ExternalValidationException("managed_evidence_invalid");
        output=await transport.ExecuteAsync(input,executionBinding,deadline,grant,ct);return output.Output;
    }
    internal async Task CancelAsync()
    {
        if(grant is null || output is not null) return;
        try { await transport.ReleaseAsync(grant,CancellationToken.None); }
        catch(Exception error) when(error is ExternalValidationException or OperationCanceledException) { }
    }
    internal Task<ExternalImportReceipt> CompleteAsync(DbScope scope,JobLease lease,Guid run,ExternalManagedRegistry registry,
        ReadOnlyMemory<byte> report,TimeProvider clock,CancellationToken ct)=>
        ExternalManagedCompletion.CompleteAsync(scope,lease,run,registry,report,output is null ? [] : [output],key,clock,ct);
    public void Dispose() { transport.Dispose();CryptographicOperations.ZeroMemory(key);output=null;grant=null; }
}

internal sealed class ExternalTransportSocket(string path,string image,byte[] authenticationKey,TimeProvider clock,
    string admissionBinding,int capacity) : IDisposable
{
    private readonly byte[] key=authenticationKey.ToArray();
    internal async Task<ExternalTransportGrant?> AdmitAsync(CancellationToken ct)
    {
        var request=ExternalTransportAdmission.Request("admit",image,admissionBinding,null,key,clock.GetUtcNow());
        var bytes=await SendAsync(request.Bytes,TimeSpan.FromSeconds(3),ct);
        return ExternalTransportAdmission.Verify(bytes,request,"admit",image,key,clock.GetUtcNow(),capacity).Grant;
    }
    internal async Task ReleaseAsync(ExternalTransportGrant grant,CancellationToken ct)
    {
        var request=ExternalTransportAdmission.Request("release",image,admissionBinding,grant.Token,key,clock.GetUtcNow());
        var bytes=await SendAsync(request.Bytes,TimeSpan.FromSeconds(1),ct);
        ExternalTransportAdmission.Verify(bytes,request,"release",image,key,clock.GetUtcNow(),capacity);
    }
    internal async Task<ExternalDnsAttestedOutput> ExecuteAsync(ExternalTransportWorkerInput input,string binding,
        DateTimeOffset deadline,ExternalTransportGrant grant,CancellationToken ct)
    {
        var remaining=deadline-clock.GetUtcNow();
        if(remaining<=TimeSpan.Zero || remaining>TimeSpan.FromSeconds(90) || clock.GetUtcNow().ToUnixTimeSeconds()>=grant.ExpiresAt)
            throw new ExternalValidationException("execution_deadline");
        var request=ExternalTransportAuthentication.Request(input,image,key,deadline,binding,grant);
        var bytes=await SendAsync(request.Bytes,remaining,ct);
        return ExternalTransportAuthentication.Verify(bytes,request,image,key,clock.GetUtcNow(),grant);
    }
    private async Task<byte[]> SendAsync(byte[] request,TimeSpan timeout,CancellationToken ct)
    {
        using var bounded=CancellationTokenSource.CreateLinkedTokenSource(ct);bounded.CancelAfter(timeout);
        using var socket=new Socket(AddressFamily.Unix,SocketType.Stream,ProtocolType.Unspecified);
        try
        {
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(path),bounded.Token);
            await using var stream=new NetworkStream(socket,false);var header=new byte[4];
            BinaryPrimitives.WriteInt32BigEndian(header,request.Length);
            await stream.WriteAsync(header,bounded.Token);await stream.WriteAsync(request,bounded.Token);
            await stream.ReadExactlyAsync(header,bounded.Token);var length=BinaryPrimitives.ReadInt32BigEndian(header);
            if(length is <1 or >ExternalNormalizerAuthentication.MaximumFrame) throw new ExternalValidationException("normalizer_receipt_invalid");
            var bytes=new byte[length];await stream.ReadExactlyAsync(bytes,bounded.Token);return bytes;
        }
        catch(OperationCanceledException) when(!ct.IsCancellationRequested) { throw new ExternalValidationException("normalizer_timeout"); }
        catch(Exception error) when(error is SocketException or IOException) { throw new ExternalValidationException("normalizer_unavailable"); }
    }
    public void Dispose()=>CryptographicOperations.ZeroMemory(key);
}
