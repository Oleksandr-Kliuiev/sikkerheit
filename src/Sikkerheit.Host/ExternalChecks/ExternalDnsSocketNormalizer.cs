using System.Buffers.Binary;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Sikkerheit.Host.ExternalChecks;

/// <summary>Only the private authenticated Unix socket is exposed to Host. No Docker command/socket is used here.</summary>
public sealed class ExternalDnsSocketNormalizer : IExternalDnsNormalizer, IDisposable
{
    private readonly string socketPath;
    private readonly string image;
    private readonly byte[] key;
    private readonly bool allowQualification;
    private readonly TimeProvider clock;
    private readonly string executionBinding;

    public ExternalDnsSocketNormalizer(string socketPath, string imageId, ReadOnlySpan<byte> authenticationKey,
        TimeProvider clock, bool allowQualification = false, string? executionBinding = null)
    {
        if (!Path.IsPathFullyQualified(socketPath) || socketPath.Length is < 2 or > 100 || socketPath.Contains('\0')
            || !imageId.StartsWith("sha256:", StringComparison.Ordinal) || !ExternalNormalizerAuthentication.IsHash(imageId[7..])
            || authenticationKey.Length != 32) throw new ExternalValidationException("invalid_normalizer_configuration");
        this.socketPath = socketPath; image = imageId; key = authenticationKey.ToArray(); this.clock = clock;
        this.allowQualification = allowQualification;
        this.executionBinding=executionBinding ?? ExternalNormalizerAuthentication.Hash(RandomNumberGenerator.GetBytes(32));
        if (!ExternalNormalizerAuthentication.IsHash(this.executionBinding)) throw new ExternalValidationException("invalid_normalizer_configuration");
    }

    public async Task<ReadOnlyMemory<byte>> NormalizeAsync(ExternalDnsWorkerInput input, CancellationToken ct) =>
        (await NormalizeAttestedAsync(input, ct)).Output;

    public async Task<ExternalDnsAttestedOutput> NormalizeAttestedAsync(ExternalDnsWorkerInput input, CancellationToken ct)
    {
        var request = ExternalNormalizerAuthentication.Request(input, image, key, clock.GetUtcNow(), executionBinding);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(socketPath), deadline.Token);
            await using var stream = new NetworkStream(socket, ownsSocket: false);
            var header = new byte[4]; BinaryPrimitives.WriteInt32BigEndian(header, request.Bytes.Length);
            await stream.WriteAsync(header, deadline.Token); await stream.WriteAsync(request.Bytes, deadline.Token);
            await stream.ReadExactlyAsync(header, deadline.Token);
            var size = BinaryPrimitives.ReadInt32BigEndian(header);
            if (size is < 1 or > ExternalNormalizerAuthentication.MaximumFrame) throw new ExternalValidationException("normalizer_receipt_invalid");
            var response = new byte[size]; await stream.ReadExactlyAsync(response, deadline.Token);
            return ExternalNormalizerAuthentication.Verify(response, request, image, key, allowQualification, clock.GetUtcNow());
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        { throw new ExternalValidationException("normalizer_timeout"); }
        catch (Exception error) when (error is SocketException or IOException)
        { throw new ExternalValidationException("normalizer_unavailable"); }
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(key);
}
