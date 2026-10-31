using System.Net;
using System.Net.Sockets;

namespace Sikkerheit.Host.ExternalChecks;

/// <summary>A Host-owned Unix capability to one pinned public destination. Peers cannot send a destination or port.</summary>
public sealed class ExternalTransportBroker : IAsyncDisposable
{
    private readonly string path;
    private readonly IPAddress address;
    private readonly int port;
    private readonly IExternalTransportAuthority authority;
    private readonly Func<IPAddress,int,CancellationToken,Task<Socket>> connect;
    private readonly CancellationTokenSource stop;
    private readonly Socket listener=new(AddressFamily.Unix,SocketType.Stream,ProtocolType.Unspecified);
    private readonly SemaphoreSlim concurrency=new(ExternalTransportLimits.Concurrent);
    private readonly List<Task> connections=[];
    private Task? serving;
    private int attempts;
    private long reserved;
    private Exception? failure;
    private bool bound;
    private int disposed;
    private readonly ExternalTransportOwner? ownership;
    public string SocketPath=>path;
    internal int Attempts=>attempts;
    internal long ReservedBytes=>reserved;
    public Exception? Failure=>failure;

    internal ExternalTransportBroker(string directory,IPAddress address,int port,IExternalTransportAuthority authority,
        DateTimeOffset deadline,TimeProvider clock,CancellationToken ct,
        Func<IPAddress,int,CancellationToken,Task<Socket>>? connector=null,bool qualificationLoopback=false)
    {
        RequireDirectory(directory);
        if(System.Text.Encoding.UTF8.GetByteCount(directory)>60) throw Invalid();
        if (!(ExternalNetwork.IsPublicUnicast(address) || qualificationLoopback && IPAddress.IsLoopback(address))
            || port is <1 or >65535 || deadline<=clock.GetUtcNow())
            throw new ExternalValidationException("destination_outside_scope");
        if(OperatingSystem.IsLinux()) ownership=new(directory,ct);
        path=ownership?.Endpoint ?? Path.Combine(directory,Guid.NewGuid().ToString("N")+".sock");
        if (System.Text.Encoding.UTF8.GetByteCount(path)>100) throw new ExternalValidationException("invalid_transport_configuration");
        this.address=address;this.port=port;this.authority=authority;
        connect=connector ?? ConnectAsync;
        stop=CancellationTokenSource.CreateLinkedTokenSource(ct);stop.CancelAfter(deadline-clock.GetUtcNow());
    }

    internal static void RequireDirectory(string directory)
    {
        if (OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(directory) || !Directory.Exists(directory)) throw Invalid();
        for (var current=new DirectoryInfo(directory);current is not null;current=current.Parent)
            if(current.LinkTarget is not null) throw Invalid();
        var mode=File.GetUnixFileMode(directory);
        if ((mode & (UnixFileMode.OtherRead|UnixFileMode.OtherWrite|UnixFileMode.OtherExecute|UnixFileMode.GroupWrite))!=0)
            throw Invalid();
    }

    public async Task StartAsync(CancellationToken ct)
    {
        if(OperatingSystem.IsWindows()) throw Invalid();
        await authority.AssertActiveAsync(ct);
        if(ownership is null) listener.Bind(new UnixDomainSocketEndPoint(path));else ownership.Bind(listener);
        bound=true;
        // The directory is Host-writable only; runner traverses its shared group. Only this exact file is mounted.
        File.SetUnixFileMode(path,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.GroupRead|UnixFileMode.GroupWrite
            |UnixFileMode.OtherRead|UnixFileMode.OtherWrite);
        listener.Listen(4);serving=ServeAsync();
    }

    private async Task ServeAsync()
    {
        try
        {
            while(true)
            {
                var client=await listener.AcceptAsync(stop.Token);
                if (attempts>=ExternalTransportLimits.Connections || !await concurrency.WaitAsync(0,stop.Token)) { client.Dispose();continue; }
                attempts++;
                connections.Add(HandleAsync(client));
            }
        }
        catch(OperationCanceledException) when(stop.IsCancellationRequested) { }
        catch(ObjectDisposedException) when(stop.IsCancellationRequested) { }
        catch(Exception error) { SetFailure(error); }
    }

    private async Task HandleAsync(Socket client)
    {
        try
        {
            using(client)
            {
                await authority.ReserveConnectionAsync(stop.Token);
                await authority.AssertActiveAsync(stop.Token);
                using var connecting=CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                connecting.CancelAfter(TimeSpan.FromSeconds(3));
                using var remote=await connect(address,port,connecting.Token);
                if (remote.RemoteEndPoint is not IPEndPoint peer || !peer.Address.Equals(address) || peer.Port!=port)
                    throw new ExternalValidationException("destination_outside_scope");
                await authority.AssertActiveAsync(stop.Token);
                long charged=0;
                using var connection=CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                async Task Transfer(Socket source,Socket destination)
                {
                    try
                    {
                        var buffer=new byte[ExternalTransportLimits.ChunkBytes];
                        while(true)
                        {
                            if (Interlocked.Add(ref charged,buffer.Length)>ExternalTransportLimits.ConnectionBytes
                                || Interlocked.Add(ref reserved,buffer.Length)>ExternalTransportLimits.TotalBytes)
                                throw new ExternalValidationException("execution_budget");
                            await authority.ReserveBytesAsync(buffer.Length,connection.Token);
                            using var idle=CancellationTokenSource.CreateLinkedTokenSource(connection.Token);
                            idle.CancelAfter(ExternalTransportLimits.Idle);
                            var size=await source.ReceiveAsync(buffer,SocketFlags.None,idle.Token);
                            if(size==0) { destination.Shutdown(SocketShutdown.Send);return; }
                            await authority.AssertActiveAsync(connection.Token);
                            var sent=0;
                            while(sent<size)
                            {
                                var count=await destination.SendAsync(buffer.AsMemory(sent,size-sent),SocketFlags.None,idle.Token);
                                if(count==0) throw new SocketException((int)SocketError.ConnectionReset);
                                sent+=count;
                            }
                        }
                    }
                    catch { await connection.CancelAsync();throw; }
                }
                await Task.WhenAll(Transfer(client,remote),Transfer(remote,client));
            }
        }
        catch(OperationCanceledException) { }
        catch(SocketException) { }
        catch(Exception error) { SetFailure(error); }
        finally { concurrency.Release(); }
    }

    private void SetFailure(Exception error)
    { Interlocked.CompareExchange(ref failure,error,null);stop.Cancel(); }

    private static async Task<Socket> ConnectAsync(IPAddress address,int port,CancellationToken ct)
    {
        var socket=new Socket(address.AddressFamily,SocketType.Stream,ProtocolType.Tcp);
        try { await socket.ConnectAsync(new IPEndPoint(address,port),ct);return socket; }
        catch { socket.Dispose();throw; }
    }

    public async ValueTask DisposeAsync()
    {
        if(Interlocked.Exchange(ref disposed,1)!=0) return;
        await stop.CancelAsync();listener.Dispose();
        if(serving is not null) await serving;
        await Task.WhenAll(connections);
        // A runner cannot replace this file: it has no write access to its Host-owned parent.
        if(ownership is not null) ownership.Dispose();else if(bound) File.Delete(path);
        concurrency.Dispose();stop.Dispose();
    }

    private static ExternalValidationException Invalid()=>new("invalid_transport_configuration");
}

public interface IExternalTransportBrokerFactory
{
    ExternalTransportBroker Open(IPAddress address,int port,IExternalTransportAuthority authority,DateTimeOffset deadline,CancellationToken ct);
}

public sealed class ExternalTransportBrokerFactory(ExternalManagedOptions options,TimeProvider clock) : IExternalTransportBrokerFactory
{
    public ExternalTransportBroker Open(IPAddress address,int port,IExternalTransportAuthority authority,DateTimeOffset deadline,CancellationToken ct)=>
        new(options.TransportBrokerDirectory,address,port,authority,deadline,clock,ct);
}
