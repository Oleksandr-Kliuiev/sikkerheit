using System.Net;
using System.Net.Sockets;
using Sikkerheit.Host.ExternalChecks;

namespace Sikkerheit.UnitTests.ExternalChecks;

public sealed class ExternalTransportBrokerTests
{
    private static CancellationToken Ct=>TestContext.Current.CancellationToken;
    private sealed class Authority : IExternalTransportAuthority
    {
        internal bool Active=true;
        internal int Connections;
        public Task AssertActiveAsync(CancellationToken ct)=>Active ? Task.CompletedTask
            : throw new ExternalValidationException("scope_inactive");
        public Task ReserveConnectionAsync(CancellationToken ct) { Connections++;return AssertActiveAsync(ct); }
        public Task ReserveBytesAsync(int count,CancellationToken ct)=>AssertActiveAsync(ct);
    }
    private static string DirectoryPath()
    {
        var root=OperatingSystem.IsMacOS() ? "/private/tmp" : Path.GetTempPath();
        var path=Path.Combine(root,"sk-tcp-"+Guid.NewGuid().ToString("N")[..8]);Directory.CreateDirectory(path);
        if(!OperatingSystem.IsWindows()) File.SetUnixFileMode(path,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
        return path;
    }
    // A capability is a socket a runner could reach: the published one or its temporary name. On Linux the owner journal
    // (<id>.json, created with the broker) and the directory gate are the Host's own bookkeeping, not capabilities.
    private static string[] Capabilities(string directory)=>Directory.GetFileSystemEntries(directory)
        .Where(p=>Path.GetFileName(p) is var name && (name.EndsWith(".sock",StringComparison.Ordinal) || name.StartsWith(".sk-",StringComparison.Ordinal))).ToArray();
    private static string[] Leftovers(string directory)=>Directory.GetFileSystemEntries(directory)
        .Where(p=>Path.GetFileName(p)!=".gate").ToArray();

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.169.254")]
    [InlineData("10.0.0.1")]
    [InlineData("::1")]
    [InlineData("::ffff:10.0.0.1")]
    public void Private_destinations_are_rejected_before_socket_publication(string address)
    {
        if(OperatingSystem.IsWindows()) return;
        var directory=DirectoryPath();
        try
        {
            Assert.Throws<ExternalValidationException>(()=>new ExternalTransportBroker(directory,IPAddress.Parse(address),443,
                new Authority(),DateTimeOffset.UtcNow.AddSeconds(20),TimeProvider.System,Ct));
            Assert.Empty(Capabilities(directory));
        }
        finally { Directory.Delete(directory,true); }
    }

    [Fact]
    public async Task Revocation_before_start_creates_no_capability_and_never_connects()
    {
        if(OperatingSystem.IsWindows()) return;
        var directory=DirectoryPath();var connected=false;
        try
        {
            await using(var broker=new ExternalTransportBroker(directory,IPAddress.Parse("8.8.8.8"),443,new Authority { Active=false },
                DateTimeOffset.UtcNow.AddSeconds(20),TimeProvider.System,Ct,(_,_,_)=> { connected=true;throw new InvalidOperationException(); }))
            {
                Assert.Equal("scope_inactive",(await Assert.ThrowsAsync<ExternalValidationException>(()=>broker.StartAsync(Ct))).Code);
                Assert.False(connected);Assert.Empty(Capabilities(directory));
            }
            Assert.Empty(Leftovers(directory));
        }
        finally { Directory.Delete(directory,true); }
    }

    [Fact]
    public async Task Every_connection_is_reserved_before_the_fixed_endpoint_effect_and_socket_is_removed()
    {
        if(OperatingSystem.IsWindows()) return;
        var directory=DirectoryPath();var authority=new Authority();var connected=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        string? path=null;
        try
        {
            await using(var broker=new ExternalTransportBroker(directory,IPAddress.Parse("8.8.8.8"),443,authority,
                DateTimeOffset.UtcNow.AddSeconds(20),TimeProvider.System,Ct,(address,port,_)=>
                {
                    Assert.Equal("8.8.8.8",address.ToString());Assert.Equal(443,port);Assert.Equal(1,authority.Connections);
                    connected.TrySetResult();throw new SocketException((int)SocketError.ConnectionRefused);
                }))
            {
                await broker.StartAsync(Ct);path=broker.SocketPath;
                using var client=new Socket(AddressFamily.Unix,SocketType.Stream,ProtocolType.Unspecified);
                await client.ConnectAsync(new UnixDomainSocketEndPoint(path),Ct);
                await connected.Task.WaitAsync(TimeSpan.FromSeconds(3),Ct);
                Assert.Equal(1,broker.Attempts);Assert.Null(broker.Failure);
            }
            Assert.NotNull(path);Assert.False(File.Exists(path));Assert.Empty(Leftovers(directory));
        }
        finally { Directory.Delete(directory,true); }
    }

    [Fact]
    public async Task Revoked_authority_stops_a_queued_connection_before_connect_and_preserves_the_reason()
    {
        if(OperatingSystem.IsWindows()) return;
        var directory=DirectoryPath();var authority=new Authority();var connected=false;
        try
        {
            await using var broker=new ExternalTransportBroker(directory,IPAddress.Parse("8.8.8.8"),443,authority,
                DateTimeOffset.UtcNow.AddSeconds(20),TimeProvider.System,Ct,(_,_,_)=> { connected=true;throw new InvalidOperationException(); });
            await broker.StartAsync(Ct);authority.Active=false;
            using var client=new Socket(AddressFamily.Unix,SocketType.Stream,ProtocolType.Unspecified);
            await client.ConnectAsync(new UnixDomainSocketEndPoint(broker.SocketPath),Ct);
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(Ct);timeout.CancelAfter(TimeSpan.FromSeconds(3));
            while(broker.Failure is null) await Task.Delay(10,timeout.Token);
            Assert.False(connected);Assert.Equal("scope_inactive",Assert.IsType<ExternalValidationException>(broker.Failure).Code);
        }
        finally { Directory.Delete(directory,true); }
    }

    [Fact]
    public void Group_writable_or_symlink_directories_cannot_publish_a_capability()
    {
        if(OperatingSystem.IsWindows()) return;
        var directory=DirectoryPath();var link=directory+"-link";
        try
        {
            File.SetUnixFileMode(directory,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute|UnixFileMode.GroupWrite);
            Assert.Throws<ExternalValidationException>(()=>ExternalTransportBroker.RequireDirectory(directory));
            File.SetUnixFileMode(directory,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
            Directory.CreateSymbolicLink(link,directory);
            Assert.Throws<ExternalValidationException>(()=>ExternalTransportBroker.RequireDirectory(link));
        }
        finally { if(Directory.Exists(link)) Directory.Delete(link);Directory.Delete(directory); }
    }
}
