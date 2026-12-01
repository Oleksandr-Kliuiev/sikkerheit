using System.Net.Sockets;
using System.Text.Json;
using Sikkerheit.Host.ExternalChecks;

namespace Sikkerheit.TransportHostQualification;

internal static class OwnershipTests
{
    internal static async Task RunAsync(string directory,string output,CancellationToken ct)
    {
        if(!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        using(var first=new ExternalTransportOwner(directory,ct))
        using(var listener=new Socket(AddressFamily.Unix,SocketType.Stream,ProtocolType.Unspecified))
        {
            first.Bind(listener);
            using(var second=new ExternalTransportOwner(directory,ct)) ExternalTransportOwner.Recover(directory);
            Api.Require(File.Exists(first.Endpoint),"active_capability_was_removed");
        }
        await Task.WhenAll(Enumerable.Range(0,8).Select(_=>Task.Run(async ()=>
        {
            for(var i=0;i<10;i++)
            {
                using var owner=new ExternalTransportOwner(directory,ct);
                using var listener=new Socket(AddressFamily.Unix,SocketType.Stream,ProtocolType.Unspecified);
                owner.Bind(listener);await Task.Delay(1,ct);
                Api.Require(File.Exists(owner.Endpoint),"concurrent_active_capability_removed");
            }
        },ct)));
        Api.Require(!Directory.EnumerateFiles(directory).Any(p=>Path.GetFileName(p)!=".gate"),"concurrent_resource_remaining");
        var ownerToReplace=new ExternalTransportOwner(directory,ct);
        using(var initial=new Socket(AddressFamily.Unix,SocketType.Stream,ProtocolType.Unspecified)) ownerToReplace.Bind(initial);
        var endpoint=ownerToReplace.Endpoint;var journal=Path.ChangeExtension(endpoint,".json");File.Delete(endpoint);
        using(var foreign=new Socket(AddressFamily.Unix,SocketType.Stream,ProtocolType.Unspecified))
        {
            foreign.Bind(new UnixDomainSocketEndPoint(endpoint));
            try { ownerToReplace.Dispose();throw new ProbeFailure("foreign_socket_removed"); }
            catch(ExternalValidationException error) when(error.Code=="invalid_transport_ownership") { }
            Api.Require(File.Exists(endpoint) && File.Exists(journal),"foreign_socket_or_journal_removed");
            try { ExternalTransportOwner.Recover(directory);throw new ProbeFailure("foreign_inode_recovered"); }
            catch(ExternalValidationException error) when(error.Code=="invalid_transport_ownership") { }
            Api.Require(File.Exists(endpoint),"foreign_socket_removed_during_recovery");
        }
        File.Delete(endpoint);File.Delete(journal);
        var malformed=Path.Combine(directory,Guid.NewGuid().ToString("N")+".json");
        File.WriteAllText(malformed,"{}");File.SetUnixFileMode(malformed,UnixFileMode.UserRead|UnixFileMode.UserWrite);
        try { ExternalTransportOwner.Recover(directory);throw new ProbeFailure("malformed_journal_accepted"); }
        catch(ExternalValidationException error) when(error.Code=="invalid_transport_ownership" || error.Code=="invalid_report") { }
        Api.Require(File.Exists(malformed),"malformed_journal_deleted");File.Delete(malformed);
        var staging=Path.Combine(directory,".j-"+Guid.NewGuid().ToString("N"));
        File.WriteAllBytes(staging,[]);File.SetUnixFileMode(staging,UnixFileMode.UserRead|UnixFileMode.UserWrite);
        ExternalTransportOwner.Recover(directory);Api.Require(!File.Exists(staging),"stale_stage_not_recovered");
        await File.WriteAllTextAsync(Path.Combine(output,"result.json"),JsonSerializer.Serialize(new
        { passed=true,cases=5,concurrentOwners=80,activeSocketPreserved=true,foreignInodePreserved=true,
            malformedJournalPreserved=true,prePublicationStageRecovered=true }),ct);
        Console.WriteLine("{\"passed\":true,\"ownerCases\":5,\"concurrentOwners\":80}");
    }
}
