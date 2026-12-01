using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

/// <summary>Linux inode-bound broker journal. A new Host reaps only stale sockets after taking their private lock.</summary>
internal sealed class ExternalTransportOwner : IDisposable
{
    private readonly string root;
    private readonly string id;
    private readonly FileStream journal;
    private readonly string temporary;
    internal string Endpoint=>Path.Combine(root,id+".sock");
    private string Journal=>Path.Combine(root,id+".json");
    private bool recorded;
    [DllImport("libc",SetLastError=true)] private static extern uint geteuid();
    [DllImport("libc",SetLastError=true)] private static extern int flock(int fd,int operation);
    [DllImport("libc",SetLastError=true)] private static extern int statx(int dirfd,[MarshalAs(UnmanagedType.LPUTF8Str)] string path,int flags,uint mask,IntPtr buffer);
    [DllImport("libc",SetLastError=true)] private static extern int open([MarshalAs(UnmanagedType.LPUTF8Str)] string path,int flags);
    [DllImport("libc",EntryPoint="open",SetLastError=true)] private static extern int open_file([MarshalAs(UnmanagedType.LPUTF8Str)] string path,int flags,uint mode);
    [DllImport("libc",SetLastError=true)] private static extern int fsync(int fd);
    [DllImport("libc",SetLastError=true)] private static extern int close(int fd);
    private sealed record Identity(ulong Inode,uint DeviceMajor,uint DeviceMinor,uint Uid);
    private sealed record Record(string SchemaVersion,string Id,Identity Socket);

    internal ExternalTransportOwner(string directory,CancellationToken ct=default)
    {
        if(!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        ExternalTransportBroker.RequireDirectory(directory);root=directory;
        ReadIdentity(directory,0x4000);
        using var gate=Gate(directory,ct);
        RecoverCore(directory);id=Guid.NewGuid().ToString("N");temporary=Path.Combine(root,".sk-"+id);
        var staging=Path.Combine(root,".j-"+id);
        journal=OpenFile(staging,create:true,exclusive:true);
        if(flock(journal.SafeFileHandle.DangerousGetHandle().ToInt32(),2|4)!=0) { journal.Dispose();throw Invalid(); }
        File.Move(staging,Journal);FlushDirectory(root);
    }

    internal void Bind(System.Net.Sockets.Socket listener)
    {
        if(recorded || Present(Endpoint) || Present(temporary)) throw Invalid();
        listener.Bind(new System.Net.Sockets.UnixDomainSocketEndPoint(temporary));
        var identity=ReadIdentity(temporary,0xc000);
        var bytes=JsonSerializer.SerializeToUtf8Bytes(new Record("sikkerheit-host-transport-owner-v1",id,identity),ApiJson.Options);
        journal.Write(bytes);journal.Flush(true);recorded=true;
        File.Move(temporary,Endpoint);
        FlushDirectory(root);
    }

    internal static void Recover(string directory)
    {
        if(!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        ExternalTransportBroker.RequireDirectory(directory);
        ReadIdentity(directory,0x4000);
        using var gate=Gate(directory,CancellationToken.None);
        RecoverCore(directory);
    }

    private static void RecoverCore(string directory)
    {
        foreach(var name in Directory.EnumerateFiles(directory,".j-*").Order(StringComparer.Ordinal))
        {
            try
            {
            var id=Path.GetFileName(name)[3..];
            if(id.Length!=32 || id.Any(c=>c is not (>= 'a' and <= 'f') and not (>= '0' and <= '9'))) throw Invalid();
            ReadIdentity(name,0x8000);PrivateMaterial.CheckFile(name);
            using var staging=OpenFile(name);
            if(!TakeLock(staging)) continue;
            if(staging.Length!=0 || Present(Path.Combine(directory,id+".json")) || Present(Path.Combine(directory,id+".sock"))
                || Present(Path.Combine(directory,".sk-"+id))) throw Invalid();
            File.Delete(name);FlushDirectory(directory);
            }
            catch(FileNotFoundException) { }
            catch(InvalidOperationException) when(!Present(name)) { }
        }
        foreach(var name in Directory.EnumerateFiles(directory,"*.json").Order(StringComparer.Ordinal))
        {
            try
            {
            var id=Path.GetFileNameWithoutExtension(name);
            if(id.Length!=32 || id.Any(c=>c is not (>= 'a' and <= 'f') and not (>= '0' and <= '9')) || new FileInfo(name).LinkTarget is not null)
                throw Invalid();
            PrivateMaterial.CheckFile(name);
            ReadIdentity(name,0x8000);
            using var file=OpenFile(name);
            if(!TakeLock(file)) continue;
            var path=Path.Combine(directory,id+".sock");var temporary=Path.Combine(directory,".sk-"+id);
            if(file.Length==0)
            {
                if(Present(path) || Present(temporary)) throw Invalid();
            }
            else
            {
                if(file.Length>1024) throw Invalid();
                var bytes=new byte[(int)file.Length];file.ReadExactly(bytes);
                Record record;
                try
                {
                    using var doc=JsonDocument.Parse(bytes);
                    ExternalFacts.Closed(doc.RootElement,"schemaVersion","id","socket");
                    ExternalFacts.Closed(doc.RootElement.GetProperty("socket"),"inode","deviceMajor","deviceMinor","uid");
                    record=JsonSerializer.Deserialize<Record>(bytes,ApiJson.Options)!;
                }
                catch(Exception error) when(error is JsonException or InvalidOperationException or KeyNotFoundException) { throw Invalid(); }
                if(record.SchemaVersion!="sikkerheit-host-transport-owner-v1" || record.Id!=id || record.Socket.Uid!=geteuid()) throw Invalid();
                // Validate every possible path before deleting either one.
                foreach(var socket in new[] { path,temporary })
                    if(Present(socket) && ReadIdentity(socket,0xc000)!=record.Socket) throw Invalid();
                foreach(var socket in new[] { path,temporary })
                    if(Present(socket)) { if(ReadIdentity(socket,0xc000)!=record.Socket) throw Invalid();File.Delete(socket); }
            }
            File.Delete(name);
            FlushDirectory(directory);
            }
            catch(FileNotFoundException) { }
            catch(InvalidOperationException) when(!Present(name)) { }
        }
    }

    private static bool Present(string path)=>File.Exists(path) || Directory.Exists(path) || new FileInfo(path).LinkTarget is not null;

    private static bool TakeLock(FileStream file)
    {
        if(flock(file.SafeFileHandle.DangerousGetHandle().ToInt32(),2|4)==0) return true;
        if(Marshal.GetLastPInvokeError()==11) return false;
        throw Invalid();
    }

    private static Identity ReadIdentity(string path,int kind)
    {
        var buffer=Marshal.AllocHGlobal(256);
        try
        {
            if(statx(-100,path,0x100,0x10b,buffer)!=0)
            {
                if(Marshal.GetLastPInvokeError()==2) throw new FileNotFoundException();
                throw Invalid();
            }
            if((Marshal.ReadInt16(buffer,28)&0xf000)!=kind || unchecked((uint)Marshal.ReadInt32(buffer,20))!=geteuid()) throw Invalid();
            return new(unchecked((ulong)Marshal.ReadInt64(buffer,32)),unchecked((uint)Marshal.ReadInt32(buffer,136)),
                unchecked((uint)Marshal.ReadInt32(buffer,140)),unchecked((uint)Marshal.ReadInt32(buffer,20)));
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    public void Dispose()
    {
        try
        {
            using var gate=Gate(root,CancellationToken.None);
            if(recorded)
            {
                journal.Position=0;var bytes=new byte[(int)journal.Length];journal.ReadExactly(bytes);
                var record=JsonSerializer.Deserialize<Record>(bytes,ApiJson.Options)!;
                foreach(var path in new[] { Endpoint,temporary })
                    if(Present(path) && ReadIdentity(path,0xc000)!=record.Socket) throw Invalid();
                foreach(var path in new[] { Endpoint,temporary }) if(Present(path)) File.Delete(path);
            }
            else if(Present(Endpoint) || Present(temporary)) throw Invalid();
            File.Delete(Journal);
            FlushDirectory(root);
        }
        finally { journal.Dispose(); }
    }

    private static FileStream Gate(string directory,CancellationToken ct)
    {
        if(!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        var path=Path.Combine(directory,".gate");
        if(new FileInfo(path).LinkTarget is not null) throw Invalid();
        var file=OpenFile(path,create:true);
        try
        {
            ReadIdentity(path,0x8000);
            if(file.Length!=0 || File.GetUnixFileMode(path)!=(UnixFileMode.UserRead|UnixFileMode.UserWrite)) throw Invalid();
            var until=System.Diagnostics.Stopwatch.GetTimestamp()+3*System.Diagnostics.Stopwatch.Frequency;
            while(!TakeLock(file))
            {
                ct.ThrowIfCancellationRequested();
                if(System.Diagnostics.Stopwatch.GetTimestamp()>=until) throw Invalid();
                Thread.Sleep(10);
            }
            return file;
        }
        catch { file.Dispose();throw; }
    }

    private static FileStream OpenFile(string path,bool create=false,bool exclusive=false)
    {
        // Opening native descriptors avoids FileStream's implicit shared flock fighting our explicit owner locks.
        // O_NOFOLLOW|O_CLOEXEC, creation0600: no symlink traversal or window of permissive mode.
        var fd=open_file(path,2|0x20000|0x80000|(create ? 64 : 0)|(exclusive ? 128 : 0),0x180);
        if(fd<0)
        {
            if(Marshal.GetLastPInvokeError()==2) throw new FileNotFoundException();
            throw Invalid();
        }
        return new FileStream(new SafeFileHandle((IntPtr)fd,true),FileAccess.ReadWrite);
    }

    private static void FlushDirectory(string directory)
    {
        var fd=open(directory,0x10000);
        if(fd<0) throw Invalid();
        try { if(fsync(fd)!=0) throw Invalid(); }
        finally { close(fd); }
    }

    private static ExternalValidationException Invalid()=>new("invalid_transport_ownership");
}
