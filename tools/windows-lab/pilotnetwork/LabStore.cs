using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Sikkerheit.PilotNetwork;

internal sealed record Accepted(string ScanId, long Sequence, string BodySha256, int Bytes, string CompletedAt, string AcceptedAt);
internal sealed record LabIdentity(string InstallationId, string DeviceId, string Fingerprint, string X, string Y,
    string RegistrationId, string EnrollmentBodySha256, string EnrolledAt, bool Approved);

/// <summary>Only owned lab files. Raw scan bodies, bearer tokens and signatures are never persisted.</summary>
internal sealed class LabStore : IDisposable
{
    internal const int MaximumAccepted = 1000;
    private readonly string _root;
    private readonly FileStream _lock;
    private readonly Dictionary<string, Accepted> _accepted = new(StringComparer.Ordinal);
    internal IReadOnlyCollection<Accepted> Accepted => _accepted.Values;
    internal LabIdentity? Identity { get; private set; }
    internal string Root => _root;

    internal LabStore(string root, bool resume)
    {
        _root = Path.GetFullPath(root);
        if (Directory.Exists(_root) != resume) throw new ArgumentException("Fresh or explicit resume scope required");
        var parent = Directory.GetParent(_root) ?? throw new ArgumentException("Parent required");
        for (var item = parent; item is not null; item = item.Parent)
            if (item.Exists && (item.Attributes & FileAttributes.ReparsePoint) != 0) throw new ArgumentException("Redirected parent");
        if (OperatingSystem.IsWindows()) AssertPrivateWindows(parent);
        if (!resume)
        {
            if (OperatingSystem.IsWindows())
            {
                var directory = Directory.CreateDirectory(_root);
                var acl = new DirectorySecurity(); acl.SetAccessRuleProtection(true, false);
                acl.SetOwner(new SecurityIdentifier("S-1-5-32-544"));
                foreach (var sid in new[] { "S-1-5-18", "S-1-5-32-544" })
                    acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), FileSystemRights.FullControl,
                        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                directory.SetAccessControl(acl);
            }
            else Directory.CreateDirectory(_root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        if ((new DirectoryInfo(_root).Attributes & FileAttributes.ReparsePoint) != 0) throw new ArgumentException("Redirected root");
        if (OperatingSystem.IsWindows()) AssertPrivateWindows(new DirectoryInfo(_root));
        else if ((File.GetUnixFileMode(_root) & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
            UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) != 0) throw new ArgumentException("Private directory required");
        _lock = new FileStream(Own("owner.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        try
        {
            var identity = Own("identity.private.json");
            if (File.Exists(identity)) Identity = JsonSerializer.Deserialize<LabIdentity>(Read(identity, 16384)) ?? throw new InvalidDataException();
            var ledger = Own("accepted.jsonl");
            if (File.Exists(ledger))
            {
                var bytes = Read(ledger, 2 * 1024 * 1024);
                if (bytes.Length > 0 && bytes[^1] != 10) throw new InvalidDataException("Uncommitted ledger tail requires review");
                foreach (var line in Encoding.UTF8.GetString(bytes).Split('\n', StringSplitOptions.RemoveEmptyEntries))
                {
                    if (line.Length > 4096) throw new InvalidDataException();
                    var row = JsonSerializer.Deserialize<Accepted>(line) ?? throw new InvalidDataException();
                    if (!Guid.TryParseExact(row.ScanId, "D", out _) || !Wire.Hex(row.BodySha256) || row.Sequence <= LastSequence ||
                        row.Bytes is < 1 or > Wire.MaxBody || _accepted.Count >= MaximumAccepted || !_accepted.TryAdd(row.ScanId, row)) throw new InvalidDataException("Ledger conflicts");
                    _ = Wire.Stamp(row.CompletedAt); _ = Wire.Stamp(row.AcceptedAt);
                }
                if (_accepted.Count > 0 && Identity is null) throw new InvalidDataException("Identity missing");
            }
        }
        catch { _lock.Dispose(); throw; }
    }
    internal long LastSequence => _accepted.Count == 0 ? 0 : _accepted.Values.Max(row => row.Sequence);
    internal string? LastCompleted => _accepted.Count == 0 ? null : _accepted.Values.MaxBy(row => row.Sequence)!.CompletedAt;
    internal Accepted? Find(string scanId) => _accepted.GetValueOrDefault(scanId);
    internal void BindIdentity(LabIdentity identity)
    {
        if (Identity is not null) throw new InvalidOperationException("Single fresh identity only");
        WriteNew("identity.private.json", JsonSerializer.SerializeToUtf8Bytes(identity));
        Identity = identity;
    }
    internal void ApproveIdentity()
    {
        if (Identity is null) throw new InvalidOperationException("Pending identity required");
        var updated = Identity with { Approved = true };
        WriteNew("identity-update.tmp", JsonSerializer.SerializeToUtf8Bytes(updated));
        File.Move(Own("identity-update.tmp"), Own("identity.private.json"), overwrite: true);
        Identity = updated;
    }
    internal void Commit(Accepted row)
    {
        if (Identity is null || _accepted.Count >= MaximumAccepted || row.Sequence <= LastSequence || Find(row.ScanId) is not null) throw new InvalidOperationException("Ledger bound/conflict");
        var line = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(row) + "\n");
        using (var file = new FileStream(Own("accepted.jsonl"), FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read))
        {
            if (file.Length + line.Length > 2 * 1024 * 1024) throw new IOException("Ledger quota");
            file.Seek(0, SeekOrigin.End); file.Write(line); file.Flush(flushToDisk: true);
        }
        _accepted.Add(row.ScanId, row); // Durable commit precedes memory/ACK/deliberate response loss.
    }
    internal void Journal(string name, object value)
    {
        var path = Own(name); var line = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(value) + "\n");
        using var file = new FileStream(path, FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read);
        if (line.Length > 4096 || file.Length + line.Length > 4 * 1024 * 1024) throw new IOException("Journal quota");
        file.Seek(0, SeekOrigin.End); file.Write(line); file.Flush(flushToDisk: true);
    }
    internal void WriteNew(string name, byte[] data)
    {
        using var file = new FileStream(Own(name), FileMode.CreateNew, FileAccess.Write, FileShare.Read);
        file.Write(data); file.Flush(flushToDisk: true);
    }
    internal byte[] ReadOwn(string name, int maximum) => Read(Own(name), maximum);
    internal bool Exists(string name) => File.Exists(Own(name));
    [SupportedOSPlatform("windows")]
    internal static void AssertPrivateWindows(FileSystemInfo item)
    {
        if ((item.Attributes & FileAttributes.ReparsePoint) != 0) throw new ArgumentException("Linked private input");
        FileSystemSecurity acl = item is DirectoryInfo directory ? directory.GetAccessControl() : ((FileInfo)item).GetAccessControl();
        var trusted = new[] { "S-1-5-18", "S-1-5-32-544" };
        if (acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !trusted.Contains(owner.Value)) throw new ArgumentException("Private System/Admin owner required");
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if (rule.AccessControlType == AccessControlType.Allow && !trusted.Contains(rule.IdentityReference.Value))
                throw new ArgumentException("Private System/Admin ACL required");
    }
    private string Own(string name)
    {
        if (name.Length > 80 || name.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '.' or '-')) || name is "." or "..") throw new ArgumentException("Owned filename");
        var path = Path.Combine(_root, name);
        if (File.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new ArgumentException("Linked lab file");
        return path;
    }
    private static byte[] Read(string path, int maximum)
    {
        if (new FileInfo(path).Length > maximum) throw new InvalidDataException("File bound");
        return File.ReadAllBytes(path);
    }
    public void Dispose() => _lock.Dispose();
}
