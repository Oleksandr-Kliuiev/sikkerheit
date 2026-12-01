using System.Text.Json;
using System.Runtime.InteropServices;
using Sikkerheit.Agent.Status;

if (!OperatingSystem.IsLinux() || PosixStatusFile.EffectiveUid != 0 || !string.Equals(Environment.GetEnvironmentVariable("SIKKERHEIT_OWN_CONTAINER_PROBE"), "1", StringComparison.Ordinal)) return 5;
try
{
var directory = PosixStatusFile.DirectoryPath;
if (Directory.Exists(directory) || File.Exists(directory)) return 80;
var passed = new List<string>();
void Check(bool success, string name) { if (!success) throw new InvalidOperationException(name); passed.Add(name); }
var now = DateTimeOffset.UtcNow;
var status = new LocalAgentStatus(1, now, Environment.ProcessId, "0.3.3", "active", "available", true, false, now, now, 1);
Check(PosixStatusFile.Read() is null, "missing is unknown");
PosixStatusFile.Publish(status);
Check(PosixStatusFile.Read() == status, "root publication roundtrip");
var file = Path.Combine(directory, "status.json");
Check(File.GetUnixFileMode(directory) == (UnixFileMode)0x1ed && File.GetUnixFileMode(file) == (UnixFileMode)0x1a4, "dedicated public permissions");
File.SetUnixFileMode(file, (UnixFileMode)0x1b6);
Check(PosixStatusFile.Read() is null, "writable file refused"); File.SetUnixFileMode(file, (UnixFileMode)0x1a4);
File.SetUnixFileMode(directory, (UnixFileMode)0x1ff);
Check(PosixStatusFile.Read() is null, "writable directory refused"); File.SetUnixFileMode(directory, (UnixFileMode)0x1ed);
var target = "/run/own-status-target"; File.WriteAllText(target, "preserve"); File.Delete(file); File.CreateSymbolicLink(file, target);
Check(PosixStatusFile.Read() is null, "symlink refused"); PosixStatusFile.Publish(status);
Check(File.ReadAllText(target) == "preserve" && PosixStatusFile.Read() == status, "atomic replace does not follow link");
var alias = Path.Combine(directory, "alias");
Check(Native.link(file, alias) == 0, "hard-link fixture"); Check(PosixStatusFile.Read() is null, "hard link refused"); File.Delete(alias);
Check(Native.chown(file, 1000, uint.MaxValue) == 0, "foreign-owner fixture"); Check(PosixStatusFile.Read() is null, "foreign owner refused");
Check(Native.chown(file, 0, uint.MaxValue) == 0, "owner restored");
File.Delete(file); Check(Native.mkfifo(file, 0x1a4) == 0, "FIFO fixture"); Check(PosixStatusFile.Read() is null, "FIFO refused without blocking"); File.Delete(file);
PosixStatusFile.Publish(status);
File.WriteAllText(file, "{}"); Check(PosixStatusFile.Read() is null, "invalid schema refused");
File.WriteAllBytes(file, new byte[4097]); Check(PosixStatusFile.Read() is null, "oversize refused");
PosixStatusFile.Publish(status);
var readers = Task.Run(() => { for (var i = 0; i < 100; i++) { var read = PosixStatusFile.Read(); if (read is not null && read != status) throw new InvalidDataException("partial concurrent read"); } });
for (var i = 0; i < 100; i++) PosixStatusFile.Publish(status);
readers.GetAwaiter().GetResult(); Check(PosixStatusFile.Read() == status, "concurrent readers see complete or unknown");
Directory.Move(directory, directory + "-own"); Directory.CreateSymbolicLink(directory, directory + "-own");
Check(PosixStatusFile.Read() is null, "linked directory refused");
Directory.Delete(directory); Directory.Delete(directory + "-own", true); File.Delete(target);
Console.WriteLine(JsonSerializer.Serialize(new { passed, count = passed.Count }));
return 0;
}
catch (Exception error) { Console.Error.WriteLine(error.GetType().Name + ": " + error.Message); return 1; }

internal static class Native
{
    [DllImport("libc", SetLastError = true)] internal static extern int link(string source, string destination);
    [DllImport("libc", SetLastError = true)] internal static extern int chown(string path, uint uid, uint gid);
    [DllImport("libc", SetLastError = true)] internal static extern int mkfifo(string path, uint mode);
}
