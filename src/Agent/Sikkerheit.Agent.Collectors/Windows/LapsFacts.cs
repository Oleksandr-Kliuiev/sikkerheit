using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json.Nodes;
using System.Xml;
using System.Xml.Linq;
using Microsoft.Win32;

namespace Sikkerheit.Agent.Collectors.Windows;

[SupportedOSPlatform("windows")]
internal static class LapsFacts
{
    public static JsonObject Read()
    {
        using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        foreach (var (source, path) in new[]
        {
            ("csp", @"SOFTWARE\Microsoft\Policies\LAPS"),
            ("gpo", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS"),
            ("local", @"SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config"),
            ("legacy", @"SOFTWARE\Policies\Microsoft Services\AdmPwd"),
        })
        {
            using var key = root.OpenSubKey(path);
            if (key is null || key.ValueCount == 0) continue;
            var legacy = source == "legacy";
            var directory = legacy ? null : key.GetValue("BackupDirectory", 0) as int?;
            var age = key.GetValue("PasswordAgeDays", 30) as int?;
            var last = !legacy && directory is 1 or 2 ? LastBackup() : (At: (string?)null, EventId: (int?)null);
            return new JsonObject { ["policySource"] = source, ["backupDirectory"] = directory,
                ["passwordAgeDays"] = age, ["lastBackupAt"] = last.At, ["backupEventId"] = last.EventId };
        }
        return new JsonObject { ["policySource"] = "none", ["backupDirectory"] = 0,
            ["passwordAgeDays"] = null, ["lastBackupAt"] = null, ["backupEventId"] = null };
    }

    private static (string? At, int? EventId) LastBackup()
    {
        const string channel = "Microsoft-Windows-LAPS/Operational";
        var query = EvtQuery(IntPtr.Zero, channel, "*[System[(EventID=10018 or EventID=10029)]]", 1 | 0x200);
        if (query == IntPtr.Zero) Throw();
        var events = new IntPtr[1];
        try
        {
            if (!EvtNext(query, 1, events, 1000, 0, out var returned))
            {
                if (Marshal.GetLastWin32Error() == 259) return (null, null);
                Throw();
            }
            if (returned != 1) return (null, null);
            EvtRender(IntPtr.Zero, events[0], 1, 0, null, out var size, out _);
            if (Marshal.GetLastWin32Error() != 122 || size > 65536 || size < 2) Throw();
            var buffer = new StringBuilder(size / 2);
            if (!EvtRender(IntPtr.Zero, events[0], 1, size, buffer, out _, out _)) Throw();
            using var reader = XmlReader.Create(new StringReader(buffer.ToString()), new XmlReaderSettings
                { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 65536 });
            var xml = XDocument.Load(reader);
            XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
            var system = xml.Root?.Element(ns + "System");
            if (system?.Element(ns + "Provider")?.Attribute("Name")?.Value != "Microsoft-Windows-LAPS") return (null, null);
            var eventId = int.Parse(system.Element(ns + "EventID")!.Value, CultureInfo.InvariantCulture);
            if (eventId is not (10018 or 10029)) return (null, null);
            var at = DateTimeOffset.Parse(system.Element(ns + "TimeCreated")!.Attribute("SystemTime")!.Value,
                CultureInfo.InvariantCulture);
            return (at.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture), eventId);
        }
        finally
        {
            if (events[0] != IntPtr.Zero) EvtClose(events[0]);
            EvtClose(query);
        }
    }

    private static void Throw()
    {
        var error = Marshal.GetLastWin32Error();
        throw new CollectorException(error == 5 ? ReasonCodes.PermissionDenied : ReasonCodes.Unsupported,
            new Win32Exception(error).Message);
    }

    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr EvtQuery(IntPtr session, string path, string query, int flags);
    [DllImport("wevtapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EvtNext(IntPtr result, int count, [Out] IntPtr[] events, int timeout, int flags, out int returned);
    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EvtRender(IntPtr context, IntPtr fragment, int flags, int size, StringBuilder? buffer,
        out int used, out int count);
    [DllImport("wevtapi.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EvtClose(IntPtr handle);
}
