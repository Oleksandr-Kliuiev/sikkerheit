using System.Runtime.Versioning;
using System.Text.Json.Nodes;
using Microsoft.Win32;

namespace Sikkerheit.Agent.Collectors.Windows;

/// <summary>Registry inventory only. Never uses Win32_Product (which can trigger MSI repairs) or loads user hives.</summary>
[SupportedOSPlatform("windows")]
internal static class SoftwareInventory
{
    private const string Uninstall = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    public static JsonObject Read()
    {
        var products = new List<JsonObject>();
        var complete = true;
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            Add(machine, Uninstall, "machine", view, products, ref complete);
            using var users = RegistryKey.OpenBaseKey(RegistryHive.Users, view);
            foreach (var sid in users.GetSubKeyNames().Where(s => s.StartsWith("S-1-5-21-", StringComparison.Ordinal)
                                                               || s.StartsWith("S-1-12-1-", StringComparison.Ordinal)))
            {
                if (sid.EndsWith("_Classes", StringComparison.Ordinal)) continue;
                Add(users, sid + "\\" + Uninstall, "loaded_user", view, products, ref complete);
            }
        }
        return SoftwareInventoryEvidence.Create(products, complete);
    }

    private static void Add(RegistryKey root, string path, string scope, RegistryView view,
        List<JsonObject> products, ref bool complete)
    {
        if (products.Count > 2000) { complete = false; return; }
        try
        {
            using var parent = root.OpenSubKey(path);
            if (parent is null) return;
            foreach (var child in parent.GetSubKeyNames())
            {
                using var key = parent.OpenSubKey(child);
                if (key is null) { complete = false; continue; }
                if (key.GetValue("DisplayName") is not string name || string.IsNullOrWhiteSpace(name)) continue;
                if (key.GetValue("SystemComponent") is 1) continue;
                var publisher = key.GetValue("Publisher") as string ?? "unknown";
                var version = key.GetValue("DisplayVersion") as string ?? "unknown";
                if (name.Length > 160 || publisher.Length > 160 || version.Length > 80)
                { complete = false; continue; }
                products.Add(new JsonObject { ["name"] = name, ["publisher"] = publisher, ["version"] = version,
                    // Uninstall registry view is registration storage, not proof of executable architecture.
                    // Even native x64 products may register in the 32-bit view (for example Edge).
                    ["architecture"] = "unknown", ["scope"] = scope });
                if (products.Count > 2000) { complete = false; return; }
            }
        }
        catch (Exception error) when (error is UnauthorizedAccessException or System.Security.SecurityException)
        {
            complete = false;
        }
    }
}
