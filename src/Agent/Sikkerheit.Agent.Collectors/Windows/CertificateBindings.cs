using Microsoft.Win32;
using System.Runtime.Versioning;
using System.Security;

namespace Sikkerheit.Agent.Collectors.Windows;

/// <summary>Only explicit local bindings. Thumbprints are matched in memory and never leave the device.</summary>
[SupportedOSPlatform("windows")]
internal static class CertificateBindings
{
    internal static HashSet<string> Read()
    {
        var bindings = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Include(object? hash)
        {
            if (hash is byte[] { Length: 20 } value) bindings.Add(Convert.ToHexString(value));
            else if (hash is string { Length: 40 } hex && hex.All(char.IsAsciiHexDigit)) bindings.Add(hex);
        }
        using var local = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        foreach (var path in new[] { @"SYSTEM\CurrentControlSet\Services\HTTP\Parameters\SslBindingInfo",
                                     @"SYSTEM\CurrentControlSet\Services\HTTP\Parameters\SslSniBindingInfo" })
        {
            try
            {
                using var parent = local.OpenSubKey(path);
                if (parent is null) continue;
                foreach (var child in parent.GetSubKeyNames().Take(1024))
                {
                    using var item = parent.OpenSubKey(child);
                    Include(item?.GetValue("SslCertHash", null, RegistryValueOptions.DoNotExpandEnvironmentNames));
                }
            }
            catch (Exception e) when (e is SecurityException or UnauthorizedAccessException or IOException) { }
        }
        try
        {
            using var remote = local.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp");
            Include(remote?.GetValue("SSLCertificateSHA1Hash", null, RegistryValueOptions.DoNotExpandEnvironmentNames));
        }
        catch (Exception e) when (e is SecurityException or UnauthorizedAccessException or IOException) { }
        return bindings;
    }
}
