using System.Management;
using System.Runtime.Versioning;

namespace Sikkerheit.Agent.Collectors.Windows;

/// <summary>Allowlisted read-only WMI queries. Missing providers are never evidence of a secure configuration.</summary>
[SupportedOSPlatform("windows")]
internal sealed class TpmReader : ITpmReader
{
    public TpmState Read()
    {
        var rows = Wmi.Select(@"root\CIMV2\Security\MicrosoftTpm",
            "SELECT IsEnabled_InitialValue, IsActivated_InitialValue, SpecVersion FROM Win32_Tpm",
            row => new TpmState(true, row["IsEnabled_InitialValue"] as bool?,
                row["IsActivated_InitialValue"] as bool?, row["SpecVersion"] as string), requireProvider: true);
        return rows.Count switch
        {
            0 => new TpmState(false, null, null, null),
            1 => rows[0],
            _ => throw new CollectorException(ReasonCodes.Unsupported, "Ambiguous TPM instances"),
        };
    }
}

[SupportedOSPlatform("windows")]
internal sealed class RdpSecurityReader : IRdpSecurityReader
{
    private const string Scope = @"root\CIMV2\TerminalServices";

    public RdpSecurityState Read()
    {
        var enabled = Wmi.Select(Scope, "SELECT AllowTSConnections FROM Win32_TerminalServiceSetting",
            row => Flag(row, "AllowTSConnections"), requireProvider: true, packetPrivacy: true);
        if (enabled.Count != 1 || enabled[0] is not { } allowed)
            throw new CollectorException(ReasonCodes.Unsupported, "RDP configuration is unavailable");
        if (!allowed) return new RdpSecurityState(false, null);
        var nla = Wmi.Select(Scope,
            "SELECT UserAuthenticationRequired FROM Win32_TSGeneralSetting WHERE TerminalName = 'RDP-Tcp'",
            row => Flag(row, "UserAuthenticationRequired"), requireProvider: true, packetPrivacy: true);
        return new RdpSecurityState(true, nla.Count == 1 ? nla[0] : null);
    }

    private static bool? Flag(ManagementObject row, string name) => row[name] switch
    {
        uint value when value == 0 => false,
        uint value when value == 1 => true,
        _ => null,
    };
}

