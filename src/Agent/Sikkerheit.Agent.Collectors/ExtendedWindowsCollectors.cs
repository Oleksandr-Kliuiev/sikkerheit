using System.Text.Json.Nodes;

namespace Sikkerheit.Agent.Collectors;

public sealed record TpmState(bool Present, bool? Enabled, bool? Activated, string? SpecVersion);
public interface ITpmReader { TpmState Read(); }
public sealed record RdpSecurityState(bool RdpEnabled, bool? NlaRequired);
public interface IRdpSecurityReader { RdpSecurityState Read(); }
public interface ISmb1ServerReader { bool ReadEnabled(); }

/// <summary>TPM inventory only: does not prove attestation, BitLocker protector use or hardware-backed agent keys.</summary>
public sealed class TpmCollector(ITpmReader reader) : CollectorBase("WIN-012")
{
    public override CollectorOutcome Collect(CollectionContext context)
    {
        var state = reader.Read();
        var version = state.SpecVersion?.Split(',')[0].Trim();
        return CollectorOutcome.Collected(new JsonObject
        {
            ["present"] = state.Present,
            ["enabled"] = state.Present ? state.Enabled : null,
            ["activated"] = state.Present ? state.Activated : null,
            ["specVersion"] = !state.Present ? null : version is "1.2" or "2.0" ? version : "unknown",
        });
    }
}

/// <summary>Effective RDP configuration for the default RDP-Tcp listener; no port scans or connection attempts.</summary>
public sealed class RdpSecurityCollector(IRdpSecurityReader reader) : CollectorBase("WIN-013")
{
    public override CollectorOutcome Collect(CollectionContext context)
    {
        var state = reader.Read();
        return CollectorOutcome.Collected(new JsonObject
        {
            ["rdpEnabled"] = state.RdpEnabled,
            ["nlaRequired"] = state.RdpEnabled ? state.NlaRequired : null,
        });
    }
}

/// <summary>SMBv1 server setting only; the SMB client and negotiated sessions are outside this check.</summary>
public sealed class Smb1ServerCollector(ISmb1ServerReader reader) : CollectorBase("WIN-014")
{
    public override CollectorOutcome Collect(CollectionContext context) =>
        CollectorOutcome.Collected(new JsonObject { ["smb1ServerEnabled"] = reader.ReadEnabled() });
}
