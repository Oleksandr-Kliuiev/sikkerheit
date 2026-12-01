using System.Text.Json.Nodes;

namespace Sikkerheit.Agent.Collectors;

public sealed record RegistryProtectionSetting(bool Readable, bool Present, int? Value);

/// <summary>Closed mappings only. Missing provider access, an unexpected protection level or malformed DWORD remains unknown.</summary>
public static class CredentialProtectionEvidence
{
    public static JsonObject Create(RegistryProtectionSetting lsa, RegistryProtectionSetting wdigest,
        uint? processProtectionLevel, int windowsBuild)
    {
        var mode = !lsa.Readable ? "unknown" : !lsa.Present ? "not_configured" : lsa.Value switch
        { 0 => "disabled", 1 => "uefi_lock", 2 => "without_uefi_lock", _ => "unknown" };
        // Windows SDK WinBase.h: LSA_LIGHT=4; NONE=0xfffffffe. Other levels do not establish the expected LSA protection.
        bool? running = processProtectionLevel switch { 4 => true, 0xfffffffe => false, _ => null };
        bool? caching = !wdigest.Readable ? null : !wdigest.Present ? windowsBuild >= 9600 ? false : null
            : wdigest.Value switch { 0 => false, 1 => true, _ => null };
        return new JsonObject { ["scope"] = "machine", ["lsaProtectionMode"] = mode,
            ["lsaProtectionRunning"] = running, ["wdigestUseLogonCredential"] = caching };
    }
}
