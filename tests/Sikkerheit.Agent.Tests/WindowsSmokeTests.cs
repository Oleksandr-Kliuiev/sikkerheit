using System.Runtime.Versioning;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.Runtime;
using Sikkerheit.Agent.Collectors.Windows;
using Sikkerheit.Agent.Protocol;
using Sikkerheit.Agent.Runtime;
using Sikkerheit.Agent.Windows;

namespace Sikkerheit.Agent.Tests;

/// <summary>
/// Smoke tests of the Windows layer. They are skipped on macOS and Linux and run in the CI job on windows-latest. This is not SP-04:
/// there is no TPM, no domain and no third-party antivirus there (docs/dev/agent-windows-verification.md).
/// </summary>
public sealed class WindowsSmokeTests
{
    public static bool IsWindows => OperatingSystem.IsWindows();

    [Fact(SkipUnless = nameof(IsWindows), Skip = "Windows only")]
    [SupportedOSPlatform("windows")]
    public void Dpapi_protects_and_restores_a_secret_and_the_protected_form_does_not_contain_it()
    {
        var protector = new DpapiSecretProtector();
        var secret = Encoding.UTF8.GetBytes("sikk_" + new string('A', 43));

        var blob = protector.Protect(secret);

        Assert.DoesNotContain("sikk_", Encoding.Latin1.GetString(blob));
        Assert.Equal(secret, protector.Unprotect(blob));
    }

    [Fact(SkipUnless = nameof(IsWindows), Skip = "Windows only")]
    [SupportedOSPlatform("windows")]
    public void Cng_key_is_created_non_exportable_signs_in_p1363_and_is_found_again()
    {
        var name = "Sikkerheit.Agent.Lab." + Guid.NewGuid().ToString("N");
        var store = new CngDeviceKeyStore(name);
        try
        {
            using var created = store.Create();
            var data = Encoding.UTF8.GetBytes("sikkerheit");
            var signature = created.Sign(data);

            Assert.Equal(64, signature.Length);
            Assert.Contains(created.KeyProtection, new[] { "tpm", "software" });
            using (var verifier = ECDsa.Create(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = Base64Url.Decode(created.PublicKey.X), Y = Base64Url.Decode(created.PublicKey.Y) },
            }))
            {
                Assert.True(verifier.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
            }
            using var reopened = store.Open();
            // A software key is restricted to SYSTEM: a test run as an administrator (CI runners without a TPM) must not
            // be able to open it again. The agent runs as LocalSystem, where the key is found (lab: LocalSystem runs).
            using var identity = WindowsIdentity.GetCurrent();
            if (created.KeyProtection == "software" && !identity.IsSystem)
            {
                Assert.Null(reopened);
                return;
            }
            if (created.KeyProtection == "software")
            {
                // Check the actual test key separately from the caller check in Open().
                using var native = CngKey.Open(name, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.MachineKey);
                var bytes = native.GetProperty("Security Descr", (CngPropertyOptions)4).GetValue();
                Assert.NotNull(bytes);
                var descriptor = new RawSecurityDescriptor(bytes, 0);
                Assert.True(descriptor.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected));
                var permissions = descriptor.DiscretionaryAcl;
                Assert.NotNull(permissions);
                Assert.Equal(1, permissions.Count);
                var allowed = Assert.IsType<CommonAce>(permissions[0]);
                Assert.Equal(AceQualifier.AccessAllowed, allowed.AceQualifier);
                Assert.True(allowed.SecurityIdentifier.IsWellKnown(WellKnownSidType.LocalSystemSid));
            }
            Assert.NotNull(reopened);
            Assert.Equal(created.PublicKey, reopened!.PublicKey);
        }
        finally
        {
            store.Delete();
        }
        Assert.Null(store.Open());
    }

    [Fact(SkipUnless = nameof(IsWindows), Skip = "Windows only")]
    [SupportedOSPlatform("windows")]
    public async Task Collectors_of_the_machine_return_a_fact_or_a_reason_of_the_contract_and_never_throw()
    {
        var readers = WindowsReaderFactory.Create();
        var volume = readers.OsVolume.Resolve();
        Assert.NotNull(volume);
        Assert.Matches(@"^\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\$", volume!.VolumeId);

        var items = await new CollectorRunner().RunAsync(
            CollectorSet.Create(readers, WindowsEventFacts.Read), new CollectionContext(DateTimeOffset.UtcNow, volume, CancellationToken.None), CollectorLimits.Default);

        Assert.Equal(StubCollectors.CheckIds.Length, items.Count);
        foreach (var item in items)
        {
            Assert.True(item.Outcome.IsCollected || item.Outcome.ReasonCode is "permission_denied" or "unsupported" or "collector_timeout" or "temporary_error",
                $"{item.Collector.CheckId}: {item.Outcome.ReasonCode}");
        }
        // The inventory and the disk are there on any Windows.
        Assert.True(items.Single(i => i.Collector.CheckId == "WIN-011").Outcome.IsCollected);
        Assert.True(items.Single(i => i.Collector.CheckId == "WIN-001").Outcome.IsCollected);
    }

    [Fact(SkipUnless = nameof(IsWindows), Skip = "Windows only")]
    [SupportedOSPlatform("windows")]
    public void Machine_identity_gives_a_stable_fingerprint()
    {
        var reader = WindowsReaderFactory.Create().MachineIdentity;
        var installation = Guid.NewGuid();

        var first = MachineFingerprint.Compute(installation, reader.Read().ProductUuid, reader.Read().MachineGuid);
        var second = MachineFingerprint.Compute(installation, reader.Read().ProductUuid, reader.Read().MachineGuid);

        Assert.Equal(first, second);
        Assert.Matches("^[0-9a-f]{64}$", first);
    }

    [Fact(SkipUnless = nameof(IsWindows), Skip = "Windows only")]
    [SupportedOSPlatform("windows")]
    public void Windows_tests_execute_as_a_native_supported_process()
    {
        Assert.True(AgentPlatform.IsSupported(RuntimeInformation.OSArchitecture,
            RuntimeInformation.ProcessArchitecture, Environment.OSVersion.Version.Build),
            $"OS={RuntimeInformation.OSArchitecture}; process={RuntimeInformation.ProcessArchitecture}; build={Environment.OSVersion.Version.Build}");
        var inventory = WindowsReaderFactory.Create().OsInventory.Read();
        Assert.Equal(RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "arm64" : "x64", inventory.Architecture);
        // Both supported ABIs use 64-bit pointers; LSA must retain native padding on ARM64 too.
        Assert.Equal(48, Marshal.SizeOf<Native.LsaObjectAttributes>());
        Assert.Equal(16, Marshal.SizeOf<Native.LsaUnicodeString>());
        Assert.Equal(72, Marshal.SizeOf<Native.PolicyDnsDomainInfo>());
        Assert.Equal(64, Marshal.OffsetOf<Native.PolicyDnsDomainInfo>(nameof(Native.PolicyDnsDomainInfo.Sid)).ToInt32());
    }
}
