using System.Management;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Sikkerheit.Agent.Collectors.Windows;

internal sealed record SmbServerConfigurationResponse(object? ReturnValue, bool HasOutput, object? EnableSmb1Protocol);

/// <summary>Same read-only static getter as Get-SmbServerConfiguration; this provider need not enumerate instances.</summary>
internal sealed class Smb1ServerReader : ISmb1ServerReader
{
    private readonly Func<SmbServerConfigurationResponse> _read;

    internal Smb1ServerReader() : this(ReadNative) { }
    internal Smb1ServerReader(Func<SmbServerConfigurationResponse> read) => _read = read;

    public bool ReadEnabled()
    {
        var response = _read();
        if (response.ReturnValue is not uint code)
            throw new CollectorException(ReasonCodes.Unsupported, "SMB configuration getter returned no recognized status");
        if (code != 0)
            throw new CollectorException(code switch
            {
                5 or 0x80070005 or 0x80041003 => ReasonCodes.PermissionDenied,
                50 or 120 => ReasonCodes.Unsupported,
                1460 or 0x800705B4 => ReasonCodes.CollectorTimeout,
                _ => ReasonCodes.TemporaryError,
            }, "SMB configuration getter failed");
        return response.HasOutput && response.EnableSmb1Protocol is bool enabled ? enabled
            : throw new CollectorException(ReasonCodes.Unsupported, "SMBv1 server configuration is unavailable");
    }

    private static SmbServerConfigurationResponse ReadNative()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows SMB provider required");
        return ReadWindowsConfiguration();
    }

    [SupportedOSPlatform("windows")]
    private static SmbServerConfigurationResponse ReadWindowsConfiguration()
    {
        const string scope = @"root\Microsoft\Windows\SMB";
        try
        {
            var timeout = TimeSpan.FromSeconds(20);
            using var provider = new ManagementClass(new ManagementScope(scope, new ConnectionOptions
            {
                Authentication = AuthenticationLevel.PacketPrivacy, Timeout = timeout,
            }), new ManagementPath("MSFT_SmbServerConfiguration"), null);
            // Fixed getter, no input parameters. Never invoke SetConfiguration or enumerate a synthetic instance.
            using var result = provider.InvokeMethod("GetConfiguration", null, new InvokeMethodOptions { Timeout = timeout });
            if (result is null) return new(null, false, null);
            var code = result["ReturnValue"];
            if (code is not uint status || status != 0) return new(code, false, null);
            using var output = result["Output"] as ManagementBaseObject;
            return new(code, output is not null, output?["EnableSMB1Protocol"]);
        }
        catch (ManagementException error) when (Wmi.IsAbsent(error)
            || error.ErrorCode is ManagementStatus.InvalidMethod or ManagementStatus.MethodNotImplemented or ManagementStatus.NotSupported)
        {
            throw new CollectorException(ReasonCodes.Unsupported, "SMB configuration getter is unavailable", error);
        }
        catch (ManagementException error) when (error.ErrorCode == ManagementStatus.AccessDenied)
        {
            throw new CollectorException(ReasonCodes.PermissionDenied, "SMB configuration access denied", error);
        }
        catch (ManagementException error) when (error.ErrorCode == ManagementStatus.Timedout)
        {
            throw new CollectorException(ReasonCodes.CollectorTimeout, "SMB configuration getter timed out", error);
        }
        catch (COMException error) when (unchecked((uint)error.ErrorCode) is 0x80070005 or 0x80041003)
        {
            throw new CollectorException(ReasonCodes.PermissionDenied, "SMB configuration access denied", error);
        }
    }
}
