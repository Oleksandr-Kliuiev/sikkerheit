using System.ComponentModel;
using System.Runtime.Versioning;
using Microsoft.Extensions.Logging;
using Sikkerheit.Agent.Status;

namespace Sikkerheit.Agent.Windows;

[SupportedOSPlatform("windows")]
public sealed class WindowsStatusPublisher(ILogger<WindowsStatusPublisher> log) : ILocalStatusPublisher
{
    private bool _failed;
    public void Publish(LocalAgentStatus status)
    {
        try { WindowsStatusFile.Publish(status); _failed = false; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception or System.Security.SecurityException or System.Text.Json.JsonException)
        {
            // A missing/untrusted public status surface must never stop security collection or flood the log.
            if (!_failed) log.LogWarning("Public local status unavailable: {Type}", ex.GetType().Name);
            _failed = true;
        }
    }
}
