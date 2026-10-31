using System.ComponentModel;
using Microsoft.Extensions.Logging;
using Sikkerheit.Agent.Status;

namespace Sikkerheit.Agent.Runtime;

public sealed class PosixStatusPublisher(bool enabled, ILogger<PosixStatusPublisher> log) : ILocalStatusPublisher
{
    private bool _failed;
    public void Publish(LocalAgentStatus status)
    {
        if (!enabled) return;
        try { PosixStatusFile.Publish(status); _failed = false; }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or Win32Exception or
            System.Text.Json.JsonException or EntryPointNotFoundException or DllNotFoundException)
        {
            if (!_failed) log.LogWarning("Public local status unavailable: {Type}", error.GetType().Name);
            _failed = true;
        }
    }
}
