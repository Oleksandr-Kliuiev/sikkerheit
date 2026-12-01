using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Runtime.Loader;
using Sikkerheit.Agent.MacOS;
using Sikkerheit.Agent.Runtime;

namespace Sikkerheit.MacNetworkLab;

internal static class TransportFactory
{
    private static MethodInfo? _handler;
    private static Type? _options;
    internal static string? PayloadDirectory { get; private set; }

    internal static void UsePayload(string directory)
    {
        PayloadDirectory = Path.GetFullPath(directory);
        var context = new PayloadContext(PayloadDirectory);
        var assembly = context.LoadFromAssemblyPath(Path.Combine(PayloadDirectory, "Sikkerheit.Agent.dll"));
        _options = assembly.GetType("Sikkerheit.Agent.Runtime.AgentOptions", true)!;
        _handler = assembly.GetType("Sikkerheit.Agent.MacOS.MacHttpTransport", true)!.GetMethod("CreateHandler")!;
    }

    internal static SocketsHttpHandler CreateHandler(AgentOptions options)
    {
        if (_handler is null) return MacHttpTransport.CreateHandler(options);
        var loaded = Activator.CreateInstance(_options!)!;
        _options!.GetProperty("ServerUrl")!.SetValue(loaded, options.ServerUrl);
        _options.GetProperty("Proxy")!.SetValue(loaded, options.Proxy);
        try { return (SocketsHttpHandler)_handler.Invoke(null, [loaded])!; }
        catch (TargetInvocationException e) when (e.InnerException is not null)
        {
            ExceptionDispatchInfo.Capture(e.InnerException).Throw();
            throw;
        }
    }

    private sealed class PayloadContext(string directory) : AssemblyLoadContext(isCollectible: false)
    {
        protected override Assembly? Load(AssemblyName name)
        {
            // Framework identities are shared with the native .NET host; only application dependencies resolve privately.
            if (name.Name!.StartsWith("System.", StringComparison.Ordinal) || name.Name is "System" or "netstandard") return null;
            var path = Path.Combine(directory, name.Name + ".dll");
            return File.Exists(path) ? LoadFromAssemblyPath(path) : null;
        }
    }
}
