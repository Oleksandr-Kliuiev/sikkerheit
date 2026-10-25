using System.Diagnostics;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Sikkerheit.Agent.Api;
using Sikkerheit.Agent.MacOS;
using Sikkerheit.Agent.Runtime;
using Sikkerheit.Contracts;

namespace Sikkerheit.MacNetworkLab;

internal static class EnvironmentProxyProbe
{
    internal static async Task<int> Child(string origin, string certificatePath)
    {
        var target = new Uri(origin);
        if (target.Scheme != "https" || !IPAddress.TryParse(target.Host, out var ip) || !IPAddress.IsLoopback(ip)) return 2;
        using var root = X509Certificate2.CreateFromPem(File.ReadAllText(certificatePath));
        using var handler = TransportFactory.CreateHandler(new AgentOptions { ServerUrl = origin });
        handler.SslOptions.CertificateChainPolicy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust, CustomTrustStore = { root }, RevocationMode = X509RevocationMode.NoCheck,
        };
        // Keep production UseProxy/default proxy unchanged. Only this child receives HTTPS_PROXY/NO_PROXY.
        using var http = new HttpClient(handler) { BaseAddress = target, Timeout = TimeSpan.FromSeconds(5) };
        var result = await new AgentApiClient(http, new ContractSchemas()).CreateChallengeAsync("enroll", null, CancellationToken.None);
        Console.WriteLine(JsonSerializer.Serialize(new { passed = result.IsSuccess, status = result.Status }));
        return result.IsSuccess ? 0 : 1;
    }

    internal static async Task<object> Run(Uri origin, LoopbackProxy proxy, Certificates certificates, string output)
    {
        var path = Path.Combine(output, "temporary-public-ca.pem");
        File.WriteAllText(path, certificates.Root.ExportCertificatePem());
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        try
        {
            var start = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var arg in new[] { typeof(EnvironmentProxyProbe).Assembly.Location, "--environment-proxy-probe", origin.ToString(), path })
                start.ArgumentList.Add(arg);
            if (TransportFactory.PayloadDirectory is { } payload) start.ArgumentList.Add(payload);
            foreach (var name in new[] { "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy" }) start.Environment[name] = "";
            start.Environment["HTTPS_PROXY"] = proxy.Origin.ToString();
            start.Environment["https_proxy"] = proxy.Origin.ToString();
            using var child = Process.Start(start) ?? throw new IOException("Cannot start native environment proxy probe");
            var stdout = child.StandardOutput.ReadToEndAsync();
            var stderr = child.StandardError.ReadToEndAsync();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            try { await child.WaitForExitAsync(timeout.Token); }
            finally { if (!child.HasExited) child.Kill(); }
            await stderr;
            if (child.ExitCode != 0 || !JsonDocument.Parse(await stdout).RootElement.GetProperty("passed").GetBoolean())
                throw new LabAssertion("Environment proxy child did not connect");
            return new { inheritedProxyInIsolatedChild = true, systemConfigurationChanged = false };
        }
        finally { File.Delete(path); }
    }
}
