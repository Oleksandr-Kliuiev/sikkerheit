using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Sikkerheit.MacNetworkLab;

[System.Runtime.Versioning.SupportedOSPlatform("macos")]
internal static class TlsEndpointProbe
{
    // Test-only OpenSSL server avoids confusing the .NET server's protocol support with the agent client's support.
    internal static async Task<object> Run(string protocol, Certificates certificates, string output, bool required, bool forbidden = false)
    {
        var openssl = File.Exists("/opt/homebrew/bin/openssl") ? "/opt/homebrew/bin/openssl" : "/usr/bin/openssl";
        var directory = Path.Combine(output, "temporary-tls-" + protocol);
        Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var cert = Path.Combine(directory, "certificate.pem");
        var key = Path.Combine(directory, "private-key.pem");
        Process? process = null;
        try
        {
            File.WriteAllText(cert, certificates.Valid.ExportCertificatePem());
            using (var rsa = certificates.Valid.GetRSAPrivateKey()!) File.WriteAllText(key, rsa.ExportPkcs8PrivateKeyPem());
            File.SetUnixFileMode(key, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            File.SetUnixFileMode(cert, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();
            var start = new ProcessStartInfo(openssl) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var argument in new[] { "s_server", "-accept", "127.0.0.1:" + port, "-cert", cert, "-key", key,
                         "-" + protocol, "-www", "-quiet" }) start.ArgumentList.Add(argument);
            if (forbidden)
            {
                start.ArgumentList.Add("-cipher"); start.ArgumentList.Add("ALL:@SECLEVEL=0");
            }
            process = Process.Start(start) ?? throw new IOException("Cannot start owned TLS endpoint");
            // Consume but never log OpenSSL session diagnostics (they may include synthetic session material).
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            var ready = false;
            for (var attempt = 0; attempt < 30 && !ready; attempt++)
            {
                if (process.HasExited) throw new IOException("Owned TLS endpoint rejected its configuration");
                using var tcp = new TcpClient();
                try { await tcp.ConnectAsync(IPAddress.Loopback, port); ready = true; }
                catch (SocketException) { await Task.Delay(50); }
            }
            if (!ready) throw new IOException("Owned TLS endpoint did not become ready");
            if (forbidden) await VerifyLegacyServer(openssl, protocol, port, certificates.Root, directory);
            using var http = AgentSession.Client(new Uri($"https://127.0.0.1:{port}/"), certificates.Root);
            var connected = false;
            string[]? errors = null;
            try
            {
                using var response = await http.GetAsync("/");
                connected = response.IsSuccessStatusCode;
            }
            catch (HttpRequestException e)
            {
                var types = new List<string>();
                for (Exception? error = e; error is not null; error = error.InnerException) types.Add(error.GetType().Name);
                errors = types.ToArray();
            }
            finally
            {
                process.Kill();
                await process.WaitForExitAsync();
                await Task.WhenAll(stdout, stderr);
            }
            if (forbidden && connected) throw new LabAssertion("Obsolete TLS version was accepted");
            if (required && !connected) throw new LabAssertion("Required TLS endpoint failed");
            return new { protocol, connected, failureTypes = errors, explicitCapabilityProbe = true, systemTrustModified = false };
        }
        finally
        {
            if (process is not null)
            {
                if (!process.HasExited) { process.Kill(); await process.WaitForExitAsync(); }
                process.Dispose();
            }
            Directory.Delete(directory, true); // Only this run's exported synthetic TLS key, never device/Keychain material.
        }
    }

    private static async Task VerifyLegacyServer(string openssl, string protocol, int port, X509Certificate2 root, string directory)
    {
        var ca = Path.Combine(directory, "public-ca.pem");
        File.WriteAllText(ca, root.ExportCertificatePem());
        var start = new ProcessStartInfo(openssl)
        {
            UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
        };
        foreach (var arg in new[] { "s_client", "-connect", "127.0.0.1:" + port, "-" + protocol, "-cipher", "ALL:@SECLEVEL=0",
                     "-CAfile", ca, "-verify_return_error", "-brief" }) start.ArgumentList.Add(arg);
        using var client = Process.Start(start) ?? throw new IOException("Cannot verify owned legacy TLS endpoint");
        var output = client.StandardOutput.ReadToEndAsync();
        var error = client.StandardError.ReadToEndAsync();
        client.StandardInput.Close();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        try { await client.WaitForExitAsync(timeout.Token); }
        finally { if (!client.HasExited) client.Kill(); }
        await output;
        var diagnostic = await error;
        if (client.ExitCode != 0 || !diagnostic.Contains("CONNECTION ESTABLISHED", StringComparison.Ordinal))
            throw new IOException("Owned legacy endpoint could not be verified independently");
    }
}
