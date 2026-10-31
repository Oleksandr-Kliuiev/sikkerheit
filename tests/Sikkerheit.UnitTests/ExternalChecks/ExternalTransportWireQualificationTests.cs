using System.Diagnostics;
using System.Text.Json;
using Sikkerheit.Host.ExternalChecks;

namespace Sikkerheit.UnitTests.ExternalChecks;

/// <summary>Opt-in local Python wire check; scanners and Docker are deliberately absent from this fixture.</summary>
public sealed class ExternalTransportWireQualificationTests
{
    [Fact(Explicit=true)]
    public async Task Actual_python_service_accepts_CSharp_admission_and_all_three_closed_worker_formats()
    {
        if(OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Run this local Unix qualification on Linux/macOS with Python 3.");
        var root=Path.Combine("/tmp","skwire-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);File.SetUnixFileMode(root,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
        var socket=Path.Combine(root,"runner.sock");
        var start=new ProcessStartInfo("python3") { RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,UseShellExecute=false };
        start.ArgumentList.Add("-I");start.ArgumentList.Add(Fixture());start.ArgumentList.Add("--socket");start.ArgumentList.Add(socket);
        using var process=Process.Start(start)!;
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(20));
        var stderr=process.StandardError.ReadToEndAsync(timeout.Token);
        try
        {
            Assert.Equal("ready",await process.StandardOutput.ReadLineAsync(timeout.Token));
            var key=Enumerable.Range(1,32).Select(v=>(byte)v).ToArray();
            string[][] checks=[["ssh_algorithms"],["certificate_chain","certificate_hostname","certificate_expiry","tls_protocols","tls_ciphers"],
                ["sikkerheit-directory-index","sikkerheit-git-head","sikkerheit-docker-catalog"]];
            var adapters=new[]{"ssh-audit","testssl","nuclei"};var services=new[]{"ssh","tls","https"};
            for(var index=0;index<3;index++)
            {
                var image="sha256:"+new string((char)('a'+index),64);
                using var client=new ExternalTransportSocket(socket,image,key,TimeProvider.System,new string((char)('d'+index),64),2);
                var grant=await client.AdmitAsync(timeout.Token);Assert.NotNull(grant);Assert.Equal(2,grant.Capacity);
                var input=new ExternalTransportWorkerInput(adapters[index],"/run/sikkerheit-broker/"+new string('a',32)+".sock",
                    "service.example.invalid",services[index],checks[index]) { Port=index==2 ? 443 : null };
                var output=await client.ExecuteAsync(input,new string((char)('1'+index),64),DateTimeOffset.UtcNow.AddSeconds(80),grant,timeout.Token);
                Assert.NotNull(output.Transport);Assert.Equal(grant.TokenSha256,output.Transport.GrantTokenSha256);
                using var document=JsonDocument.Parse(output.Output);
                Assert.Equal(checks[index].Length,document.RootElement.GetProperty("checks").GetArrayLength());
                Assert.Equal(index==2 ? 1 : 0,document.RootElement.GetProperty("unsupportedCapabilities").GetArrayLength());
                await client.ReleaseAsync(grant,timeout.Token); // Finished slot produces a signed absent receipt.
            }
            using var mismatch=new ExternalTransportSocket(socket,"sha256:"+new string('a',64),key,TimeProvider.System,new string('0',64),1);
            var error=await Assert.ThrowsAsync<ExternalValidationException>(()=>mismatch.AdmitAsync(timeout.Token));
            Assert.Equal("normalizer_capacity_mismatch",error.Code);
            await process.StandardInput.WriteLineAsync("stop");await process.StandardInput.FlushAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token);
            Assert.Equal(0,process.ExitCode);Assert.Equal("clean",await process.StandardOutput.ReadLineAsync(timeout.Token));
            Assert.Equal("",await stderr);Assert.False(File.Exists(socket));
        }
        finally
        {
            if(!process.HasExited)
            {
                process.Kill(entireProcessTree:true);
                Assert.True(process.WaitForExit(5000),"Owned fixture process did not stop.");
            }
            Directory.Delete(root,recursive:true);
        }
    }

    private static string Fixture()
    {
        for(var directory=new DirectoryInfo(AppContext.BaseDirectory);directory is not null;directory=directory.Parent)
        {
            var path=Path.Combine(directory.FullName,"tools","external_checks","tests","protocol_bridge_fixture.py");
            if(File.Exists(path)) return path;
        }
        throw new InvalidOperationException("Run this explicit qualification from a repository build output.");
    }
}
