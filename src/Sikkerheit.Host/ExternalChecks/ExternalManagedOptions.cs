using System.Text;

namespace Sikkerheit.Host.ExternalChecks;

public sealed class ExternalManagedOptions
{
    public bool Enabled { get; init; }
    public string RunnerId { get; init; }="";
    public string SocketPath { get; init; }="";
    public string AuthenticationKeyFile { get; init; }="";
    public string TransportSocketPath { get; init; }="";
    public string TransportBrokerDirectory { get; init; }="";
    public int TransportSlots { get; init; }=2;
    public ExternalDnsApproval[] Profiles { get; init; }=[];

    public ExternalManagedRegistry Registry(IHostEnvironment environment)
    {
        if (!Enabled) return new([]);
        if ((!OperatingSystem.IsLinux() && !environment.IsEnvironment("Testing")) || Profiles.Length is <1 or >16
            || Profiles.Any(p=>p.RunnerId!=RunnerId) || !Path.IsPathFullyQualified(SocketPath)
            || Encoding.UTF8.GetByteCount(SocketPath)>100 || SocketPath.Any(char.IsControl)
            || !Path.IsPathFullyQualified(AuthenticationKeyFile) || AuthenticationKeyFile.Any(char.IsControl)
            || Profiles.Any(p=>p.Adapter!="checkdmarc") && (TransportSlots is <1 or >4
                || !SafePath(TransportSocketPath,100) || !SafePath(TransportBrokerDirectory,60)))
            throw new InvalidOperationException("ExternalChecks:Managed configuration is incomplete or unsafe");
        return new(Profiles) { TransportSlots=TransportSlots };
    }

    public void ValidateConcurrency(Jobs.JobExecutionOptions jobs)
    {
        if(Enabled && Profiles.Any(p=>p.Adapter!="checkdmarc") && jobs.ExternalConcurrency>TransportSlots)
            throw new InvalidOperationException("External concurrency must not exceed the configured local transport slots");
    }

    private static bool SafePath(string path,int maximum)=>Path.IsPathFullyQualified(path)
        && Encoding.UTF8.GetByteCount(path)<=maximum && !path.Any(c=>char.IsControl(c) || c==',');
}
