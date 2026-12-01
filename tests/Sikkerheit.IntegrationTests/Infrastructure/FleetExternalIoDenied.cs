using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Sikkerheit.Host.ExternalChecks;

namespace Sikkerheit.IntegrationTests.Infrastructure;

/// <summary>Every external I/O boundary fails closed, even if the synthetic handler wiring regresses.</summary>
internal sealed class FleetExternalIoDenied : IExternalDnsNetwork,IExternalPublicHttps,IExternalTransportResolver,
    IExternalDnsSessionFactory,IExternalTransportSessionFactory,IExternalTransportBrokerFactory
{
    private int calls;
    internal int Calls=>Volatile.Read(ref calls);
    private Exception Denied() { Interlocked.Increment(ref calls);return new InvalidOperationException("External I/O forbidden in synthetic fleet capacity profile"); }
    public Task<ExternalDnsSnapshot> QueryAsync(ExternalDnsQuestion question,CancellationToken ct)=>throw Denied();
    public Task<ExternalMtaPolicySnapshot> PolicyAsync(string domain,CancellationToken ct)=>throw Denied();
    public Task<ExternalHttpsResponse> SendAsync(ExternalHttpsRequest request,CancellationToken ct)=>throw Denied();
    public Task<IReadOnlyList<IPAddress>> ResolveAsync(ExternalTarget target,CancellationToken ct)=>throw Denied();
    ExternalDnsSession IExternalDnsSessionFactory.Open(ExternalDnsApproval approval,string binding)=>throw Denied();
    ExternalTransportSession IExternalTransportSessionFactory.Open(ExternalDnsApproval approval,string binding)=>throw Denied();
    public ExternalTransportBroker Open(IPAddress address,int port,IExternalTransportAuthority authority,DateTimeOffset deadline,CancellationToken ct)=>throw Denied();
    internal void Register(IServiceCollection services)
    {
        Replace<IExternalDnsNetwork>(services);Replace<IExternalPublicHttps>(services);Replace<IExternalTransportResolver>(services);
        Replace<IExternalDnsSessionFactory>(services);Replace<IExternalTransportSessionFactory>(services);Replace<IExternalTransportBrokerFactory>(services);
    }
    private void Replace<T>(IServiceCollection services) where T:class
    { services.RemoveAll<T>();services.AddSingleton(typeof(T),this); }
}
