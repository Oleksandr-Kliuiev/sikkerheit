using System.Net;
using System.Text;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalDnsSnapshot(string Name, string Type, string State, string? Wire);
public sealed record ExternalMtaPolicySnapshot(string State, string? Text);

public interface IExternalDnsNetwork
{
    Task<ExternalDnsSnapshot> QueryAsync(ExternalDnsQuestion question, CancellationToken ct);
    Task<ExternalMtaPolicySnapshot> PolicyAsync(string domain, CancellationToken ct);
}

public sealed class ExternalDnsNetwork(IExternalPublicHttps https) : IExternalDnsNetwork
{
    public const string ResolverIdentity = "cloudflare-doh-wire-v1";

    public async Task<ExternalDnsSnapshot> QueryAsync(ExternalDnsQuestion question, CancellationToken ct)
    {
        var query = question.Query();
        try
        {
            var response = await https.SendAsync(ExternalHttpsRequest.Dns(query), ct);
            question.RequireResponse(query, response.Body);
            return new(question.Name, question.Type, "answer", Convert.ToBase64String(response.Body));
        }
        catch (ExternalFetchException failure) { return new(question.Name, question.Type, failure.Code == "timeout" ? "timeout" : "network_error", null); }
        catch (ExternalValidationException) { return new(question.Name, question.Type, "network_error", null); }
    }

    public async Task<ExternalMtaPolicySnapshot> PolicyAsync(string domain, CancellationToken ct)
    {
        try
        {
            var response = await https.SendAsync(ExternalHttpsRequest.Policy(domain), ct);
            if (response.Status is HttpStatusCode.NotFound or HttpStatusCode.Gone) return new("not_found", null);
            return new("available", new UTF8Encoding(false, true).GetString(response.Body));
        }
        catch (ExternalFetchException failure) { return new(failure.Code == "timeout" ? "timeout" : "network_error", null); }
        catch (ExternalValidationException) { return new("network_error", null); }
        catch (DecoderFallbackException) { return new("network_error", null); }
    }
}
