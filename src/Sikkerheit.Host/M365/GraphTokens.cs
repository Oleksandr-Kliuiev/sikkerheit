using System.Collections.Concurrent;
using Azure;
using Microsoft.Identity.Client;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.M365;

/// <summary>
/// App-only Graph tokens by client credentials. The client assertion (PS256, header x5t#S256) is signed by Key Vault
/// with the non-exportable key of the application certificate, so the private key never enters the process (02).
/// </summary>
public sealed class KeyVaultGraphTokenProvider(M365Options options, TimeProvider clock)
    : AssertionGraphTokenProvider(options.ClientId!, new KeyVaultClientAssertion(options.ClientId!,
        new Uri(options.KeyVaultUri!), options.CertificateName!, clock));

public class AssertionGraphTokenProvider(string clientId, IClientAssertion assertion,
    string resource = "https://graph.microsoft.com") : IGraphTokenProvider
{
    private readonly string[] _scopes = resource is "https://graph.microsoft.com" or "https://api.securitycenter.microsoft.com"
        ? [resource + "/.default"] : throw new ArgumentException("Unsupported token resource", nameof(resource));
    private readonly ConcurrentDictionary<Guid, IConfidentialClientApplication> _applications = new();

    public async Task<string> GetTokenAsync(Guid tenantId, CancellationToken ct)
    {
        var application = _applications.GetOrAdd(tenantId, tenant => ConfidentialClientApplicationBuilder
            .Create(clientId)
            .WithAuthority(AzureCloudInstance.AzurePublic, tenant)
            .WithClientAssertion(assertion => AssertionAsync(assertion.TokenEndpoint, assertion.CancellationToken))
            .Build());
        try
        {
            var result = await application.AcquireTokenForClient(_scopes).ExecuteAsync(ct);
            return result.AccessToken;
        }
        catch (MsalServiceException error)
        {
            var message = error.Message;
            if (message.Contains("AADSTS700016", StringComparison.Ordinal) || message.Contains("AADSTS65001", StringComparison.Ordinal)
                || message.Contains("AADSTS90002", StringComparison.Ordinal) || message.Contains("AADSTS500011", StringComparison.Ordinal))
            {
                throw new GraphTokenException("consent_missing", "consent is missing or the application was removed", error);
            }
            if (message.Contains("AADSTS7000215", StringComparison.Ordinal) || message.Contains("AADSTS700027", StringComparison.Ordinal)
                || message.Contains("AADSTS700024", StringComparison.Ordinal))
            {
                throw new GraphTokenException("credential_error", "client assertion was refused", error);
            }
            throw new GraphTokenException("temporary_error", "token service failure", error);
        }
        catch (MsalClientException error)
        {
            throw new GraphTokenException("credential_error", "client assertion could not be built", error);
        }
        catch (RequestFailedException error)
        {
            throw new GraphTokenException("credential_error", "Key Vault signing failed", error);
        }
        catch (System.Security.Cryptography.CryptographicException error)
        {
            throw new GraphTokenException("credential_error", "certificate signing failed", error);
        }
        catch (HttpRequestException error)
        {
            throw new GraphTokenException("temporary_error", "token request failed", error);
        }
    }

    private Task<string> AssertionAsync(string audience, CancellationToken ct) => assertion.CreateAsync(audience, ct);
}

/// <summary>Used until the Graph application is configured: every token request is a credential error.</summary>
public sealed class UnconfiguredGraphTokenProvider : IGraphTokenProvider
{
    public Task<string> GetTokenAsync(Guid tenantId, CancellationToken ct) =>
        throw new GraphTokenException("credential_error", "the Graph application is not configured");
}
