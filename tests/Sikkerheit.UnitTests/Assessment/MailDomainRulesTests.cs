using System.Net;
using System.Text.Json.Nodes;
using Sikkerheit.Host.Assessment;

namespace Sikkerheit.UnitTests.Assessment;

/// <summary>SYS-009 from public DNS (owner decision 2026-12-01): SPF, DKIM and DMARC of a domain, never a guess.</summary>
public sealed class MailDomainRulesTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class FakeDns : HttpMessageHandler
    {
        public Dictionary<(string Name, string Type), string[]> Records { get; } = [];
        public HashSet<string> Broken { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var query = System.Web.HttpUtility.ParseQueryString(request.RequestUri!.Query);
            var name = query["name"]!; var type = query["type"]!;
            if (Broken.Contains(name)) return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            var code = type switch { "TXT" => 16, "CNAME" => 5, _ => 15 };
            var answers = new JsonArray(Records.GetValueOrDefault((name, type), []).Select(data => (JsonNode)new JsonObject
            {
                ["name"] = name + ".", ["type"] = code, ["data"] = type == "TXT" ? "\"" + data + "\"" : data + ".",
            }).ToArray());
            var body = new JsonObject { ["Status"] = Records.ContainsKey((name, type)) ? 0 : 3, ["Answer"] = answers }.ToJsonString();
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
        }
    }

    private static (FakeDns Dns, MailDomainResolver Resolver) Resolver()
    {
        var dns = new FakeDns();
        return (dns, new MailDomainResolver(new HttpClient(dns) { BaseAddress = new Uri("https://cloudflare-dns.com") }));
    }

    [Fact]
    public async Task A_microsoft_365_domain_set_up_well_passes_all_three()
    {
        var (dns, resolver) = Resolver();
        dns.Records[("example.no", "TXT")] = ["v=spf1 include:spf.protection.outlook.com -all"];
        dns.Records[("spf.protection.outlook.com", "TXT")] = ["v=spf1 ip4:40.92.0.0/15 ip6:2a01:111:f400::/48 -all"];
        dns.Records[("_dmarc.example.no", "TXT")] = ["v=DMARC1; p=reject; rua=mailto:d@example.no"];
        dns.Records[("example.no", "MX")] = ["0 example-no.mail.protection.outlook.com"];
        dns.Records[("selector1._domainkey.example.no", "CNAME")] = ["selector1-example-no._domainkey.example.onmicrosoft.com"];
        dns.Records[("selector1-example-no._domainkey.example.onmicrosoft.com", "TXT")] = ["v=DKIM1; k=rsa; p=MIIBIjANBgkq"];
        dns.Records[("selector2._domainkey.example.no", "CNAME")] = ["selector2-example-no._domainkey.example.onmicrosoft.com"];
        dns.Records[("selector2-example-no._domainkey.example.onmicrosoft.com", "TXT")] = ["v=DKIM1; k=rsa; p=MIIBIjANBgkq"];
        Assert.Equal("pass", await MailDomainRules.SpfAsync(resolver, "example.no", Ct));
        Assert.Equal("pass", await MailDomainRules.DmarcAsync(resolver, "example.no", Ct));
        Assert.Equal("pass", await MailDomainRules.DkimAsync(resolver, "example.no", Ct));
    }

    [Theory]
    [InlineData("v=spf1 include:spf.protection.outlook.com +all", "fail")]
    [InlineData("v=spf1 include:spf.protection.outlook.com ?all", "fail")]
    [InlineData("v=spf1 include:spf.protection.outlook.com", "fail")]
    [InlineData("v=spf1 include:spf.protection.outlook.com ~all", "pass")]
    [InlineData("v=spf1 ptr -all", "unknown")]
    public async Task Spf_must_end_by_refusing_other_senders(string record, string expected)
    {
        var (dns, resolver) = Resolver();
        dns.Records[("example.no", "TXT")] = [record];
        dns.Records[("spf.protection.outlook.com", "TXT")] = ["v=spf1 ip4:40.92.0.0/15 -all"];
        Assert.Equal(expected, await MailDomainRules.SpfAsync(resolver, "example.no", Ct));
    }

    [Fact]
    public async Task No_record_or_two_records_fail_and_unreadable_dns_is_unknown()
    {
        var (dns, resolver) = Resolver();
        dns.Records[("two.no", "TXT")] = ["v=spf1 -all", "v=spf1 ~all"];
        Assert.Equal("fail", await MailDomainRules.SpfAsync(resolver, "none.no", Ct));
        Assert.Equal("fail", await MailDomainRules.SpfAsync(resolver, "two.no", Ct));
        Assert.Equal("fail", await MailDomainRules.DmarcAsync(resolver, "none.no", Ct));
        dns.Broken.Add("down.no");
        Assert.Equal("unknown", await MailDomainRules.SpfAsync(resolver, "down.no", Ct));
    }

    [Theory]
    [InlineData("v=DMARC1; p=none", "fail")]
    [InlineData("v=DMARC1; p=quarantine; pct=50", "fail")]
    [InlineData("v=DMARC1; p=quarantine", "pass")]
    public async Task Dmarc_must_quarantine_or_reject_all_mail(string record, string expected)
    {
        var (dns, resolver) = Resolver();
        dns.Records[("_dmarc.example.no", "TXT")] = [record];
        Assert.Equal(expected, await MailDomainRules.DmarcAsync(resolver, "example.no", Ct));
    }

    [Fact]
    public async Task Dkim_is_needed_only_for_a_domain_with_mail_and_a_revoked_key_fails()
    {
        var (dns, resolver) = Resolver();
        Assert.Equal("pass", await MailDomainRules.DkimAsync(resolver, "parked.no", Ct));
        dns.Records[("example.no", "MX")] = ["0 example-no.mail.protection.outlook.com"];
        Assert.Equal("fail", await MailDomainRules.DkimAsync(resolver, "example.no", Ct));
        dns.Records[("selector1._domainkey.example.no", "TXT")] = ["v=DKIM1; p="];
        Assert.Equal("fail", await MailDomainRules.DkimAsync(resolver, "example.no", Ct));
    }
}
