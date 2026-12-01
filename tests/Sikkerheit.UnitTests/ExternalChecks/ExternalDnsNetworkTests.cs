using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Sikkerheit.Host.ExternalChecks;

namespace Sikkerheit.UnitTests.ExternalChecks;

public sealed class ExternalDnsNetworkTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private sealed class Exchange(Func<ExternalHttpsRequest, ExternalHttpsResponse> send) : IExternalPublicHttps
    {
        public Task<ExternalHttpsResponse> SendAsync(ExternalHttpsRequest request, CancellationToken ct) => Task.FromResult(send(request));
    }

    [Theory]
    [InlineData("_dmarc.example.test", "TXT")]
    [InlineData("*._report._dmarc.example.test", "TXT")]
    [InlineData("example.test", "SPF")]
    public void Questions_are_exact_wire_queries_and_bind_responses(string name, string type)
    {
        var question = ExternalDnsQuestion.Create(name, type); var query = question.Query();
        Assert.Equal(0, query[0]); Assert.Equal(0, query[1]); Assert.Equal(1, query[5]);
        var response = query.ToArray(); response[2] = 0x81;
        question.RequireResponse(query, response);
        response[3] = 3; question.RequireResponse(query, response); // NXDOMAIN is data, not an HTTP failure.
        response[1] = 1;
        Assert.Throws<ExternalValidationException>(() => question.RequireResponse(query, response));
    }

    [Theory]
    [InlineData("Upper.example", "TXT")]
    [InlineData("https://example.test", "TXT")]
    [InlineData("example.test.", "TXT")]
    [InlineData("a.*.test", "TXT")]
    [InlineData("x.example", "AXFR")]
    [InlineData("example.test", "txt")]
    public void Invalid_or_out_of_profile_questions_are_rejected(string name, string type) =>
        Assert.Throws<ExternalValidationException>(() => ExternalDnsQuestion.Create(name, type));

    [Theory]
    [InlineData(2, 0x01)] // not a response
    [InlineData(2, 0x83)] // truncated
    [InlineData(2, 0x89)] // other opcode
    [InlineData(5, 2)] // two questions
    [InlineData(12, 0xc0)] // compressed first question
    public void Malformed_response_headers_or_question_names_do_not_become_negative_facts(int offset, byte value)
    {
        var q = ExternalDnsQuestion.Create("example.test", "TXT"); var query = q.Query(); var response = query.ToArray();
        response[2] = 0x81; response[offset] = value;
        Assert.Throws<ExternalValidationException>(() => q.RequireResponse(query, response));
    }

    [Fact]
    public async Task Wire_errors_and_transient_failures_are_snapshots_with_no_fabricated_record_absence()
    {
        var question = ExternalDnsQuestion.Create("example.test", "TXT");
        var network = new ExternalDnsNetwork(new Exchange(request =>
        {
            Assert.Equal("https://cloudflare-dns.com/dns-query", request.Uri.AbsoluteUri);
            var response = request.Body.ToArray(); response[2] = 0x81; response[3] = 2;
            return new(HttpStatusCode.OK, response);
        }));
        var row = await network.QueryAsync(question, Ct);
        Assert.Equal("answer", row.State); Assert.NotNull(row.Wire); // SERVFAIL is retained for the parser to classify.
        network = new ExternalDnsNetwork(new Exchange(_ => throw new ExternalFetchException("timeout")));
        Assert.Equal(new ExternalDnsSnapshot("example.test", "TXT", "timeout", null), await network.QueryAsync(question, Ct));
        network = new ExternalDnsNetwork(new Exchange(_ => new(HttpStatusCode.OK, [0, 1])));
        Assert.Equal("network_error", (await network.QueryAsync(question, Ct)).State);
    }

    [Theory]
    [InlineData(404, "not_found")]
    [InlineData(410, "not_found")]
    [InlineData(200, "available")]
    public async Task Policy_has_one_fixed_url_and_preserves_empty_or_missing_results(int status, string expected)
    {
        var network = new ExternalDnsNetwork(new Exchange(request =>
        {
            Assert.Equal("https://mta-sts.example.test/.well-known/mta-sts.txt", request.Uri.AbsoluteUri);
            Assert.False(request.IsDns); Assert.True(request.Body.IsEmpty);
            return new((HttpStatusCode)status, []);
        }));
        var policy = await network.PolicyAsync("example.test", Ct);
        Assert.Equal(expected, policy.State); Assert.Equal(status == 200 ? "" : null, policy.Text);
    }

    [Fact]
    public async Task Non_utf8_policy_data_is_not_a_valid_or_missing_policy()
    {
        var network = new ExternalDnsNetwork(new Exchange(_ => new(HttpStatusCode.OK, [0xff, 0xfe, 0xff])));
        Assert.Equal(new ExternalMtaPolicySnapshot("network_error", null), await network.PolicyAsync("example.test", Ct));
    }
}
