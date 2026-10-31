using System.Text;
using System.Text.Json.Nodes;
using Sikkerheit.Host.ExternalChecks;

namespace Sikkerheit.UnitTests.ExternalChecks;

public sealed class ExternalReportsTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-10-29T09:00:00Z");
    private static ExternalReportBinding Binding() => new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1, 2,
        "checkdmarc", "6.0.4", new string('a', 64), "sha256:" + new string('b', 64), ["spf", "dmarc"], Now.AddHours(-2), Now.AddHours(1));

    private static JsonObject Report(ExternalReportBinding b) => new()
    {
        ["schemaVersion"] = "sikkerheit-external-result-v1", ["organizationId"] = b.OrganizationId.ToString(),
        ["runId"] = b.RunId.ToString(), ["assetId"] = b.AssetId.ToString(), ["scopeRevision"] = b.ScopeRevision,
        ["profileRevision"] = b.ProfileRevision, ["adapter"] = b.Adapter, ["toolVersion"] = b.ToolVersion,
        ["toolSha256"] = b.ToolSha256, ["rulesRevision"] = b.RulesRevision,
        ["startedAt"] = "2026-10-29T08:00:00Z", ["completedAt"] = "2026-10-29T08:01:00Z", ["state"] = "completed",
        ["checks"] = new JsonArray(
            new JsonObject { ["checkId"] = "spf", ["status"] = "observed", ["reasonCode"] = null,
                ["facts"] = new JsonObject { ["recordPresent"] = true, ["valid"] = true, ["lookupCount"] = 3, ["allAction"] = "fail" } },
            new JsonObject { ["checkId"] = "dmarc", ["status"] = "observed", ["reasonCode"] = null,
                ["facts"] = new JsonObject { ["recordPresent"] = true, ["valid"] = true,
                    ["policy"] = "reject", ["subdomainPolicy"] = null } }),
    };

    private static byte[] Bytes(JsonObject value) => Encoding.UTF8.GetBytes(value.ToJsonString());
    private static JsonObject Check(JsonObject value, int index) => value["checks"]![index]!.AsObject();

    [Fact]
    public void Complete_report_has_computed_coverage_and_no_assessment_or_claimed_provenance()
    {
        var b = Binding(); var bytes = Bytes(Report(b));
        var result = ExternalReports.Validate(bytes, b, Now);
        Assert.Equal(new ExternalCoverage(2, 2, 0, 0, 0, true), result.Coverage);
        Assert.Equal(64, result.Digest.Length);
        Assert.Equal(result.Digest, ExternalReports.Validate(bytes, b, Now).Digest);
        Assert.Equal("reject", result.Checks[1].Facts!.Value.GetProperty("policy").GetString());
    }

    [Theory]
    [InlineData("organizationId")]
    [InlineData("runId")]
    [InlineData("assetId")]
    [InlineData("adapter")]
    [InlineData("toolVersion")]
    [InlineData("toolSha256")]
    [InlineData("rulesRevision")]
    [InlineData("scopeRevision")]
    [InlineData("profileRevision")]
    public void Server_binding_cannot_be_replaced(string field)
    {
        var b = Binding(); var value = Report(b);
        if (field.EndsWith("Revision") && field != "rulesRevision") value[field] = 99;
        else value[field] = field.EndsWith("Id") ? Guid.NewGuid().ToString() : "unexpected";
        var error = Assert.Throws<ExternalValidationException>(() => ExternalReports.Validate(Bytes(value), b, Now));
        Assert.Equal("report_binding_mismatch", error.Code);
    }

    [Theory]
    [InlineData("provenance")]
    [InlineData("password")]
    [InlineData("assessment")]
    [InlineData("coverage")]
    public void Unknown_root_fields_are_rejected(string field)
    {
        var b = Binding(); var value = Report(b); value[field] = "private-secret-must-not-be-echoed";
        var error = Assert.Throws<ExternalValidationException>(() => ExternalReports.Validate(Bytes(value), b, Now));
        Assert.Equal("invalid_report", error.Message);
        Assert.DoesNotContain("private-secret", error.ToString());
    }

    [Fact]
    public void Duplicate_json_properties_are_rejected_instead_of_last_value_wins()
    {
        var b = Binding(); var json = Report(b).ToJsonString();
        json = json.Insert(1, "\"state\":\"completed\",");
        Assert.Throws<ExternalValidationException>(() => ExternalReports.Validate(Encoding.UTF8.GetBytes(json), b, Now));
    }

    [Fact]
    public void Raw_facts_and_unexpected_evidence_types_are_rejected()
    {
        var b = Binding(); var value = Report(b);
        Check(value, 0)["facts"]!["rawRecord"] = "secret";
        Assert.Throws<ExternalValidationException>(() => ExternalReports.Validate(Bytes(value), b, Now));
        value = Report(b); Check(value, 0)["facts"]!["valid"] = "true";
        Assert.Throws<ExternalValidationException>(() => ExternalReports.Validate(Bytes(value), b, Now));
        value = Report(b); Check(value, 0)["facts"]!["lookupCount"] = -1;
        Assert.Throws<ExternalValidationException>(() => ExternalReports.Validate(Bytes(value), b, Now));
    }

    [Fact]
    public void Missing_duplicate_and_unexpected_checks_are_rejected()
    {
        var b = Binding(); var value = Report(b);
        value["checks"]!.AsArray().RemoveAt(1);
        Assert.Throws<ExternalValidationException>(() => ExternalReports.Validate(Bytes(value), b, Now));
        value = Report(b); Check(value, 1)["checkId"] = "spf";
        Assert.Throws<ExternalValidationException>(() => ExternalReports.Validate(Bytes(value), b, Now));
        value = Report(b); Check(value, 1)["checkId"] = "dkim";
        Assert.Throws<ExternalValidationException>(() => ExternalReports.Validate(Bytes(value), b, Now));
    }

    [Fact]
    public void Skipped_check_is_counted_and_cannot_claim_a_completed_run()
    {
        var b = Binding(); var value = Report(b);
        var check = Check(value, 1);
        check["status"] = "skipped"; check["reasonCode"] = "not_executed"; check["facts"] = null;
        Assert.Throws<ExternalValidationException>(() => ExternalReports.Validate(Bytes(value), b, Now));
        value["state"] = "partial";
        Assert.Equal(new ExternalCoverage(2, 1, 1, 0, 0, false), ExternalReports.Validate(Bytes(value), b, Now).Coverage);
    }

    [Fact]
    public void Failed_run_is_not_an_empty_success()
    {
        var b = Binding(); var value = Report(b);
        foreach (var node in value["checks"]!.AsArray())
        {
            node!["status"] = "error"; node["reasonCode"] = "permission_denied"; node["facts"] = null;
        }
        value["state"] = "failed";
        Assert.Equal(new ExternalCoverage(2, 0, 0, 0, 2, false), ExternalReports.Validate(Bytes(value), b, Now).Coverage);
        value["state"] = "completed";
        Assert.Throws<ExternalValidationException>(() => ExternalReports.Validate(Bytes(value), b, Now));
    }

    [Theory]
    [InlineData("unsupported", "unsupported")]
    [InlineData("skipped", "not_executed")]
    public void An_entirely_unavailable_profile_has_partial_coverage_without_fabricated_errors(string status, string reason)
    {
        var b = Binding(); var value = Report(b);
        foreach (var node in value["checks"]!.AsArray())
        {
            node!["status"] = status; node["reasonCode"] = reason; node["facts"] = null;
        }
        value["state"] = "partial";
        var coverage = ExternalReports.Validate(Bytes(value), b, Now).Coverage;
        Assert.False(coverage.Complete); Assert.Equal(0, coverage.Executed); Assert.Equal(0, coverage.Errored);
        value["state"] = "completed";
        Assert.Throws<ExternalValidationException>(() => ExternalReports.Validate(Bytes(value), b, Now));
    }

    [Fact]
    public void Cancelled_run_never_claims_complete_coverage_even_when_all_facts_arrived()
    {
        var b = Binding(); var value = Report(b); value["state"] = "cancelled";
        Assert.False(ExternalReports.Validate(Bytes(value), b, Now).Coverage.Complete);
    }

    [Theory]
    [InlineData("startedAt", "2026-10-28T08:00:00Z")]
    [InlineData("completedAt", "2026-10-29T09:01:00Z")]
    [InlineData("completedAt", "2026-10-29T07:59:00Z")]
    [InlineData("completedAt", "2026-10-29 08:01:00Z")]
    [InlineData("completedAt", "2026-10-29T08:01:00+00:00")]
    public void Impossible_or_noncanonical_report_times_are_rejected(string field, string time)
    {
        var b = Binding(); var value = Report(b); value[field] = time;
        Assert.Throws<ExternalValidationException>(() => ExternalReports.Validate(Bytes(value), b, Now));
    }

    [Fact]
    public void Measurement_must_finish_before_its_authorization_expires()
    {
        var b = Binding(); var value = Report(b);
        var error = Assert.Throws<ExternalValidationException>(() =>
            ExternalReports.Validate(Bytes(value), b with { ScopeExpiresAt = Now.AddMinutes(-90) }, Now));
        Assert.Equal("report_time_invalid", error.Code);
    }

    [Fact]
    public void Profile_must_have_pinned_tool_and_nonempty_unique_approved_checks()
    {
        var b = Binding(); var value = Bytes(Report(b));
        foreach (var invalid in new[]
        {
            b with { ExpectedChecks = [] }, b with { ExpectedChecks = ["spf", "spf"] },
            b with { ExpectedChecks = ["dkim"] }, b with { ToolSha256 = "latest" },
            b with { RulesRevision = "../unreviewed" }, b with { AssetId = Guid.Empty },
        })
        {
            var error = Assert.Throws<ExternalValidationException>(() => ExternalReports.Validate(value, invalid, Now));
            Assert.Equal("invalid_profile", error.Code);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("{")]
    [InlineData("[]")]
    [InlineData("null")]
    public void Malformed_input_has_a_static_error(string input)
    {
        var error = Assert.Throws<ExternalValidationException>(() =>
            ExternalReports.Validate(Encoding.UTF8.GetBytes(input), Binding(), Now));
        Assert.Equal("invalid_report", error.Message);
    }

    [Fact]
    public void Oversized_document_is_rejected_before_parsing()
    {
        Assert.Throws<ExternalValidationException>(() => ExternalReports.Validate(
            new byte[ExternalReports.MaximumBytes + 1], Binding(), Now));
    }

    [Theory]
    [InlineData("checkdmarc", "dnssec", "{\"validated\":null}")]
    [InlineData("checkdmarc", "mta_sts", "{\"policyPresent\":true,\"valid\":true,\"mode\":\"enforce\"}")]
    [InlineData("checkdmarc", "tls_reporting", "{\"recordPresent\":false,\"valid\":null}")]
    [InlineData("testssl", "certificate_chain", "{\"trusted\":false}")]
    [InlineData("testssl", "certificate_hostname", "{\"matches\":true}")]
    [InlineData("testssl", "certificate_expiry", "{\"notAfter\":\"2030-01-01T00:00:00Z\"}")]
    [InlineData("testssl", "tls_protocols", "{\"tls10\":false,\"tls11\":false,\"tls12\":true,\"tls13\":null}")]
    [InlineData("testssl", "tls_ciphers", "{\"weakCipherCount\":2}")]
    [InlineData("ssh-audit", "ssh_algorithms", "{\"weakAlgorithmCount\":0,\"hostKeyMinimumBits\":3072}")]
    [InlineData("nuclei", "approved-template", "{\"matched\":true,\"evidenceKind\":\"content\"}")]
    public void Every_adapter_accepts_only_its_minimized_facts_and_rejects_extra_raw_data(string adapter, string checkId, string facts)
    {
        var b = Binding() with { Adapter = adapter, ExpectedChecks = [checkId] };
        var value = Report(b);
        value["checks"] = new JsonArray(new JsonObject
        {
            ["checkId"] = checkId, ["status"] = "observed", ["reasonCode"] = null, ["facts"] = JsonNode.Parse(facts),
        });
        Assert.True(ExternalReports.Validate(Bytes(value), b, Now).Coverage.Complete);
        Check(value, 0)["facts"]!["rawResponse"] = "private-secret";
        Assert.Equal("invalid_report", Assert.Throws<ExternalValidationException>(() =>
            ExternalReports.Validate(Bytes(value), b, Now)).Code);
    }
}
