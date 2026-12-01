using System.Text.Json;

namespace Sikkerheit.Host.Organizations;

internal static class AssurancePolicyRules
{
    public static void Validate(JsonElement checks, List<string> invalid)
    {
        foreach (var check in checks.EnumerateObject())
        {
            if (check.Name is not ("SYS-005" or "SYS-006" or "SYS-007" or "SYS-008" or "SYS-009" or "M365-011")) continue;
            var parameters = check.Value.GetProperty("parameters");
            foreach (var field in parameters.EnumerateObject().Where(p => p.Value.ValueKind == JsonValueKind.Array))
            {
                // declaredWorkloads holds objects: its identifiers are their ids.
                var values = field.Value.EnumerateArray()
                    .Select(v => v.ValueKind == JsonValueKind.Object ? v.GetProperty("id").GetString()! : v.GetString()!).ToArray();
                if (values.Distinct(StringComparer.OrdinalIgnoreCase).Count() != values.Length)
                    invalid.Add(check.Name + "." + field.Name + " has ambiguous duplicate identifiers");
                if ((field.Name.Contains("Mailbox", StringComparison.Ordinal) || field.Name == "allowedApplicationIds")
                    && values.Any(v => !Guid.TryParse(v, out var id) || id == Guid.Empty))
                    invalid.Add(check.Name + "." + field.Name + " requires nonempty UUIDs");
                if (field.Name == "expectedDomains" && values.Any(v => !System.Text.RegularExpressions.Regex.IsMatch(v,
                    @"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")))
                    invalid.Add("SYS-009 requires explicit lowercase DNS domain names");
            }
            if (check.Name is "SYS-007" or "SYS-008")
            {
                var expected = parameters.GetProperty("expectedMailboxIds").EnumerateArray().Select(v => v.GetString()!).ToHashSet(StringComparer.OrdinalIgnoreCase);
                var allowed = parameters.GetProperty(check.Name == "SYS-007" ? "allowedForwardingMailboxIds" : "allowedSmtpMailboxIds");
                if (allowed.EnumerateArray().Any(v => !expected.Contains(v.GetString()!))) invalid.Add(check.Name + " exceptions must be within expectedMailboxIds");
            }
        }
    }
}
