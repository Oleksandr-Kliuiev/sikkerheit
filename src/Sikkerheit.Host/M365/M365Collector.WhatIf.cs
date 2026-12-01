using System.Text.Json.Nodes;

namespace Sikkerheit.Host.M365;

public sealed partial class M365Collector
{
    /// <summary>Applications and client of every simulated sign-in: closed, not derived from tenant data.</summary>
    private static readonly WhatIfApplication[] WhatIfApplications = [WhatIfApplication.ExchangeOnline, WhatIfApplication.SharePointOnline];

    /// <summary>
    /// Optional enrichment of M365-003: Conditional Access What If for privileged users. It adds evidence about who has no
    /// MFA-requiring policy applying to a modern sign-in, but it is not an Entra evaluator: Security Defaults, token claims,
    /// classic policies and mandatory MFA of a resource are outside the simulation. Failure never fails the module or the run.
    /// </summary>
    private async Task CollectWhatIfAsync(Guid tenantId, CollectorPolicy policy, RunState run, CancellationToken ct)
    {
        var limit = options.WhatIfPrivilegedUsers;
        if (limit <= 0 || !policy.ActiveCheckIds.Contains("M365-003") || run.SecurityDefaults == true
            || run.Modules.GetValueOrDefault("conditional_access") != "available" || HasUnconditionalPolicy(run, policy)
            || !run.MfaPolicies.Any(p => p?["state"]?.GetValue<string>() == "enabled"))
        {
            return;
        }
        // Break-glass and synchronization accounts are accepted exclusions of the baseline, not subjects of this evidence.
        var users = run.Privileged.Keys
            .Where(id => run.Users.TryGetValue(id, out var user) && NeedsMethods(user, policy, run))
            .Order().Take(limit).ToList();
        if (users.Count == 0)
        {
            return;
        }
        var complete = true;
        var scenarios = 0;
        int uncovered = 0, unconfirmed = 0;
        foreach (var user in users)
        {
            var protectedInEveryScenario = true;
            foreach (var application in WhatIfApplications)
            {
                WhatIfOutcome outcome;
                try
                {
                    outcome = await graph.EvaluateConditionalAccessAsync(tenantId,
                        new WhatIfScenario(user, application, WhatIfClientApp.Browser), ct);
                }
                catch (GraphException)
                {
                    // 403/404/throttling: the evidence is dropped as incomplete, the remaining calls are not attempted.
                    run.WhatIf = WhatIfEvidence(users.Count, uncovered, unconfirmed, scenarios, complete: false);
                    return;
                }
                scenarios++;
                complete &= outcome.Complete;
                // Report-only and disabled policies do not require anything at sign-in.
                protectedInEveryScenario &= outcome.Policies.Any(p => p.State == "enabled" && (p.RequiresMfa || p.Blocks));
            }
            if (protectedInEveryScenario)
            {
                continue;
            }
            switch (run.PerUserStates.GetValueOrDefault(user))
            {
                case "enforced":
                    break;
                case "disabled":
                    uncovered++;
                    break;
                default:
                    unconfirmed++;
                    break;
            }
        }
        run.WhatIf = WhatIfEvidence(users.Count, uncovered, unconfirmed, scenarios, complete);
    }

    private static JsonObject WhatIfEvidence(int evaluatedUsers, int uncovered, int unconfirmed, int scenarios, bool complete) => new()
    {
        ["evaluatedUsers"] = evaluatedUsers, ["uncoveredUsers"] = uncovered, ["unconfirmedUsers"] = unconfirmed,
        ["scenarios"] = scenarios, ["complete"] = complete,
    };

    private static JsonObject MfaEvidence(RunState run, string conditionalAccess)
    {
        var evidence = new JsonObject
        {
            ["securityDefaults"] = run.SecurityDefaults == true ? "enabled" : "disabled",
            ["conditionalAccess"] = conditionalAccess,
            ["mfaPolicies"] = (JsonArray)run.MfaPolicies.DeepClone(),
            ["perUserMfa"] = run.PerUserMfa?.DeepClone(),
        };
        // Present only when the simulation ran; absent evidence keeps every previous assessment unchanged.
        if (run.WhatIf is not null)
        {
            evidence["whatIf"] = run.WhatIf.DeepClone();
        }
        return evidence;
    }
}
