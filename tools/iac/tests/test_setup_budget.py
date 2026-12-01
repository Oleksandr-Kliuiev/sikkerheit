"""Billing-currency mistakes and failed reads must not start a paid Azure deployment."""
from script_harness import ScriptCase, rule
from test_setup import ENV, rules


class SetupBudgetTests(ScriptCase):
    def run_budget(self, *, currency='NOK', amount=None, extra=()):
        env = dict(ENV)
        if amount is not None:
            env['SIKKERHEIT_MONTHLY_BUDGET'] = amount
        return self.run_script('setup.sh', 'prod', rules=rules(extra=[
            *extra, rule(r'^rest --method GET .*billingProperty/default', out=currency)
        ]), env=env)

    def assert_no_cloud_mutations(self, result):
        self.assertNotEqual(result.returncode, 0, self.describe(result))
        for call in self.az_calls():
            if call.startswith('rest '):
                self.assertTrue(call.startswith('rest --method GET '), call)
            else:
                self.assertEqual(self.verb(call), 'show', call)

    def test_usd_first_install_retains_the_documented_default(self):
        result = self.run_budget(currency='USD')
        self.assertEqual(result.returncode, 0, self.describe(result))
        self.assertTrue(all('monthlyBudget=200 ' in d + ' '
                            for d in self.calls_matching('deployment group create')))

    def test_failed_subscription_read_does_not_query_an_empty_subscription_or_write(self):
        result = self.run_budget(extra=[rule(r'^account show --query id', rc=1, err='Forbidden')])
        self.assert_no_cloud_mutations(result)
        self.assertEqual(self.calls_matching('billingProperty/default'), [])

    def test_non_usd_first_install_requires_an_explicit_approved_amount(self):
        result = self.run_budget()
        self.assert_no_cloud_mutations(result)
        self.assertIn('approved amount in NOK', result.stderr)

    def test_explicit_local_amount_reaches_both_deployment_passes(self):
        result = self.run_budget(amount='700')
        self.assertEqual(result.returncode, 0, self.describe(result))
        deployments = self.calls_matching('deployment group create')
        self.assertEqual(len(deployments), 2)
        self.assertTrue(all('monthlyBudget=700 ' in d + ' ' for d in deployments))
        self.assertIn('700 NOK/month', result.stderr)

    def test_repeated_install_preserves_the_existing_local_currency_budget(self):
        result = self.run_budget(extra=[rule(r'^rest --method GET .*Microsoft.Consumption/budgets/', out='750.0')])
        self.assertEqual(result.returncode, 0, self.describe(result))
        self.assertTrue(all('monthlyBudget=750 ' in d + ' '
                            for d in self.calls_matching('deployment group create')))

    def test_currency_or_budget_read_failure_stops_before_any_write(self):
        for pattern in ('billingProperty/default', 'Microsoft.Consumption/budgets/'):
            with self.subTest(pattern=pattern):
                self.setUp()
                result = self.run_budget(extra=[rule(r'^rest --method GET .*' + pattern, rc=1, err='Forbidden')])
                self.assert_no_cloud_mutations(result)

    def test_unexpected_or_empty_metadata_stops_before_any_write(self):
        for extra in ([rule(r'^rest --method GET .*billingProperty/default', out='')],
                      [rule(r'^rest --method GET .*Microsoft.Consumption/budgets/', out='')]):
            self.setUp()
            self.assert_no_cloud_mutations(self.run_budget(extra=extra))

    def test_invalid_amount_stops_before_any_write(self):
        for value in ('0', '-1', '1.5', 'abc', '0700', '1000000000'):
            with self.subTest(value=value):
                self.setUp()
                self.assert_no_cloud_mutations(self.run_budget(amount=value))
