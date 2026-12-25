import copy
import unittest
from tools.build import read_rule, validate, render_query, template, fixture_rows, fixture_query, expected_logic

class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.r = read_rule()

    def test_valid_rule(self):
        validate(self.r)

    def test_disabled_only(self):
        self.r["enabled"] = True
        with self.assertRaises(ValueError):
            validate(self.r)

    def test_bad_frequency(self):
        self.r["frequency_minutes"] = 20
        with self.assertRaises(ValueError):
            validate(self.r)

    def test_invalid_uuid(self):
        self.r["id"] = "wrong"
        with self.assertRaises(ValueError):
            validate(self.r)

    def test_negative_threshold(self):
        self.r["threshold"] = -1
        with self.assertRaises(ValueError):
            validate(self.r)

    def test_reference_fixture(self):
        result = expected_logic(fixture_rows(), self.r["threshold"], self.r["lookback_minutes"])
        self.assertEqual(result, {("alice@example.invalid", "192.0.2.10"): 5})

    def test_threshold_boundary(self):
        rows = fixture_rows()
        self.assertEqual(expected_logic(rows, 6, 15), {})
        self.assertEqual(expected_logic(rows, 4, 15), {
            ("alice@example.invalid","192.0.2.10"): 5, ("bob@example.invalid","192.0.2.20"): 4})

    def test_lookback_boundary(self):
        row = [-15, "x@example.invalid", "192.0.2.1", "50126"]
        self.assertEqual(expected_logic([row], 1, 15), {("x@example.invalid","192.0.2.1"):1})
        self.assertEqual(expected_logic([[-16,*row[1:]]], 1, 15), {})

    def test_compiled_query(self):
        q = render_query(self.r)
        self.assertIn("SigninLogs", q)
        self.assertIn("ago(15m)", q)
        self.assertIn("FailureCount >= 5", q)
        self.assertNotIn("{{", q)
        changed = copy.deepcopy(self.r)
        changed["threshold"] = 6
        self.assertIn("FailureCount >= 6", render_query(changed))

    def test_arm_safe_defaults(self):
        arm = template(self.r)
        resource = arm["resources"][0]
        props = resource["properties"]
        self.assertIn(self.r["id"], resource["name"])
        self.assertEqual(props["query"], render_query(self.r))
        self.assertEqual(props["queryFrequency"], "PT15M")
        self.assertEqual(props["queryPeriod"], "PT15M")
        self.assertFalse(props["enabled"])
        self.assertFalse(props["incidentConfiguration"]["createIncident"])

    def test_synthetic_query_uses_fixture(self):
        q = fixture_query(self.r)
        self.assertIn("let Fixture = datatable", q)
        self.assertNotIn("SigninLogs", q)
        self.assertIn("FailureCount >= 5", q)

if __name__ == "__main__":
    unittest.main()
