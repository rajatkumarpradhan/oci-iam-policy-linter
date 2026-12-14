import unittest

from policy_lint import lint as linter

GOOD = "Allow group app-readers to read object-family in compartment app-prod"
BAD_SUBJECT = "Allow any-user to read object-family in compartment app-prod"
BAD_ALL = "Allow group platform-admins to manage all-resources in tenancy"
WILDCARD = "Allow group app-writers to use bucket-* in compartment app-prod"
CONDITIONAL = "Allow group app-writers to use object-family in compartment app-prod where request.principal.group.name = 'app-writers'"


class TestParse(unittest.TestCase):
    def test_parses_all_parts(self):
        statement = linter.parse_statement(CONDITIONAL)
        self.assertEqual(statement["subject"], "group app-writers")
        self.assertEqual(statement["verb"], "use")
        self.assertEqual(statement["resource"], "object-family")
        self.assertEqual(statement["scope"], "compartment app-prod")
        self.assertEqual(statement["conditions"], "request.principal.group.name = 'app-writers'")

    def test_conditions_optional(self):
        self.assertIsNone(linter.parse_statement(GOOD)["conditions"])

    def test_whitespace_is_normalised(self):
        statement = linter.parse_statement("  Allow   group  a  to  read  bucket  in  compartment   b  ")
        self.assertEqual(statement["scope"], "compartment b")

    def test_rejects_garbage(self):
        with self.assertRaises(ValueError):
            linter.parse_statement("Allow group a to read bucket")

    def test_rejects_empty(self):
        with self.assertRaises(ValueError):
            linter.parse_statement("   ")


class TestSplit(unittest.TestCase):
    def test_drops_comments_and_blanks(self):
        text = "# comment\n\n" + GOOD + "\n   \n" + BAD_SUBJECT + "\n"
        self.assertEqual(linter.split_statements(text), [GOOD, BAD_SUBJECT])


class TestChecks(unittest.TestCase):
    def test_good_statement_passes(self):
        result = linter.lint(GOOD)
        self.assertTrue(result["passed"])
        self.assertEqual(result["findings"], [])

    def test_wildcard_subject(self):
        result = linter.lint(BAD_SUBJECT)
        self.assertFalse(result["passed"])
        self.assertEqual(result["findings"][0]["rule"], "wildcard-subject")

    def test_any_group_subject(self):
        self.assertFalse(linter.lint("Allow any-group to read bucket in compartment app-prod")["passed"])

    def test_manage_all_resources_is_critical(self):
        result = linter.lint(BAD_ALL)
        rules = [f["rule"] for f in result["findings"]]
        self.assertIn("manage-all-resources", rules)
        self.assertEqual(result["worst"], "critical")

    def test_tenancy_scope(self):
        rules = [f["rule"] for f in linter.lint("Allow group auditors to read bucket in tenancy")["findings"]]
        self.assertIn("tenancy-scope", rules)

    def test_tenancy_scope_without_conditions(self):
        rules = [f["rule"] for f in linter.lint("Allow group auditors to read bucket in tenancy")["findings"]]
        self.assertIn("no-conditions", rules)

    def test_wildcard_resource(self):
        self.assertFalse(linter.lint(WILDCARD)["passed"])

    def test_unknown_verb(self):
        rules = [f["rule"] for f in linter.lint("Allow group a to destroy bucket in compartment b")["findings"]]
        self.assertIn("unknown-verb", rules)

    def test_manage_without_conditions_is_low(self):
        result = linter.lint("Allow group app-writers to manage bucket in compartment app-prod")
        self.assertEqual(result["findings"][0]["severity"], "low")
        self.assertTrue(result["passed"])

    def test_principal_condition_hint(self):
        rules = [f["rule"] for f in linter.lint(CONDITIONAL)["findings"]]
        self.assertIn("principal-condition", rules)

    def test_parse_error_is_critical(self):
        result = linter.lint("Allow group a to read bucket")
        self.assertEqual(result["findings"][0]["rule"], "parse-error")
        self.assertFalse(result["passed"])

    def test_duplicate(self):
        result = linter.lint(GOOD + "\n" + GOOD)
        self.assertEqual([f["rule"] for f in result["findings"]], ["duplicate"])
        self.assertTrue(result["passed"])

    def test_counts_only_parsed_statements(self):
        result = linter.lint(GOOD + "\nnot a statement")
        self.assertEqual(result["statements"], 1)
        self.assertEqual(len(result["findings"]), 1)


class TestDocument(unittest.TestCase):
    def test_empty_document(self):
        result = linter.lint("")
        self.assertEqual(result["statements"], 0)
        self.assertTrue(result["passed"])
        self.assertIsNone(result["worst"])

    def test_sample_document_fails(self):
        result = linter.lint_file("samples/policy.txt")
        self.assertFalse(result["passed"])
        self.assertEqual(result["worst"], "critical")
        self.assertGreaterEqual(len(result["findings"]), 5)

    def test_worst_severity_tracks_findings(self):
        result = linter.lint(GOOD + "\n" + "Allow group a to destroy bucket in compartment b")
        self.assertEqual(result["worst"], "critical")


if __name__ == "__main__":
    unittest.main()
