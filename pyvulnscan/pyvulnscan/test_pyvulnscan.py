"""
test_pyvulnscan.py - Quick self-checks for PyVulnScan's own logic.

How to run:
    python -m unittest -v

These tests do NOT need Bandit, Semgrep, or detect-secrets installed. They
feed small hand-written examples of each scanner's output into the tool and
check that the combining, scoring, and grading come out right.
"""

import os
import unittest

from combine import combine
from rules import categorize, extract_cwe_ids, severity_for
from scanners import Finding, parse_bandit, parse_detect_secrets, parse_semgrep
from scoring import calculate_score, letter_grade


def make(severity, line=1, category="other", tool="bandit", file="app.py"):
    return Finding(tool=tool, rule="X", file=os.path.abspath(file), line=line,
                   category=category, severity=severity, message="")


class ScoringTests(unittest.TestCase):
    def test_no_problems_is_100_and_a_plus(self):
        self.assertEqual(calculate_score([]), 100)
        self.assertEqual(letter_grade(100)[0], "A+")

    def test_example_from_the_proposal(self):
        # One High and two Low problems: 100 - 10 - 2 - 2 = 86, which is a B.
        findings = [make("High", 1), make("Low", 2), make("Low", 3)]
        self.assertEqual(calculate_score(findings), 86)
        self.assertEqual(letter_grade(86)[0], "B")

    def test_score_never_goes_below_zero(self):
        findings = [make("High", line) for line in range(1, 30)]
        self.assertEqual(calculate_score(findings), 0)

    def test_grade_boundaries(self):
        expected = {100: "A+", 99: "A", 90: "A", 89: "B", 75: "B",
                    74: "C", 60: "C", 59: "F", 0: "F"}
        for score, grade in expected.items():
            self.assertEqual(letter_grade(score)[0], grade, "score %d" % score)


class CombineTests(unittest.TestCase):
    def test_same_problem_from_two_scanners_counts_once(self):
        findings = [
            make("High", 12, "sql_injection", tool="bandit"),
            make("High", 12, "sql_injection", tool="semgrep"),
        ]
        merged = combine(findings)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].tools, ["bandit", "semgrep"])
        self.assertEqual(calculate_score(merged), 90)

    def test_different_lines_are_kept_separate(self):
        findings = [make("High", 12, "sql_injection"), make("High", 20, "sql_injection")]
        self.assertEqual(len(combine(findings)), 2)

    def test_worst_problems_are_listed_first(self):
        merged = combine([make("Low", 1), make("High", 2), make("Medium", 3)])
        self.assertEqual([f.severity for f in merged], ["High", "Medium", "Low"])

    def test_non_python_files_are_ignored(self):
        self.assertEqual(combine([make("High", file="notes.txt")]), [])


class CategoryTests(unittest.TestCase):
    def test_bandit_rule_ids(self):
        self.assertEqual(categorize("B608"), "sql_injection")
        self.assertEqual(categorize("B701"), "xss")
        self.assertEqual(categorize("B105"), "hardcoded_secret")
        self.assertEqual(categorize("B324"), "weak_password_security")
        self.assertEqual(categorize("B201"), "insecure_settings")

    def test_cwe_numbers(self):
        self.assertEqual(categorize("some.rule", [89]), "sql_injection")
        self.assertEqual(categorize("some.rule", [79]), "xss")
        self.assertEqual(categorize("some.rule", [798]), "hardcoded_secret")

    def test_semgrep_rule_names(self):
        self.assertEqual(categorize("python.flask.security.audit.render-template-string"), "xss")
        self.assertEqual(categorize("python.lang.security.insecure-hash-algorithms-md5"),
                         "weak_password_security")

    def test_unknown_rules_go_to_other(self):
        self.assertEqual(categorize("B104", [605], "hardcoded_bind_all_interfaces"), "other")

    def test_cwe_formats(self):
        self.assertEqual(extract_cwe_ids({"id": 89, "link": "..."}), [89])
        self.assertEqual(extract_cwe_ids(["CWE-79: Cross-site Scripting"]), [79])
        self.assertEqual(extract_cwe_ids(None), [])

    def test_severity_is_fixed_per_category(self):
        self.assertEqual(severity_for("sql_injection", "Low"), "High")
        self.assertEqual(severity_for("insecure_settings", "High"), "Low")
        self.assertEqual(severity_for("other", "Medium"), "Medium")


class ParserTests(unittest.TestCase):
    def test_bandit_output(self):
        data = {"results": [{
            "filename": "app.py", "line_number": 7, "test_id": "B608",
            "test_name": "hardcoded_sql_expressions", "issue_severity": "MEDIUM",
            "issue_cwe": {"id": 89}, "issue_text": "Possible SQL injection vector.",
        }]}
        finding = parse_bandit(data)[0]
        self.assertEqual((finding.line, finding.category, finding.severity),
                         (7, "sql_injection", "High"))

    def test_semgrep_output(self):
        data = {"results": [{
            "check_id": "python.flask.security.audit.render-template-string",
            "path": "app.py", "start": {"line": 15, "col": 5},
            "extra": {"message": "Found a template\n created with string formatting.",
                      "severity": "WARNING",
                      "metadata": {"cwe": ["CWE-96: Static Code Injection"]}},
        }]}
        finding = parse_semgrep(data)[0]
        self.assertEqual((finding.line, finding.category, finding.severity),
                         (15, "xss", "High"))
        self.assertNotIn("\n", finding.message)

    def test_detect_secrets_output(self):
        data = {"results": {"config.py": [
            {"type": "Secret Keyword", "filename": "config.py", "line_number": 3},
            {"type": "AWS Access Key", "filename": "config.py", "line_number": 9},
        ]}}
        findings = parse_detect_secrets(data)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.category == "hardcoded_secret" for f in findings))

    def test_empty_output(self):
        self.assertEqual(parse_bandit({}), [])
        self.assertEqual(parse_semgrep({"results": []}), [])
        self.assertEqual(parse_detect_secrets({"results": {}}), [])


if __name__ == "__main__":
    unittest.main()
