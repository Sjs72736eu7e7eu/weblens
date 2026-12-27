import unittest

from weblens.model import Finding, Severity, grade_for, score_findings, sort_findings


class ModelTests(unittest.TestCase):
    def test_score_penalizes_by_severity(self):
        findings = [
            Finding(id="a", title="A", severity=Severity.CRITICAL, description=""),
            Finding(id="b", title="B", severity=Severity.HIGH, description=""),
            Finding(id="c", title="C", severity=Severity.MEDIUM, description=""),
        ]
        self.assertEqual(score_findings(findings), 100 - 25 - 12 - 6)

    def test_score_never_goes_below_zero(self):
        findings = [Finding(id=str(i), title="x", severity=Severity.CRITICAL, description="") for i in range(10)]
        self.assertEqual(score_findings(findings), 0)

    def test_info_does_not_reduce_score(self):
        findings = [Finding(id="a", title="A", severity=Severity.INFO, description="")]
        self.assertEqual(score_findings(findings), 100)

    def test_grades(self):
        self.assertEqual(grade_for(100), "A")
        self.assertEqual(grade_for(90), "A")
        self.assertEqual(grade_for(89), "B")
        self.assertEqual(grade_for(79), "C")
        self.assertEqual(grade_for(69), "D")
        self.assertEqual(grade_for(59), "E")
        self.assertEqual(grade_for(49), "F")

    def test_sort_findings_orders_by_severity(self):
        findings = [
            Finding(id="low", title="low", severity=Severity.LOW, description=""),
            Finding(id="critical", title="critical", severity=Severity.CRITICAL, description=""),
            Finding(id="medium", title="medium", severity=Severity.MEDIUM, description=""),
            Finding(id="info", title="info", severity=Severity.INFO, description=""),
            Finding(id="high", title="high", severity=Severity.HIGH, description=""),
        ]
        ordered = [f.id for f in sort_findings(findings)]
        self.assertEqual(ordered, ["critical", "high", "medium", "low", "info"])

    def test_finding_round_trip(self):
        finding = Finding(
            id="x",
            title="X",
            severity=Severity.HIGH,
            description="desc",
            remediation="fix",
            evidence="ev",
            url="https://example.com/",
            check="headers",
        )
        self.assertEqual(Finding.from_dict(finding.to_dict()), finding)
