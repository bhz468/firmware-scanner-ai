"""Tests for core utilities — scoring, cache, and data models."""

import pytest

from fwscan.utils.cache import cache_get, cache_set, file_sha256
from fwscan.utils.scoring import Finding, Severity, score_and_sort, summarize

# ---------------------------------------------------------------------------
# Finding & Severity
# ---------------------------------------------------------------------------


class TestSeverity:
    def test_ordering(self):
        """CRITICAL < HIGH < MEDIUM < LOW < INFO (lower value = worse)."""
        assert Severity.CRITICAL < Severity.HIGH
        assert Severity.HIGH < Severity.MEDIUM
        assert Severity.MEDIUM < Severity.LOW
        assert Severity.LOW < Severity.INFO

    def test_values(self):
        assert Severity.CRITICAL.value == 0
        assert Severity.INFO.value == 4


class TestFinding:
    def _make_finding(self, severity=Severity.HIGH, confidence=0.9):
        return Finding(
            finding_type="test",
            title="Test finding",
            description="A test",
            severity=severity,
            file_path="/tmp/test",
            confidence=confidence,
        )

    def test_risk_score_critical(self):
        """risk_score = SEVERITY_SCORES[severity] * confidence."""
        f = self._make_finding(severity=Severity.CRITICAL, confidence=1.0)
        assert f.risk_score == 10.0  # 10.0 * 1.0

    def test_risk_score_medium(self):
        f = self._make_finding(severity=Severity.MEDIUM, confidence=0.5)
        assert f.risk_score == 2.5  # 5.0 * 0.5

    def test_risk_score_low_confidence(self):
        f = self._make_finding(severity=Severity.CRITICAL, confidence=0.1)
        assert f.risk_score == pytest.approx(1.0)  # 10.0 * 0.1

    def test_default_optional_fields(self):
        f = self._make_finding()
        assert f.cve_id == ""
        assert f.cvss_score == 0.0
        assert f.remediation == ""
        assert f.metadata == {}


class TestScoreAndSort:
    def test_sorts_by_risk_score_descending(self):
        f_low = Finding(
            finding_type="test",
            title="low",
            description="",
            severity=Severity.LOW,
            file_path="/a",
            confidence=0.5,
        )
        f_crit = Finding(
            finding_type="test",
            title="crit",
            description="",
            severity=Severity.CRITICAL,
            file_path="/b",
            confidence=1.0,
        )
        f_med = Finding(
            finding_type="test",
            title="med",
            description="",
            severity=Severity.MEDIUM,
            file_path="/c",
            confidence=0.8,
        )
        sorted_findings = score_and_sort([f_low, f_crit, f_med])
        assert sorted_findings[0].title == "crit"
        assert sorted_findings[-1].title == "low"

    def test_empty_list(self):
        assert score_and_sort([]) == []


class TestSummarize:
    def test_counts_by_severity(self):
        findings = [
            Finding(
                finding_type="a", title="", description="", severity=Severity.CRITICAL, file_path="/x", confidence=1.0
            ),
            Finding(
                finding_type="b", title="", description="", severity=Severity.CRITICAL, file_path="/y", confidence=0.9
            ),
            Finding(finding_type="c", title="", description="", severity=Severity.LOW, file_path="/z", confidence=0.5),
        ]
        s = summarize(findings)
        assert s["CRITICAL"] == 2
        assert s["LOW"] == 1
        assert s["total"] == 3

    def test_empty(self):
        s = summarize([])
        assert s["total"] == 0


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------


class TestCache:
    def test_sha256_consistent(self, tmp_path):
        """Same file content → same hash."""
        f = tmp_path / "test.bin"
        f.write_bytes(b"hello firmware world")
        h1 = file_sha256(f)
        h2 = file_sha256(f)
        assert h1 == h2
        assert len(h1) == 64  # SHA-256 hex digest

    def test_sha256_different_content(self, tmp_path):
        f1 = tmp_path / "a.bin"
        f2 = tmp_path / "b.bin"
        f1.write_bytes(b"content A")
        f2.write_bytes(b"content B")
        assert file_sha256(f1) != file_sha256(f2)

    def test_cache_miss_returns_none(self):
        assert cache_get("nonexistent_hash_12345") is None

    def test_cache_roundtrip(self):
        findings = [
            Finding(
                finding_type="test",
                title="cached",
                description="desc",
                severity=Severity.HIGH,
                file_path="/test",
                confidence=0.9,
            ),
        ]
        test_hash = "test_hash_roundtrip_002"
        cache_set(test_hash, findings)
        result = cache_get(test_hash)
        assert result is not None
        assert len(result) == 1
        assert result[0].title == "cached"
