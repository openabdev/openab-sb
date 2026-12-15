#!/usr/bin/env python3
"""Unit tests for Gate A and self-hosted-default macOS CI fallback watchdog."""

from __future__ import annotations

import datetime as dt
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import macos_watchdog as mw  # noqa: E402

REPO = "openabdev/openab-sb"
NOW = dt.datetime(2026, 12, 15, 12, 0, 0, tzinfo=dt.timezone.utc)


def make_pr(
    *,
    num: int = 999,
    state: str = "open",
    head_repo: str = REPO,
    assoc: str = "MEMBER",
    labels: list[str] | None = None,
    sha: str = "abc1234",
    updated_at: str = "2026-12-15T11:58:00Z",
    committed_at: str | None = None,
) -> dict:
    head: dict = {"repo": {"full_name": head_repo}, "sha": sha}
    if committed_at is not None:
        head["committed_at"] = committed_at
    return {
        "number": num,
        "state": state,
        "head": head,
        "author_association": assoc,
        "labels": [{"name": n} for n in (labels or [])],
        "updated_at": updated_at,
    }


class MacosWatchdogTests(unittest.TestCase):
    def test_gate_a_accepts_same_repo_trusted_without_label_and_exact_sha(self) -> None:
        pr = make_pr(assoc="COLLABORATOR", labels=[], sha="deadbeef")
        ok, reason = mw.verify_dispatch_pr(pr, REPO, "deadbeef")
        self.assertTrue(ok, reason)

    def test_gate_a_rejects_fork_pr_and_untrusted_author(self) -> None:
        pr = make_pr(head_repo="contributor/openab-sb")
        ok, reason = mw.verify_dispatch_pr(pr, REPO, "abc1234")
        self.assertFalse(ok)
        self.assertIn("fork PR rejected", reason)

        for ext_assoc in ("NONE", "FIRST_TIME_CONTRIBUTOR"):
            ok2, _ = mw.verify_dispatch_pr(make_pr(assoc=ext_assoc), REPO, "abc1234")
            self.assertFalse(ok2)

    def test_gate_a_rejects_ci_hosted_override_and_stale_sha(self) -> None:
        pr_hosted = make_pr(labels=["ci-hosted"], sha="abc1234")
        ok, reason = mw.verify_dispatch_pr(pr_hosted, REPO, "abc1234")
        self.assertFalse(ok)
        self.assertIn("ci-hosted", reason)

        pr = make_pr(sha="newsha999")
        ok2, reason2 = mw.verify_dispatch_pr(pr, REPO, "oldsha000")
        self.assertFalse(ok2)
        self.assertIn("SHA mismatch", reason2)

    def test_verify_hosted_allows_ci_hosted_label(self) -> None:
        pr = make_pr(labels=["ci-hosted"], sha="abc1234")
        ok, reason = mw.verify_hosted_pr(pr, REPO, "abc1234")
        self.assertTrue(ok, reason)

    def test_watchdog_triggers_hosted_fallback_on_selfhosted_failure_or_cancelled(self) -> None:
        pr = make_pr()
        for conclusion in ("failure", "cancelled", "timed_out"):
            jobs = [{"name": "macOS (Tart)", "status": "completed", "conclusion": conclusion}]
            trigger, _ = mw.needs_hosted_fallback(now=NOW, pr=pr, repo=REPO, jobs=jobs)
            self.assertTrue(trigger)

    def test_watchdog_triggers_on_tart_queued_over_5m_and_ignores_under_5m(self) -> None:
        pr = make_pr()
        too_short = [{"name": "macOS (Tart)", "status": "queued", "created_at": (NOW - dt.timedelta(minutes=4)).isoformat()}]
        trigger_short, _ = mw.needs_hosted_fallback(now=NOW, pr=pr, repo=REPO, jobs=too_short)
        self.assertFalse(trigger_short)

        too_long = [{"name": "macOS (Tart)", "status": "queued", "created_at": (NOW - dt.timedelta(minutes=6)).isoformat()}]
        trigger_long, _ = mw.needs_hosted_fallback(now=NOW, pr=pr, repo=REPO, jobs=too_long)
        self.assertTrue(trigger_long)

    def test_legacy_hosted_check_skips_pre_flip_prs(self) -> None:
        checks = [{"name": "test (macos-15)", "status": "completed", "conclusion": "success"}]
        self.assertTrue(mw.has_legacy_hosted_check(checks))


if __name__ == "__main__":
    unittest.main()
