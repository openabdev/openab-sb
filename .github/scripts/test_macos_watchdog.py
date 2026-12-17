#!/usr/bin/env python3
"""Unit tests for Gate A and self-hosted-default macOS CI fallback watchdog (#83)."""

from __future__ import annotations

import datetime as dt
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import macos_watchdog as mw  # noqa: E402

REPO = "openabdev/openab-sb"
NOW = dt.datetime(2026, 12, 17, 12, 0, 0, tzinfo=dt.timezone.utc)


def make_pr(
    *,
    num: int = 999,
    state: str = "open",
    head_repo: str = REPO,
    assoc: str = "MEMBER",
    labels: list[str] | None = None,
    sha: str = "abc1234",
    updated_at: str = "2026-12-17T11:58:00Z",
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

    def test_watchdog_triggers_when_no_selfhosted_run_after_5m(self) -> None:
        pr_recent = make_pr(committed_at="2026-12-17T11:57:00Z")
        t_recent, _ = mw.needs_hosted_fallback(now=NOW, pr=pr_recent, repo=REPO, jobs=[])
        self.assertFalse(t_recent)

        pr_stale = make_pr(committed_at="2026-12-17T11:54:00Z")
        t_stale, _ = mw.needs_hosted_fallback(now=NOW, pr=pr_stale, repo=REPO, jobs=[])
        self.assertTrue(t_stale)

    def test_watchdog_skips_fork_and_already_ci_hosted_pr(self) -> None:
        jobs = [{"name": "macOS (Tart)", "status": "completed", "conclusion": "failure"}]
        fork_trigger, _ = mw.needs_hosted_fallback(now=NOW, pr=make_pr(head_repo="fork/repo"), repo=REPO, jobs=jobs)
        self.assertFalse(fork_trigger)

        hosted_trigger, _ = mw.needs_hosted_fallback(now=NOW, pr=make_pr(labels=["ci-hosted"]), repo=REPO, jobs=jobs)
        self.assertFalse(hosted_trigger)

    def test_cmd_watch_labels_ci_hosted_and_dispatches_hosted_fallback(self) -> None:
        class FakeGH:
            def __init__(self) -> None:
                self.posts: list[tuple[str, dict]] = []

            def request(self, method: str, path: str, body: dict | None = None):
                if method == "GET" and "/pulls?" in path:
                    return [make_pr(assoc="OWNER", sha="abc1234")]
                if method == "GET" and path.endswith("/commits/abc1234/status"):
                    return {
                        "statuses": [{
                            "context": "CI/macOS (self-hosted)",
                            "target_url": "https://github.com/openabdev/openab-sb/actions/runs/555",
                            "updated_at": "2026-12-17T11:59:00Z",
                        }]
                    }
                if method == "GET" and "/actions/runs/555/jobs" in path:
                    return {"jobs": [{"name": "macOS (Tart)", "status": "completed", "conclusion": "failure"}]}
                if method == "GET" and "macos-hosted-fallback.yml/runs" in path:
                    return {"workflow_runs": []}
                if method == "POST":
                    self.posts.append((path, body or {}))
                    return {}
                raise AssertionError(f"unexpected {method} {path}")

        gh = FakeGH()
        rc = mw.cmd_watch(gh, REPO)
        self.assertEqual(rc, 0)
        self.assertEqual(len(gh.posts), 2)
        self.assertEqual(
            gh.posts[0],
            (
                f"/repos/{REPO}/actions/workflows/macos-hosted-fallback.yml/dispatches",
                {"ref": "main", "inputs": {"pr_number": "999", "head_sha": "abc1234"}},
            ),
        )
        self.assertEqual(gh.posts[1], (f"/repos/{REPO}/issues/999/labels", {"labels": ["ci-hosted"]}))

    def test_verify_hosted_pr_allows_ci_hosted_and_enforces_gate_a_and_sha(self) -> None:
        ok, reason = mw.verify_hosted_pr(make_pr(labels=["ci-hosted"], assoc="COLLABORATOR", sha="abc1234"), REPO, "abc1234")
        self.assertTrue(ok, reason)

        ok_fork, _ = mw.verify_hosted_pr(make_pr(head_repo="fork/openab-sb", labels=["ci-hosted"]), REPO, "abc1234")
        self.assertFalse(ok_fork)

        ok_ext, _ = mw.verify_hosted_pr(make_pr(assoc="NONE", labels=["ci-hosted"]), REPO, "abc1234")
        self.assertFalse(ok_ext)

        ok_sha, _ = mw.verify_hosted_pr(make_pr(labels=["ci-hosted"], sha="newsha"), REPO, "oldsha")
        self.assertFalse(ok_sha)

    def test_gate_failure_and_run_name_fallback_when_status_has_no_run_id(self) -> None:
        gate_fail_jobs = [{"name": "Re-verify Gate A & SHA binding", "status": "completed", "conclusion": "failure"}]
        trigger, reason = mw.needs_hosted_fallback(now=NOW, pr=make_pr(), repo=REPO, jobs=gate_fail_jobs)
        self.assertTrue(trigger)
        self.assertIn("Re-verify Gate A & SHA binding", reason)

        class FakeGH:
            def __init__(self) -> None:
                self.posts: list[tuple[str, dict]] = []

            def request(self, method: str, path: str, body: dict | None = None):
                if method == "GET" and "/pulls?" in path:
                    return [make_pr(num=777, assoc="OWNER", sha="feedbeef")]
                if method == "GET" and path.endswith("/commits/feedbeef/status"):
                    return {
                        "statuses": [{
                            "context": "CI/macOS (self-hosted)",
                            "target_url": "https://github.com/openabdev/openab-sb/actions/workflows/macos-selfhosted.yml",
                            "updated_at": "2026-12-17T11:59:00Z",
                        }]
                    }
                if method == "GET" and "macos-selfhosted.yml/runs" in path:
                    return {
                        "workflow_runs": [{
                            "id": 888,
                            "display_title": "macOS self-hosted PR #777 (feedbeef)",
                        }]
                    }
                if method == "GET" and "/actions/runs/888/jobs" in path:
                    return {"jobs": gate_fail_jobs}
                if method == "GET" and "macos-hosted-fallback.yml/runs" in path:
                    return {"workflow_runs": []}
                if method == "POST":
                    self.posts.append((path, body or {}))
                    return {}
                raise AssertionError(f"unexpected {method} {path}")

        gh = FakeGH()
        self.assertEqual(mw.cmd_watch(gh, REPO), 0)
        self.assertEqual(len(gh.posts), 2)
        self.assertIn("/dispatches", gh.posts[0][0])

    def test_z_suffix_timestamps_and_dispatch_ts_precedence(self) -> None:
        jobs_z = [{"name": "macOS (Tart)", "status": "queued", "created_at": "2026-12-17T11:54:00Z"}]
        trigger_z, _ = mw.needs_hosted_fallback(now=NOW, pr=make_pr(), repo=REPO, jobs=jobs_z)
        self.assertTrue(trigger_z)

        pr_commented = make_pr(updated_at="2026-12-17T11:59:30Z")
        t_disp, _ = mw.needs_hosted_fallback(
            now=NOW,
            pr=pr_commented,
            repo=REPO,
            jobs=[],
            dispatch_ts="2026-12-17T11:54:00Z",
        )
        self.assertTrue(t_disp)

    def test_cmd_watch_isolates_post_errors_and_does_not_strand_on_dispatch_failure(self) -> None:
        class FailingFirstGH:
            def __init__(self) -> None:
                self.posts: list[tuple[str, dict]] = []

            def request(self, method: str, path: str, body: dict | None = None):
                if method == "GET" and "/pulls?" in path:
                    return [
                        make_pr(num=101, assoc="OWNER", sha="sha101"),
                        make_pr(num=102, assoc="OWNER", sha="sha102"),
                    ]
                if method == "GET" and path.endswith("/commits/sha101/status"):
                    return {"statuses": [{"context": "CI/macOS (self-hosted)", "target_url": "https://github.com/openabdev/openab-sb/actions/runs/601"}]}
                if method == "GET" and path.endswith("/commits/sha102/status"):
                    return {"statuses": [{"context": "CI/macOS (self-hosted)", "target_url": "https://github.com/openabdev/openab-sb/actions/runs/602"}]}
                if method == "GET" and "/actions/runs/601/jobs" in path:
                    return {"jobs": [{"name": "macOS (Tart)", "status": "completed", "conclusion": "failure"}]}
                if method == "GET" and "/actions/runs/602/jobs" in path:
                    return {"jobs": [{"name": "macOS (Tart)", "status": "completed", "conclusion": "failure"}]}
                if method == "GET" and "macos-hosted-fallback.yml/runs" in path:
                    return {"workflow_runs": []}
                if method == "POST":
                    if body and body.get("inputs", {}).get("pr_number") == "101":
                        raise RuntimeError("simulated dispatch 500")
                    self.posts.append((path, body or {}))
                    return {}
                raise AssertionError(f"unexpected {method} {path}")

        gh = FailingFirstGH()
        rc = mw.cmd_watch(gh, REPO)
        self.assertEqual(rc, 1)
        self.assertEqual(len(gh.posts), 2)
        self.assertEqual(
            gh.posts[0],
            (
                f"/repos/{REPO}/actions/workflows/macos-hosted-fallback.yml/dispatches",
                {"ref": "main", "inputs": {"pr_number": "102", "head_sha": "sha102"}},
            ),
        )
        self.assertEqual(gh.posts[1], (f"/repos/{REPO}/issues/102/labels", {"labels": ["ci-hosted"]}))

    def test_h1_legacy_pr_with_ci_yml_check_run_is_skipped(self) -> None:
        class LegacyGH:
            def __init__(self) -> None:
                self.posts: list[tuple[str, dict]] = []

            def request(self, method: str, path: str, body: dict | None = None):
                if method == "GET" and "/pulls?" in path:
                    return [make_pr(num=356, assoc="COLLABORATOR", sha="f62c46e", updated_at="2026-12-17T10:00:00Z")]
                if method == "GET" and path.endswith("/commits/f62c46e/status"):
                    return {"statuses": []}
                if method == "GET" and "macos-selfhosted.yml/runs" in path:
                    return {"workflow_runs": []}
                if method == "GET" and path.endswith("/commits/f62c46e/check-runs?per_page=50"):
                    return {"check_runs": [{"name": "test-macos", "status": "completed", "conclusion": "success"}]}
                if method == "POST":
                    self.posts.append((path, body or {}))
                    return {}
                raise AssertionError(f"unexpected {method} {path}")

        gh = LegacyGH()
        self.assertEqual(mw.cmd_watch(gh, REPO), 0)
        self.assertEqual(gh.posts, [])

    def test_h2_label_failure_does_not_redispatch_and_continues_loop(self) -> None:
        class LabelFailGH:
            def __init__(self) -> None:
                self.dispatches: list[tuple[int, str]] = []
                self.labels: list[int] = []

            def request(self, method: str, path: str, body: dict | None = None):
                if method == "GET" and "/pulls?" in path:
                    return [
                        make_pr(num=201, assoc="OWNER", sha="sha201"),
                        make_pr(num=202, assoc="OWNER", sha="sha202"),
                    ]
                if method == "GET" and "/commits/sha201/status" in path:
                    return {"statuses": [{"context": "CI/macOS (self-hosted)", "target_url": "https://github.com/openabdev/openab-sb/actions/runs/701"}]}
                if method == "GET" and "/commits/sha202/status" in path:
                    return {"statuses": [{"context": "CI/macOS (self-hosted)", "target_url": "https://github.com/openabdev/openab-sb/actions/runs/702"}]}
                if method == "GET" and "/actions/runs/701/jobs" in path:
                    return {"jobs": [{"name": "macOS (Tart)", "status": "completed", "conclusion": "failure"}]}
                if method == "GET" and "/actions/runs/702/jobs" in path:
                    return {"jobs": [{"name": "macOS (Tart)", "status": "completed", "conclusion": "failure"}]}
                if method == "GET" and "macos-hosted-fallback.yml/runs" in path:
                    runs = []
                    for pnum, sha in self.dispatches:
                        runs.append({
                            "id": 9000 + pnum,
                            "display_title": f"macOS hosted fallback PR #{pnum} ({sha})",
                            "status": "in_progress",
                            "conclusion": None,
                        })
                    return {"workflow_runs": runs}
                if method == "POST" and "/dispatches" in path:
                    inputs = (body or {}).get("inputs", {})
                    self.dispatches.append((int(inputs["pr_number"]), inputs["head_sha"]))
                    return {}
                if method == "POST" and "/labels" in path:
                    pnum = int(path.split("/issues/")[1].split("/")[0])
                    if pnum == 201:
                        raise RuntimeError("simulated label 403")
                    self.labels.append(pnum)
                    return {}
                raise AssertionError(f"unexpected {method} {path}")

        gh = LabelFailGH()
        self.assertEqual(mw.cmd_watch(gh, REPO), 1)
        self.assertEqual(gh.dispatches, [(201, "sha201"), (202, "sha202")])
        self.assertEqual(gh.labels, [202])

        self.assertEqual(mw.cmd_watch(gh, REPO), 1)
        self.assertEqual(gh.dispatches.count((201, "sha201")), 1)

    def test_h3_no_run_timer_ignores_comment_updated_at_and_uses_commit_ts(self) -> None:
        pr_commented = make_pr(
            updated_at=(NOW - dt.timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            committed_at=(NOW - dt.timedelta(minutes=60)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
        trigger, reason = mw.needs_hosted_fallback(now=NOW, pr=pr_commented, repo=REPO, jobs=[], dispatch_ts=None)
        self.assertTrue(trigger, reason)

    def test_full_chain_cmd_watch_queued_and_no_run_paths(self) -> None:
        stale_ts = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")

        class FullChainGH:
            def __init__(self) -> None:
                self.posts: list[tuple[str, dict]] = []

            def request(self, method: str, path: str, body: dict | None = None):
                if method == "GET" and "/pulls?" in path:
                    return [
                        make_pr(num=301, assoc="OWNER", sha="sha301"),
                        make_pr(num=302, assoc="OWNER", sha="sha302", updated_at=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
                    ]
                if method == "GET" and "/commits/sha301/status" in path:
                    return {"statuses": [{"context": "CI/macOS (self-hosted)", "target_url": "https://github.com/openabdev/openab-sb/actions/runs/801"}]}
                if method == "GET" and "/actions/runs/801/jobs" in path:
                    return {"jobs": [{"name": "macOS (Tart)", "status": "queued", "created_at": stale_ts}]}
                if method == "GET" and "/commits/sha302/status" in path:
                    return {"statuses": []}
                if method == "GET" and "macos-selfhosted.yml/runs" in path:
                    return {"workflow_runs": []}
                if method == "GET" and "/commits/sha302/check-runs" in path:
                    return {"check_runs": []}
                if method == "GET" and path.endswith("/commits/sha302"):
                    return {"commit": {"committer": {"date": stale_ts}}}
                if method == "GET" and "macos-hosted-fallback.yml/runs" in path:
                    return {"workflow_runs": []}
                if method == "POST":
                    self.posts.append((path, body or {}))
                    return {}
                raise AssertionError(f"unexpected {method} {path}")

        gh = FullChainGH()
        self.assertEqual(mw.cmd_watch(gh, REPO), 0)
        self.assertEqual(len(gh.posts), 4)
        self.assertIn("/dispatches", gh.posts[0][0])
        self.assertIn("/issues/301/labels", gh.posts[1][0])
        self.assertIn("/dispatches", gh.posts[2][0])
        self.assertIn("/issues/302/labels", gh.posts[3][0])

    def test_non_terminal_legacy_check_runs_still_reach_fallback(self) -> None:
        stale_ts = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fixtures = [
            {"name": "test-macos", "status": "in_progress", "conclusion": None},
            {"name": "test-macos", "status": "completed", "conclusion": "cancelled"},
        ]
        for cr in fixtures:
            class NonTerminalLegacyGH:
                def __init__(self, check_run: dict) -> None:
                    self.check_run = check_run
                    self.posts: list[tuple[str, dict]] = []

                def request(self, method: str, path: str, body: dict | None = None):
                    if method == "GET" and "/pulls?" in path:
                        return [make_pr(num=401, assoc="OWNER", sha="sha401")]
                    if method == "GET" and path.endswith("/commits/sha401/status"):
                        return {"statuses": []}
                    if method == "GET" and "macos-selfhosted.yml/runs" in path:
                        return {"workflow_runs": []}
                    if method == "GET" and path.endswith("/commits/sha401/check-runs?per_page=50"):
                        return {"check_runs": [self.check_run]}
                    if method == "GET" and path.endswith("/commits/sha401"):
                        return {"commit": {"committer": {"date": stale_ts}}}
                    if method == "GET" and "macos-hosted-fallback.yml/runs" in path:
                        return {"workflow_runs": []}
                    if method == "POST":
                        self.posts.append((path, body or {}))
                        return {}
                    raise AssertionError(f"unexpected {method} {path}")

            gh = NonTerminalLegacyGH(cr)
            self.assertEqual(mw.cmd_watch(gh, REPO), 0)
            self.assertEqual(len(gh.posts), 2, f"expected dispatch+label for {cr}")
            self.assertIn("/dispatches", gh.posts[0][0])
            self.assertIn("/issues/401/labels", gh.posts[1][0])

    def test_failed_fallback_status_reconciles_label_without_redispatch(self) -> None:
        class FailedFallbackGH:
            def __init__(self) -> None:
                self.dispatches: list[tuple[str, dict]] = []
                self.labels: list[tuple[str, dict]] = []

            def request(self, method: str, path: str, body: dict | None = None):
                if method == "GET" and "/pulls?" in path:
                    return [make_pr(num=501, assoc="OWNER", sha="sha501", labels=[])]
                if method == "GET" and path.endswith("/commits/sha501/status"):
                    return {
                        "statuses": [
                            {
                                "context": "CI/macOS (self-hosted)",
                                "target_url": "https://github.com/openabdev/openab-sb/actions/runs/901",
                            },
                            {
                                "context": "CI/macOS (hosted fallback)",
                                "state": "failure",
                                "target_url": "https://github.com/openabdev/openab-sb/actions/runs/902",
                            },
                        ]
                    }
                if method == "GET" and "/actions/runs/901/jobs" in path:
                    return {"jobs": [{"name": "macOS (Tart)", "status": "completed", "conclusion": "failure"}]}
                if method == "GET" and "macos-hosted-fallback.yml/runs" in path:
                    return {
                        "workflow_runs": [{
                            "id": 902,
                            "display_title": "macOS hosted fallback PR #501 (sha501)",
                            "status": "completed",
                            "conclusion": "failure",
                        }]
                    }
                if method == "POST" and "/dispatches" in path:
                    self.dispatches.append((path, body or {}))
                    return {}
                if method == "POST" and "/labels" in path:
                    self.labels.append((path, body or {}))
                    return {}
                raise AssertionError(f"unexpected {method} {path}")

        gh = FailedFallbackGH()
        self.assertEqual(mw.cmd_watch(gh, REPO), 0)
        self.assertEqual(gh.dispatches, [])
        self.assertEqual(gh.labels, [(f"/repos/{REPO}/issues/501/labels", {"labels": ["ci-hosted"]})])


if __name__ == "__main__":
    unittest.main()
