#!/usr/bin/env python3
"""Tests of judge.py on hand-written results: python3 harness/test_judge.py

They run judge.py as the judge does, as a human pull request with build and
cargo test passing, so only nginx-tests results and "twinx check" decide.
access_log_variables.t is a file of stage 1, map.t of a later stage.
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

JUDGE = Path(__file__).resolve().parent / "judge.py"
UNKNOWN = 'unknown directive "unknown_directive", perhaps from a third-party module'
DONE = "access_log_variables.t"  # stage 1
OPEN = "map.t"  # not in stage 1


def results(tests, checks=None, name=DONE):
    file = {"tests": tests}
    if checks is not None:
        file["checks"] = checks
    return {"files": {name: file}}


def check(notes=(), exit=0):
    return {"notes": list(notes) + ["read 1 included file"], "exit": exit}


class Judge(unittest.TestCase):
    def judge(self, pr, nginx=None, stage=2):
        nginx = nginx or {"files": {DONE: {"tests": {"1 - get": "ok", "2 - head": "ok"}},
                                    OPEN: {"tests": {"1 - map": "ok"}}}}
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            for name, data in (("nginx", nginx), ("pr", pr)):
                (tmp / f"{name}.json").write_text(json.dumps(data))
            run = subprocess.run(
                [sys.executable, str(JUDGE), "--branch", "human", "--base", "0" * 40, "--head", "1" * 40,
                 "--build", "success", "--test", "success", "--stage", str(stage),
                 "--reference", str(tmp / "nginx.json"), "--results", str(tmp / "pr.json"),
                 "--verdict", str(tmp / "verdict.json"), "--comment", str(tmp / "comment.md")],
                capture_output=True, text=True,
            )
            verdict = json.loads((tmp / "verdict.json").read_text())
            self.assertEqual(run.returncode, 0 if verdict["passed"] else 1)
            return verdict, (tmp / "comment.md").read_text()

    def test_completed_stage_subtest_that_fails_fails(self):
        verdict, comment = self.judge(results({"1 - get": "ok", "2 - head": "not ok"}))
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["problems"], [f"subtests of completed stages fail: {DONE} (2)"])
        self.assertIn("## judge: fail", comment)

    def test_completed_stage_file_missing_fails(self):
        verdict, _ = self.judge({"files": {}})
        self.assertEqual(verdict["problems"], [f"subtests of completed stages fail: {DONE} (1, 2)"])

    def test_open_stage_file_may_fail(self):
        pr = results({"1 - get": "ok", "2 - head": "ok"})
        pr["files"][OPEN] = {"tests": {"1 - map": "not ok"}}
        verdict, comment = self.judge(pr)
        self.assertTrue(verdict["passed"])
        self.assertEqual(verdict["completed_stages"], [1])
        self.assertEqual(verdict["failing"], [OPEN])
        self.assertIn("completed stages (1)", comment)

    def test_subtest_nginx_fails_is_not_expected(self):
        nginx = {"files": {DONE: {"tests": {"1 - get": "ok", "2 - head": "not ok"}}}}
        verdict, _ = self.judge(results({"1 - get": "ok", "2 - head": "not ok"}), nginx)
        self.assertTrue(verdict["passed"])

    def test_without_nginx_results_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = subprocess.run(
                [sys.executable, str(JUDGE), "--branch", "human", "--base", "0" * 40, "--head", "1" * 40,
                 "--build", "success", "--test", "success", "--stage", "2",
                 "--reference", str(Path(tmp) / "absent.json"),
                 "--verdict", str(Path(tmp) / "v.json"), "--comment", str(Path(tmp) / "c.md")],
                capture_output=True, text=True)
            self.assertEqual(run.returncode, 1)
            self.assertIn("nginx-tests did not run against nginx",
                          json.loads((Path(tmp) / "v.json").read_text())["problems"])

    def test_check_findings_are_recorded_not_judged(self):
        verdict, comment = self.judge(results({"1 - get": "ok", "2 - head": "ok"},
                                              [check([f"%%TESTDIR%%/nginx.conf:7: {UNKNOWN}"], 1)]))
        self.assertTrue(verdict["passed"])
        self.assertEqual(verdict["checks"], [f"{DONE}: %%TESTDIR%%/nginx.conf:7: {UNKNOWN}",
                                             f"{DONE}: exit 1, %%TESTDIR%%/nginx.conf:7: {UNKNOWN}"])
        self.assertIn("recorded, not judged", comment)

    def test_clean_passes(self):
        verdict, comment = self.judge(results({"1 - get": "ok", "2 - head": "ok"}, [check()]))
        self.assertTrue(verdict["passed"])
        self.assertNotIn("twinx check", comment)


if __name__ == "__main__":
    unittest.main()
