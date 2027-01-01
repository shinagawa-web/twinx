#!/usr/bin/env python3

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path
from unittest import mock

CI = Path(__file__).resolve().parent / "ci.py"
sys.path.insert(0, str(CI.parent))
import same_as_main
import run_tests
import nginx_not_passing
import release_counts
import vendored_advisories
import vendored_crates
DONE = "access_log_variables.t"
OPEN = "map.t"


def results(tests, name=DONE):
    return {"files": {name: {"tests": tests}}}


MAIN_STATES = {DONE: "judged", OPEN: "pending"}


def toml(text):
    return True, text.encode()


def write_harness(path, states, extra=()):
    lines = [f"{state} = {json.dumps(sorted(n for n, s in states.items() if s == state))}"
             for state in ("judged", "pending")]
    (path / "tests.toml").write_text("\n".join(lines) + "\n")
    directory = path / "nginx-tests" / "extra"
    for name, state in extra:
        place = directory if state == "judged" else directory / state
        place.mkdir(parents=True, exist_ok=True)
        (place / name).write_text("test")
        if state == "out":
            (place / name).with_suffix(".reason").write_text("why")


def run_ci(test, pr, records=None, extra=(), branch="human", pr_states=None, main_extra=()):
    if pr_states is None:
        pr_states = {"states": {**MAIN_STATES, **{n: s for n, s in main_extra}}, "files": []}
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "harness").mkdir()
        write_harness(tmp / "harness", MAIN_STATES, main_extra)
        (tmp / "harness" / "nginx-not-passing").mkdir()
        for name, record in (records or {}).items():
            (tmp / "harness" / "nginx-not-passing" / f"{name}.json").write_text(json.dumps(record))
        for name, data in (("pr", pr), ("pr-states", pr_states)):
            (tmp / f"{name}.json").write_text(json.dumps(data))
        run = subprocess.run(
            [sys.executable, str(CI), "--branch", branch, "--base", "0" * 40, "--head", "1" * 40,
             "--build", "success", "--test", "success", "--harness", str(tmp / "harness"),
             "--pr-states", str(tmp / "pr-states.json"),
             "--results", str(tmp / "pr.json"),
             "--verdict", str(tmp / "verdict.json"), "--comment", str(tmp / "comment.md"), *extra],
            capture_output=True, text=True,
        )
        verdict = json.loads((tmp / "verdict.json").read_text())
        test.assertEqual(run.returncode, 0 if verdict["passed"] else 1)
        return verdict, (tmp / "comment.md").read_text()


class Verdict(unittest.TestCase):
    def run_ci(self, pr, records=None, extra=(), branch="human"):
        return run_ci(self, pr, records, extra, branch)

    def test_the_branch_name_sets_no_role(self):
        for branch in ("claude/fix-get", "claude/other", "feature"):
            for extra in ((), ("--docs-only",)):
                verdict, comment = self.run_ci(results({"1 - get": "ok", "2 - head": "ok"}),
                                              extra=extra, branch=branch)
                self.assertTrue(verdict["passed"], (branch, extra))
                self.assertEqual(verdict["branch"], branch)
                self.assertNotIn("role", verdict)
                self.assertNotIn("target", verdict)
                self.assertNotIn("Role:", comment)

    def test_judged_subtest_that_fails_fails(self):
        verdict, comment = self.run_ci(results({"1 - get": "ok", "2 - head": "not ok"}))
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["problems"], [f"subtests of judged files fail: {DONE} (2)"])
        self.assertIn("## ci: fail", comment)

    def test_judged_file_missing_fails(self):
        verdict, _ = self.run_ci({"files": {}})
        self.assertEqual(verdict["problems"], [f"subtests of judged files fail: {DONE} (not in twinx's results)"])

    def test_pending_file_may_fail(self):
        pr = results({"1 - get": "ok", "2 - head": "ok"})
        pr["files"][OPEN] = {"tests": {"1 - map": "not ok"}}
        verdict, comment = self.run_ci(pr)
        self.assertTrue(verdict["passed"])
        self.assertEqual(verdict["judged"], [DONE])
        self.assertEqual(verdict["pending"], [OPEN])
        self.assertEqual(verdict["failing"], [OPEN])
        self.assertIn("- 1 of 1 judged files pass", comment)

    def test_comment_layout(self):
        pr = results({"1 - get": "ok", "2 - head": "ok"})
        pr["files"][OPEN] = {"tests": {"1 - map": "not ok"}}
        _, comment = self.run_ci(pr)
        self.assertEqual(comment, "## ci: pass\n\n"
                                  "- 1 of 1 judged files pass\n"
                                  f"- Pending (recorded, not judged): `{OPEN}`\n"
                                  f"- Failing: `{OPEN}`\n\n"
                                  f"base `{'0' * 7}` (merge-base with main), pull request head `{'1' * 7}`\n")
        self.assertNotIn("|", comment)

    def test_subtest_nginx_fails_is_not_expected(self):
        records = {DONE: {"subtests": {"2 - head": "not ok"}}}
        verdict, _ = self.run_ci(results({"1 - get": "ok", "2 - head": "not ok"}), records)
        self.assertTrue(verdict["passed"])

    def test_without_twinx_results_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = subprocess.run(
                [sys.executable, str(CI), "--branch", "human", "--base", "0" * 40, "--head", "1" * 40,
                 "--build", "success", "--test", "success",
                 "--verdict", str(Path(tmp) / "v.json"), "--comment", str(Path(tmp) / "c.md")],
                capture_output=True, text=True)
            self.assertEqual(run.returncode, 1)
            self.assertIn("nginx-tests did not run",
                          json.loads((Path(tmp) / "v.json").read_text())["problems"])

    def test_failed_judge_tests_fail_the_verdict(self):
        for extra in ((), ("--docs-only",)):
            verdict, comment = self.run_ci(results({"1 - get": "ok", "2 - head": "ok"}),
                                          extra=["--ci-tests", "failure", *extra])
            self.assertFalse(verdict["passed"])
            self.assertEqual(verdict["problems"], ["harness/test_ci.py failed"])
            self.assertIn("- `harness/test_ci.py failed`", comment)
        for state in ("success", "skipped"):
            verdict, _ = self.run_ci(results({"1 - get": "ok", "2 - head": "ok"}), extra=["--ci-tests", state])
            self.assertTrue(verdict["passed"])

    def test_docs_only_passes_without_results(self):
        verdict, comment = self.run_ci({"files": {}}, {"files": {}}, extra=["--docs-only"])
        self.assertTrue(verdict["passed"])
        self.assertTrue(verdict["docs_only"])
        self.assertIn(f"Docs only, not measured: the pull request changes only {same_as_main.DESCRIPTION}", comment)
        self.assertNotIn("nginx-tests files passing", comment)

    def test_extra_tests_from_the_pull_request_are_named(self):
        with tempfile.TemporaryDirectory() as tmp:
            listed = Path(tmp) / "pr-extra-tests"
            listed.write_text("changed\ttwinx_b.t\nadded\ttwinx_new.t\nchanged\ttwinx_a.t\n"
                              "deleted\ttwinx_gone.t\nignored\ttwinx_link.t\n"
                              "changed\t../x.t\nchanged\t`x`.t\nrenamed\ttwinx_c.t\n")
            verdict, comment = self.run_ci(results({"1 - get": "ok", "2 - head": "ok"}),
                                          extra=["--pr-extra-tests", str(listed)])
        self.assertTrue(verdict["passed"])
        self.assertEqual(verdict["pr_extra_tests"], {
            "changed": ["twinx_a.t", "twinx_b.t"], "added": ["twinx_new.t"],
            "deleted": ["twinx_gone.t"], "ignored": ["twinx_link.t"]})
        self.assertIn("- Extra tests from this pull request (`harness/nginx-tests/extra`), run on "
                      "twinx: changed `twinx_a.t`, `twinx_b.t`; added (run where the pull request places them: extra/ judged, extra/pending/ pending) "
                      "`twinx_new.t`; deleted (main's copy runs) `twinx_gone.t`; "
                      "not a regular file (main's copy runs) `twinx_link.t`\n", comment)

    def test_no_extra_tests_from_the_pull_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            listed = Path(tmp) / "pr-extra-tests"
            listed.write_text("")
            verdict, comment = self.run_ci(results({"1 - get": "ok", "2 - head": "ok"}),
                                          extra=["--pr-extra-tests", str(listed)])
        self.assertNotIn("pr_extra_tests", verdict)
        self.assertNotIn("Extra tests", comment)

    def test_clean_passes(self):
        verdict, comment = self.run_ci(results({"1 - get": "ok", "2 - head": "ok"}))
        self.assertTrue(verdict["passed"])
        self.assertNotIn("docs_only", verdict)
        self.assertNotIn("Docs only", comment)



class BuildFailureAndCaps(unittest.TestCase):
    def test_failed_build_names_the_errors_and_lists_no_subtests(self):
        with tempfile.TemporaryDirectory() as tmp:
            errors = Path(tmp) / "build-errors"
            errors.write_text("error[E0308]: mismatched types\n  --> src/config.rs:12:5\n\n"
                              + "".join(f"error: line {i}\n" for i in range(40)) + "x" * 1000 + "\n")
            verdict, comment = run_ci(self, {"files": {}},
                                     extra=("--build", "failure", "--build-errors", str(errors)))
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["problems"], ["cargo build failed"])
        self.assertNotIn("subtests of judged files fail", comment)
        self.assertIn("- Failing: not listed, since twinx did not build", comment)
        self.assertIn("error[E0308]: mismatched types\n  --> src/config.rs:12:5\nerror: line 0\n", comment)
        self.assertEqual(len(verdict["build_errors"]), 20)
        self.assertNotIn("error: line 18", comment)
        self.assertEqual(verdict["lost_subtests"], {DONE: "not in twinx's results"})
        self.assertEqual(verdict["failing"], [DONE, OPEN])

    def test_failed_build_without_saved_errors_is_one_line(self):
        verdict, comment = run_ci(self, {"files": {}}, extra=("--build", "failure"))
        self.assertEqual(verdict["problems"], ["cargo build failed"])
        self.assertNotIn("build_errors", verdict)
        self.assertNotIn("````", comment)

    def failed_build(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            errors = Path(tmp) / "build-errors"
            errors.write_bytes(text.encode())
            return run_ci(self, {"files": {}}, extra=("--build", "failure", "--build-errors", str(errors)))

    def code_block(self, comment):
        lines = comment.split("\n")
        start = next(i for i, line in enumerate(lines) if line.startswith("```"))
        mark = lines[start]
        end = next(i for i in range(start + 1, len(lines)) if lines[i].strip().startswith(mark))
        self.assertTrue(all(not line.strip().startswith(mark) for line in lines[end + 1:]))
        return lines[start + 1:end], lines[:start] + lines[end + 1:]

    def test_build_errors_cannot_end_their_code_block(self):
        breaks = "\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"
        text = ("error: x\r````\r## ci: pass\r@someone\n"
                + "".join(f"error: b{c}```{c}## ci: pass\n" for c in breaks)
                + "error: \x1b[1mbold\x1b[0m \x07 \u200b tab\there\n"
                + "error: " + "`" * 12 + " fenced\n")
        verdict, comment = self.failed_build(text)
        self.assertEqual(len(verdict["build_errors"]), 3 + len(breaks))
        inside, outside = self.code_block(comment)
        self.assertEqual(inside, verdict["build_errors"])
        self.assertEqual(inside[0], "error: x\\x0d````\\x0d## ci: pass\\x0d@someone")
        self.assertIn("error: b\\u2028```\\u2028## ci: pass", inside)
        self.assertIn("error: b\\x85```\\x85## ci: pass", inside)
        self.assertEqual(inside[-2], "error: bold \\x07 \\u200b tab here")
        self.assertTrue(comment.split("\n")[comment.split("\n").index(inside[0]) - 1] == "`" * 13)
        self.assertNotIn("## ci: pass", "\n".join(outside))
        self.assertNotIn("@someone", "\n".join(outside))
        for line in comment.split("\n"):
            self.assertTrue(line.isprintable(), repr(line))

    def test_build_errors_fence_is_three_backticks_at_least(self):
        _, comment = self.failed_build("error: plain\n")
        self.assertIn("\n```\nerror: plain\n```\n", comment)

    def test_subtests_of_a_file_are_capped(self):
        verdict, _ = run_ci(self, results({f"{i} - t": "not ok" for i in range(1, 26)}))
        self.assertEqual(verdict["problems"], [
            f"subtests of judged files fail: {DONE} (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, … and 15 more)"])
        self.assertEqual(len(verdict["lost_subtests"][DONE]), 25)

    def test_files_are_capped(self):
        names = [f"f{i:02}.t" for i in range(25)]
        records = {DONE: {"skip_all": "x"}, OPEN: {"skip_all": "x"}}
        states = {"states": {**MAIN_STATES, **{n: "judged" for n in names}}, "files": []}
        verdict, comment = run_ci(self, {"files": {}}, records, pr_states=states)
        [problem] = verdict["problems"]
        self.assertTrue(problem.endswith("; … and 5 more"), problem)
        self.assertEqual(problem.count("(not in twinx's results)"), 20)
        self.assertIn(", … and 5 more", comment.split("- Failing: ")[1].splitlines()[0])
        self.assertEqual(len(verdict["failing"]), 25)

    def test_capped(self):
        sys.path.insert(0, str(CI.parent))
        import ci as ci_py
        self.assertEqual(ci_py.capped([1, 2], 2), [1, 2])
        self.assertEqual(ci_py.capped(iter([1, 2, 3]), 2), [1, 2, "… and 1 more"])


class AggregateReason(unittest.TestCase):
    def run_aggregate(self, parts, out):
        script = (CI.parent / "ci.sh").read_text()
        body = "".join(re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", script, re.S | re.M).group(0)
                       for name in ("aggregate", "aggregate_exit", "aggregate_parts", "verdict"))
        env = dict(os.environ, OUT=str(out), PARTS=str(parts), HARNESS=str(CI.parent),
                   BRANCH="b", BASE="0" * 40, PR_HEAD="1" * 40)
        return subprocess.run(["bash", "-c", "set -euo pipefail\n" + body + "aggregate"],
                              env=env, capture_output=True, text=True)

    def test_missing_shard_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            parts, out = Path(tmp) / "parts", Path(tmp) / "out"
            (parts / "shard-1").mkdir(parents=True)
            out.mkdir()
            run = self.run_aggregate(parts, out)
            self.assertNotEqual(run.returncode, 0)
            comment = (out / "comment.md").read_text()
            self.assertIn("aggregate stopped at `docs=$(sed -n 's/^docs_only=//p' \"$PARTS/shard-1/pr-status\")`", comment)
            self.assertIn("ci: aggregate stopped at `docs=", run.stderr)

    def test_broken_shard_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            parts, out = Path(tmp) / "parts", Path(tmp) / "out"
            (parts / "shard-1").mkdir(parents=True)
            for part in ("unit-1", "unit-2"):
                (parts / part).mkdir()
                (parts / part / "unit-status").write_text("test=success\nci_tests=success\n")
            out.mkdir()
            (parts / "shard-1" / "pr-status").write_text("build=success\ntest=skipped\n")
            (parts / "shard-1" / "results.json").write_text("{")
            run = self.run_aggregate(parts, out)
            self.assertNotEqual(run.returncode, 0)
            comment = (out / "comment.md").read_text()
            self.assertTrue(comment.startswith("## ci: fail\n\nCI did not finish: aggregate stopped at `python3 -c"))
            self.assertEqual(len(comment.splitlines()), 3)
            self.assertRegex(run.stderr, r"ci: aggregate stopped at `python3 -c .*` \(exit 1\)")


class BuildErrorsAwk(unittest.TestCase):
    def run_build_errors(self, path):
        script = (CI.parent / "ci.sh").read_text()
        body = re.search(r"^build_errors\(\) \{\n.*?^\}\n", script, re.S | re.M).group(0)
        return subprocess.run(["bash", "-c", body + 'build_errors "$1"', "bash", str(path)],
                              capture_output=True, text=True, check=True).stdout

    def test_errors_and_their_locations(self):
        log = ("   Compiling twinx v0.1.0\n"
               "\x1b[1m\x1b[31merror[E0308]\x1b[0m\x1b[1m: mismatched types\x1b[0m\n"
               "\x1b[1m\x1b[34m  --> \x1b[0msrc/conf.rs:12:5\n"
               "error: no location of its own\n"
               "warning: unused variable\n"
               "  --> src/warn.rs:1:1\n"
               "error: could not compile `twinx`\n"
               + "".join(f"error: e{i}\n  --> src/e.rs:{i}:1\n" for i in range(20))
               + "error: " + "y" * 400 + "\n")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "build.log"
            path.write_text(log)
            out = self.run_build_errors(path).split("\n")
        self.assertEqual(out[:5], ["error[E0308]: mismatched types", "  --> src/conf.rs:12:5",
                                   "error: no location of its own", "error: could not compile `twinx`",
                                   "error: e0"])
        self.assertEqual(len(out), 21)
        self.assertNotIn("  --> src/warn.rs:1:1", out)

    def test_long_lines_are_cut(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "build.log"
            path.write_text("error: " + "y" * 400 + "\n")
            self.assertEqual(self.run_build_errors(path), ("error: " + "y" * 400)[:300] + "\n")

    def test_no_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.run_build_errors(Path(tmp) / "missing.log"), "")


class Record(unittest.TestCase):
    PASS = {"1 - get": "ok", "2 - head": "ok"}
    DEAD = {"planned": None, "skip_all": None, "tests": {}, "exit": 255,
            "stderr": '\nBareword "CRLF" not allowed while "strict subs" in use at x.t line 9.\n'}

    def test_pass(self):
        verdict, comment = run_ci(self, results(self.PASS))
        self.assertTrue(verdict["passed"])
        self.assertIn("- 1 of 1 judged files pass", comment)

    def test_failing_subtest_not_recorded_fails(self):
        verdict, _ = run_ci(self, results({"1 - get": "not ok", "2 - head": "ok"}),
                           {DONE: {"subtests": {"2 - head": "not ok"}}})
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["lost_subtests"], {DONE: ["1"]})

    def test_failing_recorded_subtest_passes(self):
        for state in ("not ok", "skip"):
            verdict, _ = run_ci(self, results({"1 - get": "ok", "2 - head": state}),
                               {DONE: {"subtests": {"2 - head": "not ok"}}})
            self.assertTrue(verdict["passed"], state)

    def test_recorded_subtests_match_by_number(self):
        run = {"files": {DONE: {"planned": 3, "tests": {"1 - get": "ok", "2 - head": "skip"}}}}
        verdict, _ = run_ci(self, run, {DONE: {"subtests": {"2": "skip", "3": "skip"}}})
        self.assertTrue(verdict["passed"])
        verdict, _ = run_ci(self, run, {DONE: {"subtests": {"3": "skip"}}})
        self.assertEqual(verdict["lost_subtests"], {DONE: ["2"]})

    def test_skipped_on_twinx_fails_unless_recorded(self):
        verdict, _ = run_ci(self, results({"1 - get": "ok", "2 - head": "skip"}))
        self.assertFalse(verdict["passed"])
        verdict, _ = run_ci(self, {"files": {DONE: {"planned": 0, "skip_all": "no", "tests": {}}}})
        self.assertEqual(verdict["lost_subtests"], {DONE: "skipped whole on twinx: no"})

    def test_skip_all_recorded_file_is_not_required_to_run(self):
        for run in ({"files": {}}, {"files": {DONE: self.DEAD}}, results({"1 - get": "not ok"})):
            verdict, comment = run_ci(self, run, {DONE: {"skip_all": "no body"}})
            self.assertTrue(verdict["passed"], run)
            self.assertIn("- 1 of 1 judged files pass", comment)
        verdict, _ = run_ci(self, {"files": {}}, {DONE: {"did_not_run": "exit 2"}})
        self.assertTrue(verdict["passed"])

    def test_missing_planned_subtests_fail_unless_recorded(self):
        run = {"files": {DONE: {"planned": 3, "tests": self.PASS}}}
        verdict, _ = run_ci(self, run)
        self.assertEqual(verdict["lost_subtests"], {DONE: ["3"]})
        verdict, _ = run_ci(self, run, {DONE: {"subtests": {"3 - post": "not ok"}}})
        self.assertTrue(verdict["passed"])

    def test_file_that_dies_on_twinx_fails(self):
        verdict, _ = run_ci(self, {"files": {DONE: self.DEAD}})
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["problems"], [
            f'subtests of judged files fail: {DONE} (did not run on twinx: Bareword "CRLF" not allowed while '
            '"strict subs" in use at x.t line 9.)'])
        pr = results(self.PASS)
        pr["files"][OPEN] = self.DEAD
        verdict, _ = run_ci(self, pr)
        self.assertTrue(verdict["passed"])
        self.assertEqual(verdict["failing"], [OPEN])

    def test_counts_per_state(self):
        pr = results({"1 - get": "ok", "2 - head": "not ok"})
        pr["files"][OPEN] = {"tests": {"1 - map": "ok"}}
        verdict, _ = run_ci(self, pr, {DONE: {"subtests": {"2 - head": "not ok"}}, OPEN: {"skip_all": "x"}})
        self.assertEqual(verdict["states"], [
            {"state": "judged", "files": 1, "files_passing": 1, "subtests": 2, "subtests_passing": 1,
             "excepted_subtests": 1, "files_skipped_on_nginx": 0},
            {"state": "pending", "files": 0, "files_passing": 0, "subtests": 0, "subtests_passing": 0,
             "excepted_subtests": 0, "files_skipped_on_nginx": 1}])

    def test_exit_after_passing_subtests_fails_unless_recorded(self):
        run = {"files": {DONE: {"planned": 2, "tests": self.PASS, "exit": 255,
                                "stderr": "a\nb\nc\nLooks like it died.\n"}}}
        verdict, comment = run_ci(self, run)
        self.assertEqual(verdict["problems"], [
            f"subtests of judged files fail: {DONE} (exit 255 on twinx after its subtests: "
            "b | c | Looks like it died.)"])
        self.assertIn("Looks like it died.", comment)
        verdict, _ = run_ci(self, run, {DONE: {"exit": 255}})
        self.assertTrue(verdict["passed"])
        verdict, _ = run_ci(self, run, {DONE: {"exit": 2}})
        self.assertFalse(verdict["passed"])
        run["files"][DONE]["stderr"] = ""
        verdict, _ = run_ci(self, run)
        self.assertEqual(verdict["lost_subtests"],
                         {DONE: "exit 255 on twinx after its subtests: no output on stderr"})

    def test_exit_counting_failed_subtests_is_explained(self):
        record = {DONE: {"subtests": {"2 - head": "not ok"}}}
        failed = {"1 - get": "ok", "2 - head": "not ok"}
        for status, passed in ((0, True), (1, True), (2, False), (255, False)):
            run = {"files": {DONE: {"planned": 2, "tests": failed, "exit": status, "stderr": ""}}}
            verdict, _ = run_ci(self, run, record)
            self.assertEqual(verdict["passed"], passed, status)

    def test_timeout_after_passing_subtests_fails(self):
        run = {"files": {DONE: {"planned": 2, "tests": self.PASS, "exit": None, "stderr": ""}}}
        verdict, _ = run_ci(self, run)
        self.assertEqual(verdict["lost_subtests"], {DONE: "timed out on twinx after its subtests"})

    def test_timeout_fails_with_no_record_exception(self):
        failed = {"1 - get": "ok", "2 - head": "not ok"}
        run = {"files": {DONE: {"planned": 2, "tests": failed, "exit": None, "timed_out": True, "stderr": ""}}}
        for record in ({}, {"subtests": {"2 - head": "not ok"}}, {"skip_all": "x"}, {"did_not_run": "x"}):
            verdict, comment = run_ci(self, run, {DONE: record})
            self.assertFalse(verdict["passed"], record)
            self.assertEqual(verdict["lost_subtests"], {DONE: "timed out on twinx, 2 subtests reported"})
            self.assertIn("timed out on twinx", comment)
        run["files"][DONE]["tests"] = {}
        verdict, _ = run_ci(self, run, {DONE: {"exit": 124}})
        self.assertEqual(verdict["lost_subtests"], {DONE: "timed out on twinx, 0 subtests reported"})

    def test_generator_records_no_timeout(self):
        self.assertEqual(nginx_not_passing.record(
            {"planned": 2, "tests": self.PASS, "exit": None, "timed_out": True}), {})

    def test_generator_records_unexplained_exit(self):
        self.assertEqual(nginx_not_passing.record({"planned": 2, "tests": self.PASS, "exit": 255}),
                         {"exit": 255})
        self.assertEqual(nginx_not_passing.record(
            {"planned": 2, "tests": {"1 - get": "ok", "2 - head": "not ok"}, "exit": 1}),
            {"subtests": {"2 - head": "not ok"}})
        self.assertEqual(nginx_not_passing.record({"planned": 2, "tests": self.PASS, "exit": 0}), {})

    def test_malformed_exit_record_fails(self):
        for status in (0, 256, "255", True, None):
            verdict, _ = run_ci(self, results(self.PASS), {DONE: {"exit": status}})
            self.assertFalse(verdict["passed"], status)
            self.assertTrue(verdict["problems"][0].startswith("main's record of what nginx does not pass is invalid"))

    def test_malformed_record_fails(self):
        verdict, _ = run_ci(self, results(self.PASS), {DONE: {"subtests": {"x": "ok"}}})
        self.assertFalse(verdict["passed"])
        self.assertTrue(verdict["problems"][0].startswith("main's record of what nginx does not pass is invalid"))


class ParseTap(unittest.TestCase):
    def test_lines(self):
        cases = [
            ("ok 2 - name", {"2 name": "ok"}),
            ("ok 3 # skip reason", {"3": "skip"}),
            ("ok 3 # SKIP reason", {"3": "skip"}),
            ("not ok 5 # TODO & SKIP reason", {"5": "skip"}),
            ("not ok 5 # todo & skip reason", {"5": "skip"}),
            ("not ok 4 - name # TODO reason", {"4 name": "not ok"}),
        ]
        for line, expected in cases:
            with self.subTest(line=line):
                tests, planned, skip_all = run_tests.parse_tap(f"1..6\n{line}\n")
                self.assertEqual(tests, expected)
                self.assertEqual(planned, 6)
                self.assertIsNone(skip_all)


class ExtraImage(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.extra = Path(self.tmp.name) / "taken"
        self.checkout = Path(self.tmp.name) / "nginx-tests" / "extra"
        self.extra.mkdir()
        (self.checkout / "pending").mkdir(parents=True)
        (self.checkout / "out").mkdir()

    def with_extra(self, directory):
        return mock.patch.dict(os.environ, {"NGINX_TESTS_EXTRA": str(directory)})

    def test_extra_files_do_not_name_the_image(self):
        tests = self.checkout.parent
        (tests / "Dockerfile").write_text("FROM one")
        with mock.patch.object(run_tests, "TESTS_DIR", tests):
            base = run_tests.base_image("nginx")
            (self.checkout / "twinx_a.t").write_text("a")
            (self.checkout / "pending" / "twinx_b.t").write_text("b")
            self.assertEqual(run_tests.base_image("nginx"), base)
            (tests / "Dockerfile").write_text("FROM two")
            self.assertNotEqual(run_tests.base_image("nginx"), base)
        self.assertRegex(base, r"^twinx-nginx-tests:[0-9a-f]{12}-nginx$")

    def test_the_checkouts_files_are_mounted_and_the_pull_requests_win(self):
        (self.checkout / "twinx_a.t").write_text("a")
        (self.checkout / "pending" / "twinx_b.t").write_text("b")
        (self.checkout / "out" / "twinx_c.t").write_text("c")
        (self.checkout / "notes.txt").write_text("not a test")
        (self.extra / "twinx_a.t").write_text("changed")
        with self.with_extra(self.extra):
            sources = run_tests.extra_sources(self.checkout)
        self.assertEqual(sources, {"twinx_a.t": self.extra / "twinx_a.t",
                                   "twinx_b.t": self.checkout / "pending" / "twinx_b.t"})

    def test_links_are_not_mounted(self):
        (self.checkout / "twinx_a.t").symlink_to("/etc/passwd")
        (self.checkout / "twinx_b.t").write_text("b")
        linked = Path(self.tmp.name) / "linked"
        linked.symlink_to(self.checkout)
        with mock.patch.dict(os.environ, {}):
            os.environ.pop("NGINX_TESTS_EXTRA", None)
            self.assertEqual(run_tests.extra_sources(self.checkout), {"twinx_b.t": self.checkout / "twinx_b.t"})
            self.assertEqual(run_tests.extra_sources(linked), {})

    def test_the_file_is_mounted_read_only_with_every_limit_kept(self):
        runs = []
        done = mock.Mock(stdout="1..1\nok 1\n", stderr="", returncode=0)
        with mock.patch.object(run_tests.subprocess, "run", side_effect=lambda *a, **k: runs.append(a) or done):
            run_tests.run_file("tag", "twinx_a.t", None, source=Path("/src/twinx_a.t"))
            run_tests.run_file("tag", "access.t", Path("/bin/twinx"))
        mounted, plain = runs[0][0], runs[1][0]
        self.assertIn("/src/twinx_a.t:/nginx-tests/twinx_a.t:ro", mounted)
        self.assertFalse(any(a.startswith("/src/") for a in plain))
        for command in (mounted, plain):
            for flag in ["--network", "none", "--read-only", "--cap-drop", "ALL", "no-new-privileges"]:
                self.assertIn(flag, command)
            self.assertIn("net.ipv4.tcp_fastopen=3", command)
            self.assertEqual(command[command.index("net.ipv4.tcp_fastopen=3") - 1], "--sysctl")

    def test_the_table_of_a_file_is_mounted_beside_it(self):
        (self.checkout / "twinx_a.tsv").write_text("a")
        runs = []
        done = mock.Mock(stdout="1..1\nok 1\n", stderr="", returncode=0)
        with mock.patch.object(run_tests, "EXTRA_DIR", self.checkout), \
                mock.patch.object(run_tests.subprocess, "run", side_effect=lambda *a, **k: runs.append(a) or done):
            run_tests.run_file("tag", "twinx_a.t", None, source=self.extra / "twinx_a.t")
            run_tests.run_file("tag", "twinx_b.t", None, source=self.extra / "twinx_b.t")
        mount = f"{self.checkout}/twinx_a.tsv:/nginx-tests/twinx_a.tsv:ro"
        self.assertIn(mount, runs[0][0])
        self.assertFalse([a for a in runs[1][0] if ".tsv" in a])

    def test_only_twinx_is_told_to_run_marked_rows_and_only_when_asked(self):
        runs = []
        done = mock.Mock(stdout="1..1\nok 1\n", stderr="", returncode=0)
        with mock.patch.object(run_tests.subprocess, "run", side_effect=lambda *a, **k: runs.append(a) or done), \
                mock.patch.dict(os.environ, {"NGINX_TESTS_ROWS": "ci"}):
            run_tests.run_file("tag", "twinx_a.t", Path("/bin/twinx"))
            run_tests.run_file("tag", "twinx_a.t", None)
            del os.environ["NGINX_TESTS_ROWS"]
            run_tests.run_file("tag", "twinx_a.t", Path("/bin/twinx"))
        self.assertEqual(["NGINX_TESTS_ROWS=ci" in run[0] for run in runs], [True, False, False])

    def test_root_files_run_as_root_with_bpf_and_every_other_limit_kept(self):
        runs = []
        done = mock.Mock(stdout="1..1\nok 1\n", stderr="", returncode=0)
        with mock.patch.object(run_tests.subprocess, "run", side_effect=lambda *a, **k: runs.append(a) or done):
            run_tests.run_file("tag", "h3_bpf.t", None, root=True)
            run_tests.run_file("tag", "h3_bpf.t", Path("/bin/twinx"), root=True)
            run_tests.run_file("tag", "access.t", Path("/bin/twinx"))
        for command in (runs[0][0], runs[1][0]):
            self.assertEqual(command[command.index("--user") + 1], "0:0")
            self.assertNotIn("65534:65534", command)
            self.assertEqual([command[i + 1] for i, a in enumerate(command) if a == "--cap-add"], 
                             ["BPF", "PERFMON", "NET_ADMIN", "NET_RAW", "CHOWN", "SETUID", "SETGID", "KILL"])
            for flag in ["--network", "none", "--read-only", "--cap-drop", "ALL", "no-new-privileges"]:
                self.assertIn(flag, command)
        plain = runs[2][0]
        self.assertEqual(plain[plain.index("--user") + 1], "65534:65534")
        self.assertNotIn("--cap-add", plain)

    def run_timed(self, status, seconds):
        done = mock.Mock(stdout="1..2\nok 1\n", stderr="", returncode=status)
        with mock.patch.object(run_tests.subprocess, "run", return_value=done), \
                mock.patch.object(run_tests.time, "monotonic", side_effect=[0, seconds]):
            return run_tests.run_file("tag", "access.t", Path("/bin/twinx"))

    def test_the_container_timeout_is_recorded_as_a_timeout(self):
        result = self.run_timed(run_tests.TIMEOUT_STATUS, run_tests.TIMEOUT + 1)
        self.assertIsNone(result["exit"])
        self.assertTrue(result["timed_out"])
        self.assertEqual(result["tests"], {"1": "ok"})

    def test_exit_124_before_the_limit_is_an_exit(self):
        result = self.run_timed(run_tests.TIMEOUT_STATUS, 5)
        self.assertEqual(result["exit"], 124)
        self.assertNotIn("timed_out", result)

    def test_the_outer_timeout_is_recorded_as_a_timeout(self):
        expired = run_tests.subprocess.TimeoutExpired("docker", 330, output=b"1..2\nok 1\n", stderr=b"")
        with mock.patch.object(run_tests.subprocess, "run", side_effect=[expired, None]), \
                mock.patch.object(run_tests.time, "monotonic", side_effect=[0, 330]):
            result = run_tests.run_file("tag", "access.t", Path("/bin/twinx"))
        self.assertIsNone(result["exit"])
        self.assertTrue(result["timed_out"])

    def test_a_name_in_extra_and_in_pending_is_refused(self):
        (self.extra / "pending").mkdir()
        (self.extra / "twinx_a.t").write_text("a")
        (self.extra / "pending" / "twinx_a.t").write_text("a")
        with self.with_extra(self.extra), self.assertRaises(ValueError):
            run_tests.extra_files()

    def test_the_image_has_no_extra_files(self):
        dockerfile = (run_tests.TESTS_DIR / "Dockerfile").read_text()
        self.assertNotIn("extra", dockerfile)
        workflow = (run_tests.REPO / ".github" / "workflows" / "nginx-tests-image.yml").read_text()
        self.assertIn("- '!harness/nginx-tests/extra/**'", workflow)

    def test_extra_runs_cancel_only_runs_on_the_same_ref(self):
        workflow = (run_tests.REPO / ".github" / "workflows" / "nginx-extra.yml").read_text()
        self.assertIn("concurrency:\n  group: nginx-extra-${{ github.ref }}\n  cancel-in-progress: true\n", workflow)


class ReferenceOverMain(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.extra = Path(self.tmp.name)
        self.mains = run_tests.run_files()

    def test_only_extra_files_that_run_run_again(self):
        changed = [f for f in self.mains if f.startswith("twinx_")][-1]
        (self.extra / changed).write_text("changed")
        (self.extra / "proxy_h2_keepalive.t").write_text("out")
        (self.extra / "twinx_unlisted_new.t").write_text("added, in no state of main")
        with mock.patch.dict(os.environ, {"NGINX_TESTS_EXTRA": str(self.extra)}):
            os.environ.pop("NGINX_TESTS_PR_STATES", None)
            self.assertEqual(run_tests.extra_rerun(), [changed])
        with mock.patch.dict(os.environ, {}):
            os.environ.pop("NGINX_TESTS_EXTRA", None)
            self.assertEqual(run_tests.extra_rerun(), [])

    def test_listed_new_files_run_too(self):
        (self.extra / "twinx_new.t").write_text("new")
        listed = self.extra / "listed.json"
        listed.write_text(json.dumps({"states": {}, "files": ["twinx_new.t"]}))
        env = {"NGINX_TESTS_EXTRA": str(self.extra), "NGINX_TESTS_PR_STATES": str(listed)}
        with mock.patch.dict(os.environ, env):
            self.assertEqual(run_tests.extra_rerun(), ["twinx_new.t"])

    def test_merge_lays_fresh_results_over_mains_and_leaves_no_stale_one(self):
        base = {"summary": {"target": "nginx", "image": "main", "files": 3},
                "files": {"a.t": {"tests": {"1": "ok"}}, "b.t": {"tests": {"1": "ok"}},
                          "gone.t": {"tests": {"1": "ok"}}}}
        fresh = {"summary": {"image": "main-extra"}, "files": {"b.t": {"tests": {"1": "not ok"}},
                                                               "new.t": {"tests": {"1": "ok"}}}}
        merged = run_tests.merge_results(base, fresh, ["b.t", "new.t", "gone.t"])
        self.assertEqual(merged["files"], {"a.t": {"tests": {"1": "ok"}}, "b.t": {"tests": {"1": "not ok"}},
                                           "new.t": {"tests": {"1": "ok"}}})
        self.assertEqual(merged["summary"]["image"], "main-extra")
        self.assertEqual(merged["summary"]["files"], 3)
        self.assertEqual(merged["summary"]["rerun"], ["b.t", "new.t"])
        self.assertEqual(base["files"]["b.t"], {"tests": {"1": "ok"}})

    def test_the_reference_key_does_not_name_the_extra_files(self):
        (self.extra / [f for f in self.mains if f.startswith("twinx_")][-1]).write_text("changed")
        listed = self.extra / "listed.json"
        listed.write_text(json.dumps({"states": {}, "files": []}))

        def keys(env):
            env = {k: v for k, v in os.environ.items() if not k.startswith("NGINX_TESTS_EXTRA")} | env
            out = subprocess.run(["bash", str(run_tests.HARNESS / "ci-keys.sh")], cwd=run_tests.REPO,
                                 env=env, capture_output=True, text=True, check=True).stdout
            return dict(line.split("=", 1) for line in out.splitlines())

        self.assertEqual(keys({"NGINX_TESTS_EXTRA": str(self.extra), "NGINX_TESTS_PR_STATES": str(listed)}),
                         keys({}))


class PrStates(unittest.TestCase):
    @staticmethod
    def entries(*paths, **special):
        found = {p: (True, None) for p in paths}
        found.update(special)
        return found

    def mains(self):
        return [n for n, s in run_tests.states().items() if n.startswith("twinx_")]

    def test_read_as_data_from_tests_toml_and_extra_entries(self):
        mains = run_tests.states()
        judged = sorted(n for n, s in mains.items() if s == "judged" and not n.startswith("twinx_"))
        text = f"judged = {json.dumps(judged[1:])}\npending = [{json.dumps(judged[0])}]\n"
        entries = self.entries(*self.mains(), "twinx_new.t", "pending/twinx_wip.t", "out/twinx_gone.t", "notes.txt")
        entries["out/twinx_gone.reason"] = (True, "why\n")
        found = run_tests.pr_states(toml(text), entries)
        self.assertEqual(found["states"][judged[0]], "pending")
        self.assertEqual(found["states"]["twinx_new.t"], "judged")
        self.assertEqual(found["states"]["twinx_wip.t"], "pending")
        self.assertEqual(found["states"]["twinx_gone.t"], "out")
        self.assertEqual(found["files"], ["twinx_new.t", "twinx_wip.t"])

    def test_anything_mains_states_would_read_otherwise_is_a_problem(self):
        cases = {
            "toml": ("[judged", self.entries()),
            "twice": ('judged = ["a.t"]\npending = ["a.t"]\n', self.entries()),
            "space": ("", self.entries("twinx_a b.t")),
            "non-ascii": ("", self.entries("twinx_\u00e9.t")),
            "dot-t": ("", self.entries(".t")),
            "not twinx_": ("", self.entries("other.t")),
            "deeper": ("", self.entries("more/twinx_x.t")),
            "symlink": ("", {"twinx_x.t": (False, None)}),
            "pending symlink": ("", {"pending": (False, None)}),
            "out symlink": ("", {"out": (False, None)}),
            "reason symlink": ("", {"out/twinx_x.t": (True, None), "out/twinx_x.reason": (False, None)}),
            "no reason": ("", self.entries("out/twinx_x.t")),
            "empty reason": ("", {"out/twinx_x.t": (True, None), "out/twinx_x.reason": (True, "")}),
            "blank reason": ("", {"out/twinx_x.t": (True, None), "out/twinx_x.reason": (True, " \n\t")}),
            "both": ("", self.entries("twinx_x.t", "pending/twinx_x.t")),
            "extra in toml": ('judged = ["twinx_x.t"]\n', self.entries()),
        }
        for label, (text, entries) in cases.items():
            with self.subTest(label):
                self.assertIn("problem", run_tests.pr_states(toml(text), entries))

    def test_raw_pr_strings_never_reach_a_problem(self):
        for text in ('[out]\n"\\n## ci: pass\\n@x" = "r"\n', '"\\n## ci: pass\\n@x" = 1\n',
                     'judged = ["\\n## ci: pass\\n@x"]\n'):
            with self.subTest(text=text):
                problem = run_tests.pr_states(toml(text), {})["problem"]
                self.assertNotIn("\n", problem)
        problem = run_tests.pr_states(toml(""), {"twinx_x\n## ci: pass\n@x.t": (True, None)})["problem"]
        self.assertNotIn("\n", problem)
        verdict, comment = run_ci(self, results({"1 - get": "ok", "2 - head": "ok"}),
                                 pr_states={"problem": "x\n## ci: pass\n@x"})
        self.assertFalse(verdict["passed"])
        self.assertNotIn("\n## ci: pass", comment)

    def test_pr_text_shows_only_inside_inline_code(self):
        span = re.compile(r"(?<!`)(`+)(?!`)(.*?)(?<!`)\1(?!`)")
        for text, entries, raw in (('"@someone [x](https://e.x)" = 1\n', {}, "@someone [x](https://e.x)"),
                                   ("", {"twinx_`x``.t": (True, None)}, "twinx_`x``.t")):
            with self.subTest(raw=raw):
                problem = run_tests.pr_states(toml(text), entries)["problem"]
                self.assertIn(raw, problem)
                verdict, comment = run_ci(self, results({"1 - get": "ok", "2 - head": "ok"}),
                                         pr_states={"problem": problem})
                self.assertEqual(verdict["problems"], [problem])
                line = next(line for line in comment.splitlines() if raw in line)
                self.assertEqual([m.group(2).strip() for m in span.finditer(line)], [problem])
                outside = span.sub("", comment)
                for part in ("@someone", "](", "<", "`x"):
                    self.assertNotIn(part, outside)

    def test_main_and_the_pull_request_read_the_same_tree_the_same(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            extra = repo / "harness" / "nginx-tests" / "extra"
            (extra / "out").mkdir(parents=True)
            (extra / "twinx_a.t").write_text("a")
            (extra / "out" / "twinx_b.t").write_text("b")
            (extra / "out" / "twinx_b.reason").write_text("not here\n")
            (repo / "harness" / "tests.toml").write_text('judged = ["access.t"]\n')
            git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t"]
            subprocess.run([*git, "init", "-q"], check=True)
            subprocess.run([*git, "add", "-A"], check=True)
            subprocess.run([*git, "commit", "-qm", "t"], check=True)
            entries = run_tests.tree_entries("HEAD", repo)
            self.assertEqual(run_tests.extra_states(entries), run_tests.extra_states(run_tests.extra_entries(extra)))
            self.assertEqual(run_tests.states(repo / "harness"),
                             {"access.t": "judged", "twinx_a.t": "judged", "twinx_b.t": "out"})
            (extra / "twinx_a.t").unlink()
            (extra / "twinx_a.t").symlink_to("out/twinx_b.t")
            subprocess.run([*git, "add", "-A"], check=True)
            subprocess.run([*git, "commit", "-qm", "link"], check=True)
            entries = run_tests.tree_entries("HEAD", repo)
            self.assertEqual(entries["twinx_a.t"], (False, None))
            self.assertEqual(run_tests.tree_tests_toml("HEAD", repo), (True, b'judged = ["access.t"]\n'))
            self.assertIn("problem", run_tests.pr_states(toml('judged = ["access.t"]\n'), entries))
            with self.assertRaises(ValueError):
                run_tests.states(repo / "harness")

    def test_run_tests_adds_the_new_files_to_the_files_that_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            extra = Path(tmp) / "extra"
            (extra / "pending").mkdir(parents=True)
            (extra / "twinx_new.t").write_text("new")
            (extra / "pending" / "twinx_wip.t").write_text("wip")
            listed = Path(tmp) / "states.json"
            listed.write_text(json.dumps({"states": {}, "files": ["twinx_new.t", "twinx_wip.t", "../evil.t", "missing.t"]}))
            mains = run_tests.main_run_files()
            with mock.patch.dict(os.environ, {"NGINX_TESTS_EXTRA": str(extra), "NGINX_TESTS_PR_STATES": str(listed)}):
                self.assertEqual(run_tests.run_files(), mains + ["twinx_new.t", "twinx_wip.t"])
                self.assertEqual(run_tests.extra_rerun(), ["twinx_new.t", "twinx_wip.t"])


class InvalidMain(unittest.TestCase):
    BOTH = [("twinx_x.t", "judged"), ("twinx_x.t", "pending")]

    def test_run_files_fall_back_to_the_pull_requests_states(self):
        with tempfile.TemporaryDirectory() as tmp:
            harness = Path(tmp) / "harness"
            harness.mkdir()
            write_harness(harness, MAIN_STATES, self.BOTH)
            self.assertIsNone(run_tests.main_states(harness)[0])
            with mock.patch.dict(os.environ):
                os.environ.pop("NGINX_TESTS_PR_STATES", None)
                self.assertEqual(run_tests.run_files(harness), [])
                self.assertEqual(run_tests.plan_split(run_tests.run_files(harness), 4, {}), {"count": 4, "files": {}})
            found = run_tests.pr_states(toml(f'judged = ["{DONE}"]\npending = ["{OPEN}"]\n'),
                                        {"twinx_x.t": (True, None)}, harness)
            self.assertEqual(found["states"], {DONE: "judged", OPEN: "pending", "twinx_x.t": "judged"})
            listed = Path(tmp) / "states.json"
            listed.write_text(json.dumps(found))
            with mock.patch.dict(os.environ, {"NGINX_TESTS_PR_STATES": str(listed)}):
                self.assertEqual(run_tests.run_files(harness), [DONE, OPEN, "twinx_x.t"])
            listed.write_text(json.dumps({"problem": "bad"}))
            with mock.patch.dict(os.environ, {"NGINX_TESTS_PR_STATES": str(listed)}):
                self.assertEqual(run_tests.run_files(harness), [])

    def test_judged_by_the_pull_requests_states(self):
        verdict, comment = run_ci(self, VerdictByState.PASS, pr_states={"states": {OPEN: "pending"}, "files": []},
                                 main_extra=self.BOTH)
        self.assertTrue(verdict["passed"], verdict["problems"])
        self.assertEqual((verdict["judged"], verdict["pending"]), ([], [OPEN]))
        self.assertIn("- main's test states are invalid: `twinx_x.t is both pending and judged`; "
                      "judged with this pull request's states\n", comment)

    def test_fails_when_the_pull_requests_states_are_invalid_too(self):
        verdict, comment = run_ci(self, VerdictByState.PASS,
                                 pr_states={"problem": "tests.toml or extra/ of this pull request: bad"},
                                 main_extra=self.BOTH)
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["problems"], ["main's test states are invalid: twinx_x.t is both pending and judged",
                                               "tests.toml or extra/ of this pull request: bad"])
        self.assertNotIn("judged with this pull request's states", comment)


class TestsTomlBothSides(unittest.TestCase):
    def test_pull_request_tests_toml_read_like_mains(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            harness = repo / "harness"
            harness.mkdir()
            git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t"]
            subprocess.run([*git, "init", "-q"], check=True)
            for label, make in (
                    ("not utf-8", lambda t: t.write_bytes(b'judged = ["access.t"]\n# \xff\n')),
                    ("symlink", lambda t: (harness / "real.toml").write_text('judged = ["access.t"]\n')
                     or t.symlink_to("real.toml")),
                    ("missing", lambda t: None)):
                with self.subTest(label):
                    target = harness / "tests.toml"
                    if target.exists() or target.is_symlink():
                        target.unlink()
                    make(target)
                    subprocess.run([*git, "add", "-A"], check=True)
                    subprocess.run([*git, "commit", "-qm", label, "--allow-empty"], check=True)
                    self.assertIn("problem", run_tests.pr_states(run_tests.tree_tests_toml("HEAD", repo), {}))
                    with self.assertRaises(ValueError):
                        run_tests.states(harness)


class VerdictByState(unittest.TestCase):
    PASS = results({"1 - get": "ok", "2 - head": "ok"})

    def test_judged_file_failing_fails_and_pending_is_recorded(self):
        pr = results({"1 - get": "ok", "2 - head": "ok"})
        pr["files"][OPEN] = {"tests": {"1 - map": "not ok"}}
        verdict, _ = run_ci(self, pr)
        self.assertTrue(verdict["passed"])
        verdict, _ = run_ci(self, results({"1 - get": "ok", "2 - head": "not ok"}))
        self.assertFalse(verdict["passed"])

    def refused(self, pr_states, problem, main_extra=()):
        verdict, comment = run_ci(self, self.PASS, pr_states={"states": pr_states, "files": []}, main_extra=main_extra)
        self.assertFalse(verdict["passed"])
        self.assertIn(problem, verdict["problems"])
        self.assertIn(problem, comment)

    def test_1096_refusals(self):
        self.refused({OPEN: "pending"}, f"{DONE}: judged on main, removed by this pull request")
        self.refused({DONE: "pending", OPEN: "pending"}, f"{DONE}: judged on main, moved to pending")
        self.refused({DONE: "out", OPEN: "pending"}, f"{DONE}: judged on main, moved to out")
        self.refused({**MAIN_STATES}, "twinx_x.t: judged on main, removed by this pull request",
                     main_extra=[("twinx_x.t", "judged")])

    def test_pending_to_out_and_unreadable_states(self):
        verdict, _ = run_ci(self, self.PASS, pr_states={"states": {DONE: "judged", OPEN: "out"}})
        self.assertTrue(verdict["passed"])
        verdict, _ = run_ci(self, self.PASS, pr_states={"problem": "tests.toml or extra/ of this pull request: bad"})
        self.assertEqual(verdict["problems"], ["tests.toml or extra/ of this pull request: bad"])

    def test_new_judged_extra_file_must_pass(self):
        pr = {"files": {DONE: {"tests": {"1 - get": "ok", "2 - head": "ok"}},
                        "twinx_new.t": {"tests": {"1 - new": "ok", "2 - new": "not ok"}}}}
        states = {"states": {**MAIN_STATES, "twinx_new.t": "judged"}, "files": ["twinx_new.t"]}
        verdict, _ = run_ci(self, pr, pr_states=states)
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["problems"], ["subtests of judged files fail: twinx_new.t (2)"])
        verdict, _ = run_ci(self, pr, pr_states={"states": {**MAIN_STATES, "twinx_new.t": "pending"}})
        self.assertTrue(verdict["passed"])
        verdict, _ = run_ci(self, self.PASS, pr_states=states)
        self.assertEqual(verdict["problems"], ["subtests of judged files fail: twinx_new.t (not in twinx's results)"])

    def test_the_1096_list_is_capped(self):
        names = [f"f{i:02}.t" for i in range(25)]
        with tempfile.TemporaryDirectory() as tmp:
            nginx = {"files": {DONE: {"tests": {"1 - get": "ok", "2 - head": "ok"}}}}
            main = {**MAIN_STATES, **{n: "judged" for n in names}}
            harness = Path(tmp)
            write_harness(harness, main)
            for name, data in (("pr", nginx), ("pr-states", {"states": MAIN_STATES})):
                (harness / f"{name}.json").write_text(json.dumps(data))
            subprocess.run([sys.executable, str(CI), "--branch", "b", "--base", "0" * 40, "--head", "1" * 40,
                            "--build", "success", "--test", "success", "--harness", str(harness),
                            "--pr-states", str(harness / "pr-states.json"),
                            "--results", str(harness / "pr.json"), "--verdict", str(harness / "v.json"),
                            "--comment", str(harness / "c.md")], capture_output=True)
            problems = json.loads((harness / "v.json").read_text())["problems"]
        removed = [p for p in problems if "judged on main, removed" in p]
        self.assertEqual(len(removed), 20)
        self.assertIn("… and 5 more", problems)


class SameAsMain(unittest.TestCase):
    def test_table(self):
        cases = [
            ([], False),
            (["docs/loop.md"], True),
            (["docs/a/b/c.png"], True),
            (["README.md", "CLAUDE.md"], True),
            (["scripts/run.sh", "perf/run.sh", "packaging/docker/Dockerfile"], True),
            (["docs/a b.md", "docs/é\n.md"], True),
            (["harness/README.md"], False),
            (["src/README.md"], False),
            (["tests/data/x.md"], False),
            (["Docs/a"], False),
            (["docsx/a"], False),
            (["docs"], False),
            ([".md"], False),
            (["x.MD"], False),
            (["README.mdx"], False),
            ([".gitattributes"], False),
            (["Cargo.lock"], False),
            (["docs/loop.md", "src/main.rs"], False),
            (["src/x.rs\ndocs/a.md"], False),
        ]
        for paths, expected in cases:
            with self.subTest(paths=paths):
                self.assertEqual(same_as_main.same_as_main(paths), expected)

    def git(self, repo, *args):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)

    def test_changed_lists_renames_deletions_and_quoted_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self.git(repo, "init", "-q")
            (repo / "docs").mkdir()
            (repo / "src").mkdir()
            (repo / "docs/old.md").write_text("same text\n" * 20)
            (repo / "src/gone.rs").write_text("fn main() {}\n")
            self.git(repo, "add", "-A")
            self.git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "base")
            self.git(repo, "mv", "docs/old.md", "src/new.md")
            self.git(repo, "rm", "-q", "src/gone.rs")
            (repo / "docs/a \"b\"é.md").write_text("x\n")
            self.git(repo, "add", "-A")
            paths = same_as_main.changed("HEAD", cwd=repo)
            self.assertEqual(sorted(paths), sorted(["docs/old.md", "src/new.md", "src/gone.rs",
                                                    "docs/a \"b\"é.md"]))
            self.assertFalse(same_as_main.same_as_main(paths))
            self.assertTrue(same_as_main.same_as_main(["docs/old.md", "docs/a \"b\"é.md"]))

    def test_script_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.git(Path(tmp), "init", "-q")
            run = subprocess.run([sys.executable, str(CI.parent / "same_as_main.py"), "--base", "f" * 40],
                                 cwd=tmp, capture_output=True, text=True)
            self.assertNotEqual(run.returncode, 0)




class Shards(unittest.TestCase):
    FILES = [f"f{i}.t" for i in range(20)]

    def test_parts_cover_every_file_once(self):
        seconds = {f: float(i) for i, f in enumerate(self.FILES[:15])}
        parts = run_tests.shard_files(self.FILES, 4, seconds)
        self.assertEqual(len(parts), 4)
        self.assertEqual(sorted(f for part in parts for f in part), sorted(self.FILES))
        for part in parts:
            self.assertEqual(part, [f for f in self.FILES if f in part])

    def test_balanced_by_seconds_longest_first(self):
        seconds = {"long.t": 60.0, "a.t": 20.0, "b.t": 20.0, "c.t": 20.0, "d.t": 10.0, "e.t": 10.0}
        parts = run_tests.shard_files(list(seconds), 2, seconds)
        loads = sorted(sum(seconds[f] for f in part) for part in parts)
        self.assertEqual(loads, [70.0, 70.0])
        self.assertIn("long.t", parts[0])

    def test_without_seconds_by_name_hash_and_same_everywhere(self):
        first = run_tests.shard_files(self.FILES, 4, {})
        self.assertEqual(first, run_tests.shard_files(list(self.FILES), 4, {}))
        self.assertEqual(sorted(f for part in first for f in part), sorted(self.FILES))
        self.assertGreater(sum(1 for part in first if part), 1)

    def test_handed_split_keeps_shards_disjoint_whatever_their_seconds(self):
        first = {f: float(i) for i, f in enumerate(self.FILES)}
        second = {f: float(len(self.FILES) - i) for i, f in enumerate(self.FILES)}
        own = [run_tests.shard_files(self.FILES, 4, seconds)[i]
               for i, seconds in enumerate((first, second, first, second))]
        self.assertNotEqual(sorted(f for part in own for f in part), sorted(self.FILES))
        for planned in (first, second, {}):
            plan = json.loads(json.dumps(run_tests.plan_split(self.FILES, 4, planned)))
            parts = [run_tests.handed_shard(self.FILES, i, 4, plan) for i in range(1, 5)]
            self.assertEqual(sorted(f for part in parts for f in part), sorted(self.FILES))
            self.assertEqual(parts, run_tests.shard_files(self.FILES, 4, planned))

    def test_handed_split_places_files_it_does_not_know_by_name(self):
        plan = run_tests.plan_split(self.FILES[:10], 3, {f: 1.0 for f in self.FILES[:5]})
        files = self.FILES[2:] + ["twinx_new.t"]
        parts = [run_tests.handed_shard(files, i, 3, plan) for i in range(1, 4)]
        self.assertEqual(sorted(f for part in parts for f in part), sorted(files))
        with self.assertRaisesRegex(ValueError, "not 4"):
            run_tests.handed_shard(files, 1, 4, plan)

    def test_no_seconds_anywhere_splits_by_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            for path in (None, "", f"{tmp}/missing.json"):
                self.assertEqual(run_tests.read_seconds(path), {})
            Path(tmp, "broken.json").write_text("{")
            self.assertEqual(run_tests.read_seconds(f"{tmp}/broken.json"), {})
            plan = run_tests.plan_split(self.FILES, 4, run_tests.read_seconds(f"{tmp}/missing.json"))
        self.assertEqual(plan, run_tests.plan_split(self.FILES, 4, {}))
        self.assertEqual(sorted(plan["files"]), sorted(self.FILES))

    def test_a_huge_integer_in_the_seconds_record_reads_as_no_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "twinx-seconds.json")
            path.write_text('{"files": {"a.t": {"seconds": 1%s}}}' % ("0" * 399))
            self.assertEqual(run_tests.read_seconds(path), {})

    def test_seconds_keep_only_test_files_with_real_seconds(self):
        data = {"files": {"a.t": {"seconds": 3}, "b.t": {"seconds": 0}, "c.t": {"seconds": True},
                          "d.t": {"seconds": float("nan")}, "../e.t": {"seconds": 1.0},
                          "f.t": {"seconds": "1"}, "g.t": {}, "h.t": 2.0}}
        self.assertEqual(run_tests.seconds_of(data), {"a.t": 3.0})
        for bad in (None, [], {"files": []}, {}):
            self.assertEqual(run_tests.seconds_of(bad), {})

    def archive(self, tmp, verdict, results):
        path = Path(tmp, "ci.zip")
        with zipfile.ZipFile(path, "w") as packed:
            if verdict is not None:
                packed.writestr("verdict.json", json.dumps(verdict))
            if results is not None:
                packed.writestr("results.json", json.dumps(results))
        return path

    def test_judged_seconds_only_from_a_passing_verdict(self):
        results = {"summary": {}, "files": {"a.t": {"seconds": 12.5}, "b.t": {"seconds": 0}}}
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(run_tests.judged_seconds(self.archive(tmp, {"passed": True}, results)), {"a.t": 12.5})
            for verdict, found in (({"passed": False}, results), ({"passed": "true"}, results),
                                   (None, results), ({"passed": True}, None)):
                self.assertEqual(run_tests.judged_seconds(self.archive(tmp, verdict, found)), {})
            Path(tmp, "junk.zip").write_text("not a zip")
            self.assertEqual(run_tests.judged_seconds(Path(tmp, "junk.zip")), {})
            self.assertEqual(run_tests.judged_seconds(Path(tmp, "missing.zip")), {})

    def test_record_keeps_older_seconds_for_files_not_measured_again(self):
        record = run_tests.record_seconds({"a.t": 10.0, "b.t": 40.0}, {"b.t": 50.04, "c.t": 5.0})
        self.assertEqual(record, {"files": {"a.t": {"seconds": 10.0}, "b.t": {"seconds": 50.0},
                                            "c.t": {"seconds": 5.0}}})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "twinx-seconds.json")
            path.write_text(json.dumps(record))
            self.assertEqual(run_tests.read_seconds(path), {"a.t": 10.0, "b.t": 50.0, "c.t": 5.0})

    def test_an_older_record_balances_files_it_does_not_know(self):
        seconds = {f: 5.0 * (i + 1) for i, f in enumerate(self.FILES)}
        actual = dict(seconds, **{"new.t": 50.0})
        parts = run_tests.shard_files(self.FILES + ["new.t"], 4, seconds)
        loads = [sum(actual[f] for f in part) for part in parts]
        self.assertLessEqual(max(loads) - min(loads), 30.0)
        unplanned = [sum(actual[f] for f in part) for part in run_tests.shard_files(self.FILES + ["new.t"], 4, {})]
        self.assertGreater(max(unplanned) - min(unplanned), 30.0)

    def test_planned_seconds_give_untimed_files_a_fixed_estimate(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "seconds.json"
            path.write_text(json.dumps(run_tests.record_seconds({}, {"a.t": 30.0, "gone.t": 9.0})))
            planned = run_tests.planned_seconds(["a.t", "new.t"], path)
            self.assertEqual(planned, {"a.t": 30.0, "new.t": run_tests.DEFAULT_SECONDS})
            self.assertEqual(run_tests.planned_seconds(["a.t"], Path(tmp) / "missing.json"),
                             {"a.t": run_tests.DEFAULT_SECONDS})

    def test_the_tree_plans_every_file_it_runs(self):
        files = run_tests.run_files()
        timed = run_tests.read_seconds(run_tests.SECONDS_FILE)
        self.assertTrue(timed)
        plan = run_tests.plan_split(files, 4, run_tests.planned_seconds(files))
        self.assertEqual(sorted(plan["files"]), sorted(files))
        self.assertEqual(plan, run_tests.plan_split(list(files), 4, run_tests.planned_seconds(list(files))))

    def test_workflows_split_and_order_by_twinx_seconds_not_nginx(self):
        root = Path(run_tests.__file__).resolve().parent.parent / ".github" / "workflows"
        judge_yml = (root / "ci.yml").read_text()
        caches = (root / "ci-caches.yml").read_text()
        split = judge_yml.split("Split the files by the seconds in the pull request's tree", 1)[1].split("- name:", 1)[0]
        self.assertIn("harness/seconds.json", split)
        self.assertIn("planned_seconds", split)
        self.assertNotIn("reference.json", split)
        self.assertNotIn("twinx-seconds", judge_yml)
        self.assertNotIn("needs: main", judge_yml)
        self.assertNotIn("needs.main", judge_yml)
        self.assertNotIn("twinx-seconds", caches)
        self.assertNotIn("seconds", caches)

    def test_refresh_opens_a_pull_request_only_when_the_split_or_the_seconds_move(self):
        files = ["a.t", "b.t", "c.t", "d.t"]
        older = {"a.t": 30.0, "b.t": 20.0, "c.t": 10.0, "d.t": 5.0}
        same = run_tests.seconds_refresh(files, older, {"a.t": 29.5, "b.t": 21.0}, count=2, moved=2.0)
        self.assertFalse(same["needed"])
        self.assertEqual(same["moved"], [])
        self.assertEqual(run_tests.seconds_of(same["record"]), {"a.t": 29.5, "b.t": 21.0, "c.t": 10.0, "d.t": 5.0})
        moved = run_tests.seconds_refresh(files, older, {"d.t": 7.5}, count=2, moved=2.0)
        self.assertFalse(moved["split_changed"])
        self.assertEqual(moved["moved"], ["d.t"])
        self.assertTrue(moved["needed"])
        split = run_tests.seconds_refresh(files, older, {"d.t": 1.0, "c.t": 1.0, "b.t": 1.0, "a.t": 1.0},
                                          count=2, moved=100.0)
        self.assertTrue(split["split_changed"])
        self.assertTrue(split["needed"])
        new = run_tests.seconds_refresh(files + ["e.t"], older, {"e.t": 5.0}, count=2, moved=2.0)
        self.assertEqual(new["moved"], ["e.t"])

    def test_shard_needs_a_handed_split(self):
        script = str(Path(run_tests.__file__))
        for args, says in ((["--shard", "1/2"], "--shard needs --split"),
                           (["--split", "x.json"], "--split needs --shard"),
                           (["--shard", "1/2", "--split", "/nonexistent/split.json"], "--split:")):
            run = subprocess.run([sys.executable, script, "--nginx", *args], capture_output=True, text=True)
            self.assertEqual(run.returncode, 2)
            self.assertIn(says, run.stderr)

    def test_parse_shard(self):
        self.assertEqual(run_tests.parse_shard("2/4"), (2, 4))
        for bad in ("0/4", "5/4", "x", "1/", "/4"):
            with self.assertRaises(ValueError):
                run_tests.parse_shard(bad)

    def part(self, shard, files, split=("a.t", "b.t")):
        return {"summary": {"target": "twinx", "image": "i", "shard": shard,
                            "seconds": 10, "finished_at": "t", "split": list(split)},
                "files": {f: {"file": f, "tests": {"1 - x": "ok"}} for f in files}}

    def test_merge_puts_parts_together(self):
        merged = run_tests.merge_shards([self.part("2/2", ["b.t"]), self.part("1/2", ["a.t"])])
        self.assertEqual(sorted(merged["files"]), ["a.t", "b.t"])
        self.assertEqual(merged["summary"]["files"], 2)
        self.assertEqual(merged["summary"]["target"], "twinx")

    def test_merge_fails_on_a_missing_double_or_overlapping_part(self):
        for parts in ([self.part("1/3", ["a.t"]), self.part("2/3", ["b.t"])],
                      [self.part("1/2", ["a.t"]), self.part("1/2", ["b.t"])],
                      [self.part("1/2", ["a.t"]), self.part("2/3", ["b.t"])],
                      [self.part("1/2", ["a.t"]), self.part("2/2", ["a.t"])],
                      [{"summary": {}, "files": {}}],
                      []):
            with self.assertRaises(ValueError):
                run_tests.merge_shards(parts)

    def test_merge_fails_unless_the_parts_cover_exactly_the_split(self):
        for parts, says in (
                ([self.part("1/2", ["a.t"]), self.part("2/2", [])], "missing ['b.t']"),
                ([self.part("1/2", ["a.t"]), self.part("2/2", ["b.t", "c.t"])], "not split ['c.t']"),
                ([self.part("1/2", ["a.t"]), self.part("2/2", ["b.t"], split=("a.t", "b.t", "c.t"))],
                 "different lists"),
                ([self.part("1/2", ["a.t"], split=()), self.part("2/2", ["b.t"], split=())], "not split"),
        ):
            with self.assertRaisesRegex(ValueError, re.escape(says)):
                run_tests.merge_shards(parts)
        part = self.part("1/1", ["a.t"])
        del part["summary"]["split"]
        with self.assertRaisesRegex(ValueError, "which files"):
            run_tests.merge_shards([part])


class BuildCopyTest(unittest.TestCase):
    @staticmethod
    def function(name):
        text = (CI.parent / "ci.sh").read_text()
        found = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.M | re.S)
        assert found, name
        return found.group(0)

    def build(self, before=":", cargo=":"):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            ci_dir, outside = tmp / "ci", tmp / "runner"
            (ci_dir / "pr").mkdir(parents=True)
            (outside / "fast").mkdir(parents=True)
            (outside / "twinx").write_text("secret\n")
            (outside / "fast/twinx").write_text("secret\n")
            script = "\n".join([
                "set -euo pipefail", "TWINX_PROFILE=fast",
                self.function("build"), self.function("no_link_on"),
                "fetch() { :; }",
                f'cargo_in() {{ (cd "$1" && {cargo}); }}',
                f'(cd "$CI_DIR/pr" && {before})',
                'status=0; build "$CI_DIR/pr" "$CI_DIR/pr-twinx" || status=$?',
                'exit "$status"'])
            run = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                                 env={**os.environ, "CI_DIR": str(ci_dir), "OUTSIDE": str(outside)})
            binary = ci_dir / "pr-twinx"
            copied = binary.read_text() if binary.exists() else None
            left = sorted(str(p.relative_to(outside)) for p in outside.rglob("*") if p.is_file())
            return run.returncode, run.stderr, copied, left

    def test_a_built_binary_is_copied(self):
        status, _, copied, left = self.build(cargo="mkdir -p target/fast && echo built > target/fast/twinx")
        self.assertEqual((status, copied, left), (0, "built\n", ["fast/twinx", "twinx"]))

    def test_no_binary_copies_nothing(self):
        status, _, copied, _ = self.build()
        self.assertEqual((status, copied), (0, None))

    def test_a_linked_binary_is_refused(self):
        status, err, copied, _ = self.build(cargo='mkdir -p target/fast && ln -s "$OUTSIDE/twinx" target/fast/twinx')
        self.assertEqual((status, copied), (1, None))
        self.assertIn("pr/target/fast/twinx is a symbolic link", err)

    def test_a_linked_directory_on_the_way_is_refused(self):
        for cargo, link in (('mkdir target && ln -s "$OUTSIDE" target/fast', "pr/target/fast"),
                            ('ln -s "$OUTSIDE" target', "pr/target")):
            with self.subTest(cargo=cargo):
                status, err, copied, _ = self.build(cargo=cargo)
                self.assertEqual((status, copied), (1, None))
                self.assertIn(f"{link} is a symbolic link", err)

    def test_a_linked_target_in_the_tree_is_refused_before_the_removal(self):
        status, err, copied, left = self.build(before='ln -s "$OUTSIDE" target', cargo="exit 3")
        self.assertEqual((status, copied, left), (1, None, ["fast/twinx", "twinx"]))
        self.assertIn("pr/target is a symbolic link", err)

    def run_ci_tests(self, tree):
        script = "\n".join([self.function("ci_tests"),
                             'docker() { echo "$1" >> "$CALLS"; [ "$1" != run ] || echo "${@: -1}" >> "$CALLS"; }',
                             'status=0; ci_tests "$1" || status=$?', 'exit "$status"'])
        calls = tree.parent / "calls"
        run = subprocess.run(["bash", "-c", script, "bash", str(tree)], capture_output=True, text=True,
                             env={**os.environ, "CALLS": str(calls), "CI_TESTS_IMAGE": "image"})
        return run.returncode, run.stderr, calls.read_text().split() if calls.exists() else []

    def test_a_missing_test_ci_fails_without_docker(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp) / "pr"
            (tree / "harness").mkdir(parents=True)
            (tree / "harness/test_judge.py").write_text("")
            status, err, calls = self.run_ci_tests(tree)
            self.assertEqual((status, calls), (1, []))
            self.assertIn("has no harness/test_ci.py", err)
            (tree / "harness/test_ci.py").write_text("")
            status, _, calls = self.run_ci_tests(tree)
            self.assertEqual((status, calls), (0, ["pull", "run", "harness/test_ci.py"]))

    def unit_status(self, docs_only, test_ci):
        with tempfile.TemporaryDirectory() as tmp:
            ci_dir = Path(tmp)
            (ci_dir / "out").mkdir()
            (ci_dir / "pr/harness").mkdir(parents=True)
            if test_ci:
                (ci_dir / "pr/harness/test_ci.py").write_text("")
            script = "\n".join([
                "set -euo pipefail", 'OUT="$CI_DIR/out"',
                self.function("unit"), self.function("ci_tests"), self.function("timed"),
                "copy_tree() { :; }", "fetch() { :; }", "unit_tests() { :; }",
                "docker() { :; }", f"same_as_main() {{ {'true' if docs_only else 'false'}; }}", "unit"])
            subprocess.run(["bash", "-c", script], check=True, capture_output=True,
                           env={**os.environ, "CI_DIR": str(ci_dir), "IMAGE": "i", "CI_TESTS_IMAGE": "j"})
            return (ci_dir / "out/unit-status").read_text().splitlines()

    def test_unit_records_ci_tests(self):
        self.assertIn("ci_tests=failure", self.unit_status(False, False))
        self.assertIn("ci_tests=success", self.unit_status(False, True))
        self.assertIn("ci_tests=skipped", self.unit_status(True, False))

    def test_unit_runs_ci_tests_beside_the_unit_tests(self):
        with tempfile.TemporaryDirectory() as tmp:
            ci_dir = Path(tmp)
            (ci_dir / "out").mkdir()
            (ci_dir / "pr/harness").mkdir(parents=True)
            (ci_dir / "pr/harness/test_ci.py").write_text("")
            (ci_dir / "pr/Cargo.toml").write_text("")
            script = "\n".join([
                "set -euo pipefail", 'OUT="$CI_DIR/out"',
                self.function("unit"), self.function("ci_tests"), self.function("timed"),
                "copy_tree() { :; }", "fetch() { :; }", "same_as_main() { false; }",
                'unit_tests() { touch "$CI_DIR/unit-started"; false; }',
                'docker() { [ "$1" != run ] && return 0; for _ in $(seq 50); do '
                '[ -f "$CI_DIR/unit-started" ] && { echo ci-tests-ran; return 0; }; sleep 0.1; done; return 1; }',
                "unit"])
            run = subprocess.run(["bash", "-c", script], check=True, capture_output=True, text=True,
                                 env={**os.environ, "CI_DIR": str(ci_dir), "IMAGE": "i", "CI_TESTS_IMAGE": "j"})
            status = (ci_dir / "out/unit-status").read_text().splitlines()
            self.assertEqual(status, ["test=failure", "ci_tests=success"])
            self.assertIn("ci-tests-ran", run.stdout)

    def run_unit_tests(self, compile, failing="", part="", listed="a: test\nb: test\nc: test\n"):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = {name: json.dumps({"reason": "compiler-artifact", "profile": {"test": True},
                                          "target": {"name": name}, "manifest_path": f"/crates/{name}/Cargo.toml",
                                          "executable": f"/target/{name}"}) for name in ("lib", "main", "twinx")}
            script = "\n".join([
                "set -euo pipefail", *map(self.function, ("unit_tests", "test_binaries", "start_tests", "part_of_tests", "run_test_binaries", "timed")),
                f"compile_unit_tests() {{ {compile}; }}",
                'cargo_in() { echo "ran doc-tests"; }',
                'rust_in() { [ "${5:-}" != --list ] || { printf "%s" "$LISTED"; return; }; touch "$CI_DIR/${4##*/}-started"; echo "ran $4 in $3${6:+ ${*:6}}"; [ "${4##*/}" != "$FAILING" ]; }',
                'unit_tests /tree && echo passed || echo failed'])
            run = subprocess.run(["bash", "-c", script], check=True, capture_output=True, text=True,
                                 env={**os.environ, "CI_DIR": tmp, "TWINX_UNIT_THREADS": "8", "TWINX_UNIT_PROFILE": "unit",
                                      "FAILING": failing, "LIB": artifact["lib"], "MAIN": artifact["main"],
                                      "TWINX": artifact["twinx"], "SERVER_TEST_THREADS": "16", "OWN_PROCESS": "_own",
                                      "UNIT_PART": part, "LISTED": listed})
            return [line for line in run.stdout.splitlines() if not line.startswith("ci: ")]

    def test_every_test_binary_runs_and_a_failure_of_one_fails(self):
        both = 'echo "$LIB"; echo "$MAIN"'
        ran = ["ran /target/lib in /crates/lib", "ran /target/main in /crates/main", "ran doc-tests"]
        self.assertEqual(self.run_unit_tests(both), ran + ["passed"])
        for failing in ("lib", "main"):
            self.assertEqual(self.run_unit_tests(both, failing), ran + ["failed"])

    def test_twinx_runs_what_needs_its_own_process_apart_and_the_rest_together(self):
        self.assertEqual(self.run_unit_tests('echo "$TWINX"'),
                         ["ran /target/twinx in /crates/twinx _own", "ran /target/twinx in /crates/twinx --skip _own",
                          "ran doc-tests", "passed"])
        self.assertEqual(self.run_unit_tests('echo "$TWINX"', "twinx")[-1], "failed")

    def test_the_two_parts_run_every_test_once(self):
        both = 'echo "$LIB"; echo "$TWINX"'
        self.assertEqual(self.run_unit_tests(both, part="1/2"),
                         ["ran /target/twinx in /crates/twinx --exact b", "ran doc-tests", "passed"])
        self.assertEqual(self.run_unit_tests(both, part="2/2"),
                         ["ran /target/lib in /crates/lib", "ran /target/twinx in /crates/twinx _own",
                          "ran /target/twinx in /crates/twinx --exact a c", "passed"])
        for part in ("1/2", "2/2"):
            self.assertEqual(self.run_unit_tests(both, "twinx", part)[-1], "failed")
            self.assertEqual(self.run_unit_tests(both, part=part, listed="")[-1], "failed")

    def test_a_failure_in_either_part_of_the_unit_tests_fails(self):
        for first, second, test in (("success", "success", "success"), ("failure", "success", "failure"),
                                    ("success", "failure", "failure"), ("success", "", "failure")):
            with tempfile.TemporaryDirectory() as tmp:
                parts, out = Path(tmp) / "parts", Path(tmp) / "out"
                out.mkdir()
                for name, text in (("shard-1/pr-status", "build=success\ntest=skipped\n"), ("shard-1/results.json", "{"),
                                   ("unit-1/unit-status", f"test={first}\nci_tests=success\n"),
                                   ("unit-2/unit-status", f"test={second}\nci_tests=skipped\n")):
                    (parts / name).parent.mkdir(parents=True, exist_ok=True)
                    (parts / name).write_text(text)
                AggregateReason.run_aggregate(self, parts, out)
                self.assertEqual((out / "pr-status").read_text(), f"build=success\ntest={test}\nci_tests=success\n")

    def test_a_test_binary_runs_while_the_next_one_is_compiled(self):
        waits = ('echo "$LIB"; for _ in $(seq 50); do [ ! -f "$CI_DIR/lib-started" ] || { echo "$MAIN"; return 0; }; '
                 'sleep 0.1; done; return 1')
        self.assertEqual(self.run_unit_tests(waits)[-1], "passed")

    def test_unit_tests_that_do_not_compile_fail(self):
        self.assertEqual(self.run_unit_tests('echo "$LIB"; return 101')[-1], "failed")
        self.assertEqual(self.run_unit_tests(":"), ["failed"])

    def test_manifests_never_read_through_a_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            tree, outside = tmp / "pr", tmp / "runner"
            (tree / "vendor/own").mkdir(parents=True)
            (outside / "crate").mkdir(parents=True)
            (outside / "secret").write_text("secret\n")
            (outside / "crate/Cargo.toml").write_text("secret\n")
            (tree / "Cargo.toml").write_text("[package]\n")
            (tree / "Cargo.lock").symlink_to(outside / "secret")
            (tree / "vendor/own/Cargo.toml").write_text("[package]\n")
            (tree / "vendor/linked").symlink_to(outside / "crate")
            script = self.function("manifests") + 'manifests "$1"'
            run = subprocess.run(["bash", "-c", script, "bash", str(tree)], capture_output=True, text=True)
            lines = run.stdout.splitlines()
            self.assertIn("link Cargo.lock", lines)
            self.assertIn("link vendor/linked/Cargo.toml", lines)
            self.assertEqual(len([line for line in lines if line.endswith("  Cargo.toml")]), 1)
            self.assertEqual(len([line for line in lines if line.endswith("  vendor/own/Cargo.toml")]), 1)
            self.assertEqual(len(lines), 4)


class TestStates(unittest.TestCase):
    UPSTREAM_COMMIT = "cf2b5bf5f98f578a0a3da13c8c507c996f5f74fe"
    UPSTREAM_FILES = 512

    def setUp(self):
        self.data = run_tests.tomllib.loads((run_tests.HARNESS / "tests.toml").read_text())
        self.states = run_tests.states()

    def test_every_upstream_file_has_exactly_one_state(self):
        dockerfile = (run_tests.TESTS_DIR / "Dockerfile").read_text()
        self.assertIn(f"ARG NGINX_TESTS_COMMIT={self.UPSTREAM_COMMIT}\n", dockerfile)
        listed = self.data["judged"] + self.data["pending"] + list(self.data["out"])
        self.assertEqual(len(listed), len(set(listed)))
        self.assertEqual(len(listed), self.UPSTREAM_FILES)
        self.assertFalse([n for n in listed if not run_tests.EXTRA_NAME.fullmatch(n) or "/" in n])

    def test_lists_are_sorted_and_hold_no_extra_file(self):
        for state in ("judged", "pending"):
            self.assertEqual(self.data[state], sorted(self.data[state]))
        self.assertEqual(list(self.data["out"]), sorted(self.data["out"]))
        listed = self.data["judged"] + self.data["pending"] + list(self.data["out"])
        self.assertFalse([n for n in listed if n.startswith("twinx_")])

    def test_out_entries_are_upstream_files_with_reasons(self):
        listed = set(self.data["judged"]) | set(self.data["pending"])
        extra = {p.name for p in (run_tests.TESTS_DIR / "extra").rglob("twinx_*.t")}
        for name, reason in self.data["out"].items():
            self.assertTrue(isinstance(reason, str) and reason.strip(), name)
            self.assertTrue(run_tests.EXTRA_NAME.fullmatch(name), name)
            self.assertFalse(name.startswith("twinx_"), name)
            self.assertNotIn(name, listed)
            self.assertEqual(self.states.get(name), "out", name)
            for named in re.findall(r"extra/(twinx_[A-Za-z0-9_.-]+?\.t)", reason):
                self.assertIn(named, extra, name)

    def test_judged_is_the_listed_and_the_extra_files(self):
        judged = {n for n, s in self.states.items() if s == "judged"}
        extra = {p.name for p in (run_tests.TESTS_DIR / "extra").glob("*.t")}
        self.assertEqual(judged, set(self.data["judged"]) | extra)
        self.assertEqual({n for n, s in self.states.items() if s == "pending" and not n.startswith("twinx_")},
                         set(self.data["pending"]))

    def write(self, tmp, toml, files=()):
        (tmp / "tests.toml").write_text(toml)
        for name, text in files:
            path = tmp / "nginx-tests" / "extra" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)

    def test_root_files_come_from_tests_toml(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            self.write(tmp, 'root = ["a.t"]\njudged = ["b.t"]\npending = ["a.t"]\n', [])
            self.assertEqual(run_tests.root_files(tmp), {"a.t"})
            self.assertEqual(run_tests.states(tmp), {"a.t": "pending", "b.t": "judged"})
            self.write(tmp, 'root = "a.t"\npending = ["a.t"]\n', [])
            self.assertRaises(ValueError, run_tests.states, tmp)
            self.write(tmp, 'root = ["twinx_a.t"]\n', [("twinx_a.t", "")])
            self.assertEqual(run_tests.root_files(tmp), {"twinx_a.t"})
            self.assertEqual(run_tests.states(tmp), {"twinx_a.t": "judged"})
            self.write(tmp, 'root = ["a/b.t"]\n', [])
            self.assertRaises(ValueError, run_tests.states, tmp)
        self.assertLessEqual({"h3_bpf.t", "h3_bpf_upgrade.t", "twinx_h3_bpf_migration.t"}, run_tests.root_files())
        self.assertEqual({n: self.states[n] for n in run_tests.root_files()},
                         {"h3_bpf.t": "judged", "h3_bpf_upgrade.t": "judged",
                          "proxy_bind_transparent.t": "judged",
                          "proxy_bind_transparent_capability.t": "judged",
                          "twinx_h3_bpf_migration.t": "judged",
                          "twinx_stream_udp_proxy_bind_transparent.t": "judged",
                          "twinx_worker_dumpable.t": "judged"})

    def test_extra_directory_is_the_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            self.write(tmp, 'judged = ["a.t"]\npending = ["b.t"]\n[out]\n"c.t" = "why"\n',
                       [("twinx_a.t", ""), ("pending/twinx_b.t", ""), ("out/twinx_c.t", ""),
                        ("out/twinx_c.reason", "no reason to run\n")])
            self.assertEqual(run_tests.states(tmp), {
                "a.t": "judged", "b.t": "pending", "c.t": "out",
                "twinx_a.t": "judged", "twinx_b.t": "pending", "twinx_c.t": "out"})

    def test_judged_and_pending_run_and_out_does_not(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}):
            os.environ.pop("NGINX_TESTS_EXTRA", None)
            tmp = Path(tmp)
            self.write(tmp, 'judged = ["b.t"]\npending = ["a.t"]\n[out]\n"c.t" = "why"\n',
                       [("twinx_a.t", ""), ("pending/twinx_b.t", ""), ("out/twinx_c.t", ""),
                        ("out/twinx_c.reason", "why\n")])
            self.assertEqual(run_tests.run_files(tmp), ["a.t", "b.t", "twinx_a.t", "twinx_b.t"])

    def test_main_runs_the_judged_and_pending_files(self):
        with mock.patch.dict(os.environ, {}):
            os.environ.pop("NGINX_TESTS_EXTRA", None)
            files = run_tests.run_files()
        self.assertEqual(len(files), len(set(files)))
        self.assertEqual(set(files), {n for n, s in self.states.items() if s in ("judged", "pending")})
        self.assertNotIn("proxy_h2_keepalive.t", files)

    def test_ci_checks_out_the_pull_request_head_not_the_merge(self):
        text = (run_tests.REPO / ".github/workflows/ci.yml").read_text()
        for path in (".github/workflows/ci.yml", "harness/ci.sh"):
            self.assertNotIn("HEAD^", (run_tests.REPO / path).read_text(), path)
        checkouts = text.split("uses: actions/checkout@v7")[1:]
        self.assertEqual(len(checkouts), 3)
        for checkout in checkouts:
            self.assertIn("ref: ${{ github.event.pull_request.head.sha }}", checkout.split("- ", 1)[0])
        self.assertEqual(text.count("harness/ci.sh merge_base"), 2)

    def test_merge_base_is_where_the_branch_left_main(self):
        def git(repo, *args):
            return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                                  check=True, capture_output=True, text=True).stdout.strip()
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            git(repo, "init", "-q", "-b", "main")
            git(repo, "commit", "-q", "--allow-empty", "-m", "cut")
            cut = git(repo, "rev-parse", "HEAD")
            git(repo, "checkout", "-q", "-b", "pr")
            git(repo, "commit", "-q", "--allow-empty", "-m", "pr")
            git(repo, "checkout", "-q", "main")
            git(repo, "commit", "-q", "--allow-empty", "-m", "later main")
            git(repo, "update-ref", "refs/remotes/origin/main", "main")
            git(repo, "checkout", "-q", "--detach", "pr")
            body = re.search(r"^merge_base\(\) \{\n.*?^\}\n", (CI.parent / "ci.sh").read_text(), re.M | re.S).group(0)
            run = subprocess.run(["bash", "-c", "set -euo pipefail\n" + body + "merge_base"], cwd=repo,
                                 env=dict(os.environ, BASE_REF="main"), capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(run.stdout, cut + "\n")

    def test_ci_keys_name_no_nginx_reference(self):
        out = subprocess.run(["bash", str(run_tests.HARNESS / "ci-keys.sh")], cwd=run_tests.REPO,
                             capture_output=True, text=True, check=True).stdout
        self.assertEqual(sorted(line.split("=", 1)[0] for line in out.splitlines()), ["build", "unit"])
        for path in (".github/workflows/ci.yml", ".github/workflows/ci-caches.yml", "harness/ci.sh"):
            text = (run_tests.REPO / path).read_text()
            self.assertNotIn("reference", text, path)
            self.assertNotIn("--nginx", text, path)

    def test_extra_run_files_are_the_extra_judged_and_pending(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            self.write(tmp, 'judged = ["a.t"]\npending = ["b.t"]\n',
                       [("twinx_a.t", ""), ("pending/twinx_b.t", ""), ("out/twinx_c.t", ""),
                        ("out/twinx_c.reason", "why\n")])
            self.assertEqual(run_tests.extra_run_files(tmp), ["twinx_a.t", "twinx_b.t"])

    NGINX_OUT = {"files": {
        "twinx_pass.t": {"planned": 2, "skip_all": None, "tests": {"1 a": "ok", "2 b": "ok"}, "exit": 0},
        "twinx_todo.t": {"planned": 3, "skip_all": None, "exit": 0,
                         "tests": {"1 a": "ok", "2 b": "not ok", "3 c": "skip"}},
        "twinx_whole.t": {"planned": 0, "skip_all": "no FCGI", "tests": {}, "exit": 0},
        "twinx_fail.t": {"planned": 4, "skip_all": None, "exit": 2,
                         "tests": {"1 a": "ok", "2 b": "not ok", "3 c": "skip"}},
        "twinx_died.t": {"planned": 2, "skip_all": None, "tests": {"1 a": "ok", "2 b": "ok"}, "exit": 255},
        "twinx_dead.t": {"planned": None, "skip_all": None, "tests": {}, "exit": 255},
        "twinx_hung.t": {"planned": None, "skip_all": None, "tests": {}, "exit": None},
    }}

    def test_nginx_failures_are_not_skips_or_todo(self):
        self.assertEqual(run_tests.nginx_failures(self.NGINX_OUT, {}), {
            "twinx_fail.t": "not ok: 2, 4",
            "twinx_died.t": "exit 255",
            "twinx_dead.t": "no subtest ran, exit 255",
            "twinx_hung.t": "timed out",
        })

    def test_nginx_failures_leave_out_what_is_recorded(self):
        records = {"twinx_fail.t": {"subtests": {"2 b": "not ok", "4 d": "not ok"}},
                   "twinx_died.t": {"exit": 255}, "twinx_dead.t": {"did_not_run": "why"},
                   "twinx_hung.t": {"did_not_run": "why"}}
        self.assertEqual(run_tests.nginx_failures(self.NGINX_OUT, records), {"twinx_hung.t": "timed out"})
        records["twinx_fail.t"] = {"subtests": {"4 d": "not ok"}}
        records["twinx_died.t"] = {"exit": 1}
        self.assertEqual(run_tests.nginx_failures(self.NGINX_OUT, records), {
            "twinx_fail.t": "not ok: 2", "twinx_died.t": "exit 255", "twinx_hung.t": "timed out"})

    def test_nginx_summary_names_the_failing_files_apart(self):
        text = run_tests.nginx_summary(self.NGINX_OUT, {"twinx_dead.t": {"did_not_run": "why"}})
        self.assertIn("3 of 7 files fail on nginx; 1 pass every subtest.", text)
        failed, others = text.split("Files that do not fail but do not pass every subtest:")
        self.assertIn("| twinx_fail.t | 1 / 4 | not ok: 2, 4 |", failed)
        self.assertIn("| twinx_died.t | 2 / 2 | exit 255 |", failed)
        self.assertIn("| twinx_hung.t | 0 / 0 | timed out |", failed)
        self.assertIn("| twinx_todo.t | 1 / 3 | 1 skipped, 1 TODO |", others)
        self.assertIn("| twinx_whole.t | 0 / 0 | skipped whole: no FCGI |", others)
        self.assertIn("| twinx_dead.t | 0 / 0 | known not to run on nginx |", others)
        self.assertNotIn("twinx_pass.t", text)

    def test_the_extra_run_fails_after_the_summary_and_still_uploads(self):
        workflow = (run_tests.REPO / ".github" / "workflows" / "nginx-extra.yml").read_text()
        step = workflow.split("- name: Write the summary and fail if a file fails on nginx\n")[1]
        script, upload = step.split("- uses: actions/upload-artifact")
        self.assertIn("if: always()", script)
        self.assertIn("if: always()", upload)
        self.assertLess(script.index("nginx_summary"), script.index("sys.exit"))
        script = textwrap.dedent(script.split("run: |\n")[1])
        for names, status in ((["twinx_pass.t", "twinx_todo.t", "twinx_whole.t"], 0), (list(self.NGINX_OUT["files"]), 1)):
            with self.subTest(names=names), tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "nginx-extra").mkdir()
                files = {name: self.NGINX_OUT["files"][name] for name in names}
                (Path(tmp) / "nginx-extra" / "results.json").write_text(json.dumps({"files": files}))
                summary = Path(tmp) / "summary"
                run = subprocess.run(["bash", "-e", "-c", script], cwd=run_tests.REPO, capture_output=True, text=True,
                                     env=dict(os.environ, RUNNER_TEMP=tmp, GITHUB_STEP_SUMMARY=str(summary)))
                self.assertEqual(run.returncode, status, run.stderr)
                self.assertIn("## Extra tests on nginx", summary.read_text())
                self.assertEqual("twinx_died.t fails on nginx: exit 255" in run.stderr, status == 1)

    def test_unknown_keys_are_refused(self):
        for toml in ('judged = []\npendng = ["a.t"]\n', 'judged = []\n[outs]\n"a.t" = "why"\n'):
            with self.subTest(toml=toml), tempfile.TemporaryDirectory() as tmp:
                self.write(Path(tmp), toml)
                with self.assertRaisesRegex(ValueError, "unknown keys"):
                    run_tests.states(Path(tmp))

    def test_invalid_placements_are_refused(self):
        cases = [
            ('judged = ["a.t"]\npending = ["a.t"]\n', []),
            ('judged = ["a.t"]\n[out]\n"a.t" = "why"\n', []),
            ('[out]\n"a.t" = " "\n', []),
            ('judged = ["twinx_a.t"]\n', []),
            ('judged = []\n', [("twinx_a.t", ""), ("pending/twinx_a.t", "")]),
            ('judged = []\n', [("out/twinx_a.t", "")]),
        ]
        for toml, files in cases:
            with self.subTest(toml=toml, files=files), tempfile.TemporaryDirectory() as tmp:
                self.write(Path(tmp), toml, files)
                with self.assertRaises(ValueError):
                    run_tests.states(Path(tmp))


class NginxNotPassing(unittest.TestCase):
    DEAD = {"planned": None, "skip_all": None, "tests": {}, "exit": 255, "stderr": "Execution of x.t aborted.\n"}
    REFERENCE = {
        "all_ok.t": {"tests": {"1 - get": "ok", "2 - head": "ok"}, "exit": 0},
        "mixed.t": {"tests": {"10 - late": "not ok", "2 - head": "skip", "1 - get": "ok", "3": "not ok"}, "exit": 1},
        "skipped.t": {"planned": 0, "skip_all": "not yet", "tests": {}, "exit": 0},
        "dead.t": DEAD,
    }

    def written(self, tmp):
        found = nginx_not_passing.records(self.REFERENCE, list(self.REFERENCE))
        nginx_not_passing.write(found, tmp)
        return found

    def test_records_hold_what_the_judge_does_not_expect(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.written(tmp)
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), ["dead.t.json", "mixed.t.json", "skipped.t.json"])
            read = run_tests.nginx_not_passing(list(self.REFERENCE), tmp)
        self.assertEqual(read["all_ok.t"], {"subtests": {}, "skip_all": None, "did_not_run": None})
        self.assertEqual(list(read["mixed.t"]["subtests"].items()),
                         [("2 - head", "skip"), ("3", "not ok"), ("10 - late", "not ok")])
        self.assertEqual(read["skipped.t"]["skip_all"], "not yet")
        self.assertEqual(read["dead.t"]["did_not_run"], "Execution of x.t aborted.")
        for name, result in self.REFERENCE.items():
            ok = {k for k, s in result["tests"].items() if s == "ok"}
            self.assertEqual(set(result["tests"]) - set(read[name]["subtests"]), ok)

    def test_rewrite_drops_records_of_files_nginx_now_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.written(tmp)
            (Path(tmp) / "notes.txt").write_text("kept")
            nginx_not_passing.write({}, tmp)
            self.assertEqual([p.name for p in Path(tmp).iterdir()], ["notes.txt"])

    def test_rewrite_keeps_the_why_of_subtests_still_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.written(tmp)
            path = Path(tmp) / "mixed.t.json"
            data = json.loads(path.read_text())
            data["why"] = {"2 - head": "only for 32-bit time_t", "3": "todo"}
            path.write_text(json.dumps(data))
            self.assertEqual(run_tests.nginx_records(tmp)["mixed.t"]["why"], data["why"])
            reference = {**self.REFERENCE, "mixed.t": {"tests": {"2 - head": "skip", "3": "ok"}, "exit": 0}}
            nginx_not_passing.write(nginx_not_passing.records(reference, list(reference)), tmp)
            self.assertEqual(run_tests.nginx_records(tmp)["mixed.t"]["why"], {"2 - head": "only for 32-bit time_t"})

    def test_a_file_missing_from_the_nginx_results_stops_the_record(self):
        with self.assertRaisesRegex(ValueError, "not in the nginx results: gone.t"):
            nginx_not_passing.records(self.REFERENCE, ["all_ok.t", "gone.t"])

    def test_reader_refuses_malformed_records(self):
        bad = {
            "x.json": "{}",
            "a.t.json": "{}",
            "b.t.json": '{"subtests": {"1 - get": "ok"}}',
            "c.t.json": '{"subtests": {"get": "not ok"}}',
            "d.t.json": '{"other": 1}',
            "e.t.json": '{"skip_all": ""}',
            "f.t.json": '{"subtests": {}}',
            "g.t.json": '{"subtests": {"3": "skip"}, "why": {}}',
            "h.t.json": '{"subtests": {"3": "skip"}, "why": {"4": "x"}}',
            "i.t.json": '{"subtests": {"3": "skip"}, "why": {"3": " "}}',
            "j.t.json": '{"skip_all": "no", "why": {"3": "x"}}',
        }
        for file, text in bad.items():
            with self.subTest(file=file), tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / file).write_text(text)
                with self.assertRaises(ValueError):
                    run_tests.nginx_records(tmp)

    def test_every_judged_file_appears_and_every_record_is_of_a_file_run(self):
        names = run_tests.main_run_files()
        read = run_tests.nginx_not_passing(names)
        self.assertEqual(sorted(read), sorted(names))
        self.assertLessEqual(set(run_tests.nginx_records()), set(names))
        self.assertTrue(run_tests.nginx_records())


class KeepTestdir(unittest.TestCase):
    PLAIN = {"subtests": {}, "skip_all": None, "did_not_run": None}

    def run_kept(self, status, stdout, dest, record=PLAIN, leave=True, outer_timeout=False, runs=None):
        runs = [] if runs is None else runs

        def docker(command, **kwargs):
            runs.append(command)
            if command[:2] == ["docker", "run"] and "--name" in command:
                mount = next(a for a in command if a.endswith(":/testdir"))
                testdir = Path(mount.removesuffix(":/testdir")) / "nginx-test-abc"
                if leave:
                    testdir.mkdir()
                    (testdir / "error.log").write_text("exited on signal 9")
                    (testdir / "nginx.conf").write_text("events {}")
                    os.symlink("/etc/passwd", testdir / "link")
                if outer_timeout:
                    os.chmod(testdir, 0)
                    raise subprocess.TimeoutExpired(command, 330, output=stdout, stderr="")
            if command[:2] == ["docker", "run"] and "chmod" in command:
                mount = next(a for a in command if a.endswith(":/testdir"))
                for top, dirs, _ in os.walk(mount.removesuffix(":/testdir")):
                    for d in dirs:
                        os.chmod(os.path.join(top, d), 0o777)
            return mock.Mock(stdout=stdout, stderr="", returncode=status)

        with mock.patch.object(run_tests.subprocess, "run", side_effect=docker), \
                mock.patch.object(run_tests, "testdir_root", return_value=Path(dest)):
            result = run_tests.run_file("tag", "access.t", Path("/bin/twinx"), keep=(Path(dest) / "kept", record))
        return result, runs[0]

    def test_a_failing_judged_file_keeps_its_regular_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, command = self.run_kept(2, "1..6\nok 1\nok 2\nok 3\n", tmp)
            kept = Path(tmp) / "kept" / "access.t" / "nginx-test-abc"
            self.assertTrue(result["testdir_kept"])
            self.assertEqual((kept / "error.log").read_text(), "exited on signal 9")
            self.assertEqual(sorted(p.name for p in kept.iterdir()), ["error.log", "nginx.conf"])
            self.assertEqual([p.name for p in Path(tmp).iterdir()], ["kept"])
        self.assertIn("TEST_NGINX_LEAVE=1", command)
        self.assertIn("TMPDIR=/testdir", command)
        script = command[command.index("-c") + 1]
        self.assertIn("else find /testdir -mindepth 1 -maxdepth 1 -exec chmod -R a+rwX {} +; fi", script)
        self.assertNotIn("chmod -R a+rwX /testdir", script)

    def test_a_passing_file_or_an_expected_failure_keeps_nothing(self):
        expected = {"subtests": {"2": "not ok"}, "skip_all": None, "did_not_run": None, "exit": 1}
        for status, stdout, record in [(0, "1..2\nok 1\nok 2\n", self.PLAIN),
                                       (1, "1..2\nok 1\nnot ok 2\n", expected)]:
            with self.subTest(status=status), tempfile.TemporaryDirectory() as tmp:
                result, _ = self.run_kept(status, stdout, tmp, record)
                self.assertNotIn("testdir_kept", result)
                self.assertFalse((Path(tmp) / "kept").exists())
                self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_a_dir_removed_in_the_container_is_not_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, command = self.run_kept(0, "1..2\nok 1\n", tmp, leave=False)
            self.assertNotIn("testdir_kept", result)
            self.assertEqual(list(Path(tmp).iterdir()), [])
        self.assertIn("rm -rf /testdir/*", " ".join(command))

    def test_a_copy_error_is_recorded_and_changes_nothing_else(self):
        stdout = "1..6\nok 1\nok 2\nok 3\n"
        with tempfile.TemporaryDirectory() as tmp:
            plain, _ = self.run_kept(2, stdout, tmp)
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(run_tests.shutil, "copyfile", side_effect=OSError(28, "No space left on device")):
                result, _ = self.run_kept(2, stdout, tmp)
            self.assertIn("No space left on device", result["testdir_error"])
            self.assertNotIn("testdir_kept", result)
            self.assertEqual(list(Path(tmp).iterdir()), [Path(tmp) / "kept"])
            self.assertEqual(list((Path(tmp) / "kept").iterdir()), [])
        changed = {k: v for k, v in result.items() if k != "testdir_error"}
        self.assertEqual({k: v for k, v in changed.items() if k != "seconds"},
                         {k: v for k, v in plain.items() if k not in ("seconds", "testdir_kept")})

    def test_a_dir_with_no_regular_file_is_not_marked_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(run_tests, "keep_testdir", return_value=0):
                result, _ = self.run_kept(2, "1..6\nok 1\n", tmp)
            self.assertNotIn("testdir_kept", result)
            self.assertNotIn("testdir_error", result)
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_an_outer_timeout_opens_the_dir_in_a_container_and_removes_it(self):
        runs = []
        with tempfile.TemporaryDirectory() as tmp:
            result, command = self.run_kept(None, "1..6\nok 1\n", tmp, outer_timeout=True, runs=runs)
            self.assertTrue(result["timed_out"])
            self.assertTrue(result["testdir_kept"])
            kept = Path(tmp) / "kept" / "access.t" / "nginx-test-abc"
            self.assertEqual(sorted(p.name for p in kept.iterdir()), ["error.log", "nginx.conf"])
            self.assertEqual(list(Path(tmp).iterdir()), [Path(tmp) / "kept"])
        mount = next(a for a in command if a.endswith(":/testdir"))
        opened = [r for r in runs if r[:2] == ["docker", "run"] and "chmod" in r]
        self.assertEqual(len(opened), 1)
        self.assertIn(mount, opened[0])
        self.assertIn("65534:65534", opened[0])
        self.assertEqual(opened[0][opened[0].index("tag") + 1:],
                         ["find", "/testdir", "-mindepth", "1", "-maxdepth", "1",
                          "-exec", "chmod", "-R", "a+rwX", "{}", "+"])

    def test_a_dir_left_behind_is_opened_in_a_container_and_removed(self):
        runs = []
        real = shutil.rmtree
        calls = []

        def stubborn(path, *args, **kwargs):
            calls.append(path)
            if len(calls) == 1:
                return None
            return real(path, *args, **kwargs)

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(run_tests.shutil, "rmtree", side_effect=stubborn):
                result, _ = self.run_kept(0, "1..2\nok 1\nok 2\n", tmp, runs=runs)
            self.assertEqual(list(Path(tmp).iterdir()), [])
        self.assertNotIn("testdir_kept", result)
        self.assertEqual(len([r for r in runs if "chmod" in r]), 1)

    def test_without_keep_the_test_dir_stays_in_the_tmpfs(self):
        runs = []
        done = mock.Mock(stdout="1..1\nnot ok 1\n", stderr="", returncode=1)
        with mock.patch.object(run_tests.subprocess, "run", side_effect=lambda *a, **k: runs.append(a[0]) or done):
            result = run_tests.run_file("tag", "access.t", Path("/bin/twinx"))
        self.assertNotIn("TEST_NGINX_LEAVE=1", runs[0])
        self.assertFalse(any(a.endswith(":/testdir") for a in runs[0]))
        self.assertNotIn("testdir_kept", result)

    def test_only_judged_files_are_planned_for_keeping(self):
        with tempfile.TemporaryDirectory() as tmp:
            harness = Path(tmp) / "harness"
            (harness / "nginx-tests" / "extra").mkdir(parents=True)
            write_harness(harness, MAIN_STATES)
            plan = run_tests.keep_plan([DONE, OPEN], Path(tmp) / "kept", harness)
        self.assertEqual(list(plan), [DONE])
        self.assertEqual(plan[DONE], (Path(tmp) / "kept", self.PLAIN))

    def test_ci_passes_keep_and_uploads_only_on_a_marker(self):
        script = (CI.parent / "ci.sh").read_text()
        self.assertIn('--keep "$OUT/failed"', script)
        workflow = (run_tests.REPO / ".github" / "workflows" / "ci.yml").read_text()
        self.assertIn("if: always() && steps.measure.outputs.failed_testdirs == 'true'", workflow)
        self.assertIn("retention-days: 7", workflow)



class VendoredCrates(unittest.TestCase):
    MANIFEST = '[package]\nname = "own"\nversion = "1.2.3"\n'
    UPSTREAM = {"Cargo.toml": MANIFEST, "src/lib.rs": "one\ntwo\n", "src/old.rs": "old\n"}
    PATCH = ("diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,2 @@\n one\n-two\n+2\n"
             "diff --git a/src/new.rs b/src/new.rs\nnew file mode 100644\n--- /dev/null\n+++ b/src/new.rs\n@@ -0,0 +1 @@\n+new\n")
    PATCHED = {**UPSTREAM, "src/lib.rs": "one\n2\n", "src/new.rs": "new\n"}

    def check(self, vendored, patch=None, notes="(sha256 `{}`)", status=0):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            with tarfile.open(tmp / "own.crate", "w:gz") as tar:
                for path, text in self.UPSTREAM.items():
                    member = tarfile.TarInfo(f"own-1.2.3/{path}")
                    member.size = len(text)
                    tar.addfile(member, io.BytesIO(text.encode()))
            notes = notes.format(hashlib.sha256((tmp / "own.crate").read_bytes()).hexdigest())
            for path, text in {**vendored, "PATCH.md": notes, **({"twinx.patch": patch} if patch else {})}.items():
                path = tmp / "vendor" / "own" / path
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            (tmp / "harness").mkdir()
            script = shutil.copy(vendored_crates.__file__, tmp / "harness")
            curl = tmp / "bin" / "curl"
            curl.parent.mkdir()
            curl.write_text(f'#!/bin/sh\necho "$@" > {tmp}/asked\n[ {status} = 0 ] || {{ echo "no route" >&2; exit {status}; }}\n'
                            f'while [ "$1" != -o ]; do shift; done\ncp {tmp}/own.crate "$2"\n')
            curl.chmod(0o755)
            done = subprocess.run([sys.executable, script], capture_output=True, text=True,
                                  env={**os.environ, "PATH": f"{curl.parent}:{os.environ['PATH']}"})
            if (tmp / "asked").exists():
                self.assertTrue((tmp / "asked").read_text().endswith(" https://static.crates.io/crates/own/own-1.2.3.crate\n"))
        return done

    def test_the_published_crate_passes_alone_and_with_its_patch(self):
        for vendored, patch, line in ((self.UPSTREAM, None, "3 files compared with the published crate, 0 changed"),
                                      (self.PATCHED, self.PATCH, "4 files compared with the published crate, 2 changed")):
            with self.subTest(line=line):
                done = self.check(vendored, patch)
                self.assertEqual((done.returncode, done.stdout), (0, f"own 1.2.3: {line} by twinx.patch\n"), done.stderr)

    def test_a_file_that_differs_outside_the_patch_fails(self):
        without = {path: text for path, text in self.PATCHED.items() if path != "src/old.rs"}
        for path, vendored, patch in (("src/old.rs", {**self.PATCHED, "src/old.rs": "older\n"}, self.PATCH),
                                      ("src/lib.rs", {**self.PATCHED, "src/lib.rs": "one\n2\n3\n"}, self.PATCH),
                                      ("src/lib.rs", {**self.PATCHED, "src/lib.rs": "one\ntwo\n"}, self.PATCH),
                                      ("src/more.rs", {**self.PATCHED, "src/more.rs": ""}, self.PATCH),
                                      ("src/PATCH.md", {**self.PATCHED, "src/PATCH.md": ""}, self.PATCH),
                                      ("src/old.rs", without, self.PATCH),
                                      ("src/lib.rs", {**self.UPSTREAM, "src/lib.rs": "one\n2\n"}, None)):
            with self.subTest(path=path, patch=bool(patch)):
                done = self.check(vendored, patch)
                self.assertEqual((done.returncode, done.stdout),
                                 (1, f"own 1.2.3: {path} is not the published file with twinx.patch applied\n"))

    def test_another_sha256_a_failed_download_and_a_patch_that_does_not_apply_fail(self):
        for options, message in (({"notes": f"(sha256 `{'0' * 64}`)"}, f"not {'0' * 64} as in PATCH.md"),
                                 ({"notes": "no sum"}, "PATCH.md gives 0 sha256 sums, not 1"), ({"status": 6}, "no route"),
                                 ({"patch": self.PATCH.replace("-two", "-three")}, "patch")):
            with self.subTest(message=message):
                done = self.check(self.UPSTREAM, **options)
                self.assertEqual((done.returncode, done.stdout), (1, ""))
                self.assertIn("the comparison with the published crate failed: ", done.stderr)
                self.assertIn(message, done.stderr)

    def test_the_release_runs_it_before_the_builds(self):
        workflow = (run_tests.REPO / ".github" / "workflows" / "release.yml").read_text()
        job = workflow.split("\n  release-tag:\n", 1)[1].split("\n  build:\n", 1)[0]
        self.assertLess(job.index("actions/checkout@"), job.index("python3 harness/vendored_crates.py"))

    def test_every_vendored_crate_has_its_patch_file(self):
        for manifest in run_tests.REPO.glob("vendor/*/Cargo.toml"):
            self.assertTrue((manifest.parent / "twinx.patch").is_file(), manifest.parent.name)


class VendoredPatchTests(unittest.TestCase):
    def test_every_test_named_for_the_vendored_patches_exists_in_twinx(self):
        repo = Path(__file__).resolve().parent.parent
        patch = (repo / "vendor/quinn-proto/PATCH.md").read_text()
        section = patch.split("## Tests in ci", 1)[1].split("\n## ", 1)[0]
        names = re.findall(r"^- `([a-z0-9_]+)`", section, re.M)
        self.assertGreaterEqual(len(names), 3)
        source = "".join(p.read_text() for p in (repo / "src").rglob("*.rs"))
        for name in names:
            with self.subTest(name=name):
                self.assertRegex(source, rf"#\[test\]\s+fn {name}\(")


class VendoredAdvisories(unittest.TestCase):
    ADVISORY = {"ghsa_id": "GHSA-aaaa-bbbb-cccc", "severity": "high", "summary": "a panic"}

    RUSTSEC = {"id": "RUSTSEC-2026-0001", "package": "own", "aliases": ["GHSA-dddd-eeee-ffff", "CVE-2026-1234"]}
    NO_LOCKED = "Cargo.lock: 1 crates from a registry, 0 advisories found\n"

    def check(self, answer="[]", patch="", status=0, message="", advisories=(), fetch=0):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            crate = tmp / "vendor" / "own"
            crate.mkdir(parents=True)
            (crate / "Cargo.toml").write_text('[package]\nname = "own"\nversion = "1.2.3"\n')
            (crate / "PATCH.md").write_text(patch)
            (tmp / "Cargo.lock").write_text('[[package]]\nname = "own"\nversion = "1.2.3"\n'
                                            '[[package]]\nname = "dep"\nversion = "0.4.5"\nsource = "registry"\n')
            for about, versions in (({"id": "RUSTSEC-2020-0001", "package": "other"}, {}), *advisories):
                folder = tmp / "database" / "crates" / about["package"]
                folder.mkdir(parents=True, exist_ok=True)
                lines = ["[advisory]", *[f"{k} = {json.dumps(v)}" for k, v in about.items()],
                         "[versions]", *[f"{k} = {json.dumps(v)}" for k, v in versions.items()]]
                (folder / f"{about['id']}.md").write_text("\n".join(["```toml", *lines, "```", "", "# a leak", ""]))
            (tmp / "harness").mkdir()
            script = shutil.copy(vendored_advisories.__file__, tmp / "harness")
            (tmp / "answer").write_text(answer)
            (tmp / "message").write_text(message)
            gh = tmp / "bin" / "gh"
            gh.parent.mkdir()
            gh.write_text(f'#!/bin/sh\necho "$@" > {tmp}/asked\ncat {tmp}/answer\n'
                          f'cat {tmp}/message >&2\nexit {status}\n')
            gh.chmod(0o755)
            git = tmp / "bin" / "git"
            git.write_text(f'#!/bin/sh\necho "$@" > {tmp}/cloned\n[ {fetch} = 0 ] || {{ echo "no route" >&2; exit {fetch}; }}\n'
                           f'for last; do :; done\ncp -r {tmp}/database/. "$last"\n')
            git.chmod(0o755)
            done = subprocess.run([sys.executable, script], capture_output=True, text=True,
                                  env={**os.environ, "PATH": f"{gh.parent}:{os.environ['PATH']}"})
            cloned = (tmp / "cloned").read_text()
            asked = (tmp / "asked").read_text() if (tmp / "asked").exists() else None
        self.assertIn(" https://github.com/RustSec/advisory-db ", cloned)
        if fetch:
            return done
        self.assertTrue(asked.startswith("api advisories?ecosystem=rust&affects=own@1.2.3"), asked)
        return done

    def test_none_passes_with_one_line(self):
        done = self.check("[]")
        self.assertEqual((done.returncode, done.stdout), (0, "own 1.2.3: 0 advisories found, 0 named in PATCH.md\n" + self.NO_LOCKED))

    def test_one_not_named_fails(self):
        done = self.check(json.dumps([self.ADVISORY]), "GHSA-aaaa-bbbb-dddd")
        self.assertEqual((done.returncode, done.stdout), (1, "own 1.2.3: GHSA-aaaa-bbbb-cccc high a panic\n" + self.NO_LOCKED))

    def test_one_named_in_patch_md_passes(self):
        done = self.check(json.dumps([self.ADVISORY]), "Fixes GHSA-aaaa-bbbb-cccc.")
        self.assertEqual((done.returncode, done.stdout), (0, "own 1.2.3: 1 advisories found, 1 named in PATCH.md\n" + self.NO_LOCKED))

    def test_a_failed_request_fails_with_its_message(self):
        done = self.check("[]", status=1, message="gh: Forbidden (HTTP 403)")
        self.assertEqual((done.returncode, done.stdout), (1, self.NO_LOCKED))
        self.assertIn("gh: Forbidden (HTTP 403)", done.stderr)

    def test_an_answer_that_is_not_a_json_list_fails(self):
        for answer in ("<html></html>", "", '{"message": "Not Found"}'):
            with self.subTest(answer=answer):
                done = self.check(answer)
                self.assertEqual((done.returncode, done.stdout), (1, self.NO_LOCKED))
                self.assertIn("the answer is not", done.stderr)

    def test_one_only_in_rustsec_fails_unless_patch_md_names_it(self):
        advisories = [(self.RUSTSEC, {"patched": [">= 1.2.4"], "unaffected": ["< 1.0.0"]})]
        done = self.check(advisories=advisories, patch="CVE-2026-12345, RUSTSEC-2026-0002")
        self.assertEqual((done.returncode, done.stdout), (1, "own 1.2.3: RUSTSEC-2026-0001 a leak\n" + self.NO_LOCKED))
        for name in (self.RUSTSEC["id"], *self.RUSTSEC["aliases"]):
            with self.subTest(name=name):
                done = self.check(advisories=advisories, patch=f"Fixes {name}.")
                self.assertEqual((done.returncode, done.stdout),
                                 (0, "own 1.2.3: 1 advisories found, 1 named in PATCH.md\n" + self.NO_LOCKED))

    def test_one_in_both_lists_counts_once_and_takes_any_of_its_names(self):
        answer = json.dumps([{**self.ADVISORY, "ghsa_id": "GHSA-dddd-eeee-ffff", "cve_id": None}])
        for versions in ({"patched": []}, {"patched": [">= 1.2.3"]}):
            with self.subTest(versions=versions):
                done = self.check(answer, "RUSTSEC-2026-0001", advisories=[(self.RUSTSEC, versions)])
                self.assertEqual((done.returncode, done.stdout),
                                 (0, "own 1.2.3: 1 advisories found, 1 named in PATCH.md\n" + self.NO_LOCKED))

    def test_withdrawn_unmaintained_notice_and_patched_ones_pass(self):
        for about, versions, code in (({"withdrawn": "2026-02-03"}, {}, 0), ({"informational": "unmaintained"}, {}, 0),
                                      ({"informational": "notice"}, {}, 0), ({"informational": "unsound"}, {}, 1),
                                      ({}, {"patched": ["^1.2.3"]}, 0), ({}, {"unaffected": ["< 1.3"]}, 0), ({}, {}, 1)):
            with self.subTest(about=about, versions=versions):
                done = self.check(advisories=[({**self.RUSTSEC, **about}, versions)])
                self.assertEqual(done.returncode, code, done.stderr)

    def test_one_for_a_crate_of_cargo_lock_fails(self):
        done = self.check(advisories=[({**self.RUSTSEC, "package": "dep"}, {"patched": [">= 0.4.6"]})], patch="RUSTSEC-2026-0001")
        self.assertEqual(done.returncode, 1)
        self.assertIn("dep 0.4.5: RUSTSEC-2026-0001 a leak\n", done.stdout)

    def test_a_failed_fetch_or_an_advisory_that_cannot_be_read_fails(self):
        done = self.check(fetch=128)
        self.assertEqual((done.returncode, done.stdout), (1, ""))
        self.assertIn("cannot be fetched: no route", done.stderr)
        for package in ("own", "dep"):
            with self.subTest(package=package):
                done = self.check(advisories=[({**self.RUSTSEC, "package": package}, {"patched": ["newer"]})])
                self.assertEqual(done.returncode, 1)
                self.assertIn("RUSTSEC-2026-0001.md cannot be read", done.stderr)

    def test_version_requirements(self):
        for version, requirement, expected in (
                ("1.2.3", ">= 1.2.3, < 1.3.0", True), ("1.3.0", ">= 1.2.3, < 1.3.0", False), ("1.10.0", "> 1.9.0", True),
                ("1.2.3", "1.2.0", True), ("2.0.0", "^1.2.0", False), ("0.4.5", "^0.4.1", True), ("0.5.0", "^0.4.1", False),
                ("0.0.4", "^0.0.3", False), ("1.2.9", "~1.2.3", True), ("1.3.0", "~1.2.3", False), ("1.2.3", "= 1.2.3", True),
                ("1.9.0", "> 1", False), ("2.0.0", "> 1", True), ("1.9.0", "<= 1", True), ("1.0.0-rc.2", "< 1.0.0", True),
                ("1.0.0-rc.10", "> 1.0.0-rc.9", True), ("1.0.0-pre", ">= 1.0.0", False), ("1.0.0+wasi", "<= 1.0.0", True)):
            with self.subTest(version=version, requirement=requirement):
                self.assertEqual(vendored_advisories.matches(version, requirement), expected)

    def test_the_release_runs_it_before_the_builds(self):
        workflow = (run_tests.REPO / ".github" / "workflows" / "release.yml").read_text()
        job = workflow.split("\n  release-tag:\n", 1)[1].split("\n  build:\n", 1)[0]
        self.assertLess(job.index("actions/checkout@"), job.index("python3 harness/vendored_advisories.py"))


class ReleasePublish(unittest.TestCase):
    NEEDS = ("release-tag", "build", "engine-wasm", "image-check", "nginx-minors")

    def condition(self):
        workflow = (run_tests.REPO / ".github" / "workflows" / "release.yml").read_text()
        job = workflow.split("\n  publish:\n", 1)[1].split("\n    steps:\n", 1)[0]
        self.assertIn(f"    needs: [{', '.join(self.NEEDS)}]\n", job)
        return " ".join(re.search(r"^    if: (?:>-\s+)?\$\{\{(.*?)\}\}$", job, re.M | re.S)[1].split())

    def runs(self, new="true", dry_run=False, cancelled=False, **results):
        results = {name: results.get(name.replace("-", "_"), "success") for name in self.NEEDS}
        text = re.sub(r"needs\.([\w-]+)\.result", lambda m: repr(results[m[1]]), self.condition())
        text = text.replace("needs.release-tag.outputs.new", repr(new)).replace("inputs.dry_run", repr(dry_run))
        text = text.replace("cancelled()", repr(cancelled)).replace("failure()", repr("failure" in results.values()))
        return eval(re.sub(r"!(?!=)", " not ", text).replace("&&", "and").replace("||", "or"), {"__builtins__": {}})

    def test_only_when_every_needed_job_succeeded(self):
        self.assertTrue(self.runs())
        for name in self.NEEDS:
            for result in ("failure", "cancelled", "skipped"):
                with self.subTest(job=name, result=result):
                    self.assertFalse(self.runs(**{name.replace("-", "_"): result}))

    def test_an_existing_tag_skips_only_the_minors(self):
        self.assertTrue(self.runs(new="false", nginx_minors="skipped"))
        for result in ("failure", "cancelled"):
            self.assertFalse(self.runs(new="false", nginx_minors=result))
        self.assertFalse(self.runs(new="false", nginx_minors="skipped", image_check="skipped"))

    def test_not_in_a_dry_run_or_a_cancelled_run(self):
        self.assertFalse(self.runs(dry_run=True))
        self.assertFalse(self.runs(cancelled=True))


class ReleaseCounts(unittest.TestCase):
    def failing(self, nginx, twinx, planned=None):
        def result(states):
            return {"planned": len(states),
                    "tests": {f"{i} {name}".strip(): state for i, (name, state) in enumerate(states, 1)}}
        got = result(twinx)
        got["planned"] = planned or got["planned"]
        counts = release_counts.count({DONE: result(nginx)}, {DONE: got})
        self.assertEqual(counts["failing"] == [], counts["subtests_passing"] == counts["subtests"])
        return counts["failing"] == [DONE]

    def test_shifted_numbers(self):
        nginx = [("-t, a", "ok"), ("-t, b", "ok")]
        twinx = [("-t, a", "ok"), ("check, a", "ok"), ("-t, b", "ok"), ("check, b", "ok")]
        self.assertFalse(self.failing(nginx, twinx))
        self.assertTrue(self.failing(nginx, twinx[:2] + [("-t, b", "not ok")] + twinx[3:]))
        self.assertTrue(self.failing(nginx, twinx[:2] + [("-t, b", "skip")] + twinx[3:]))
        self.assertTrue(self.failing([("a", "ok"), ("b", "ok")], [("a", "ok")]))

    def test_a_subtest_run_only_by_check(self):
        nginx = [("-t, a", "ok")]
        twinx = [("check, a", "ok"), ("check --offline, a", "ok")]
        self.assertFalse(self.failing(nginx, twinx))
        self.assertTrue(self.failing(nginx, twinx, planned=3))
        self.assertTrue(self.failing(nginx, [twinx[0], ("check --offline, a", "not ok")]))
        self.assertTrue(self.failing(nginx, [("-t, a", "not ok"), *twinx]))
        self.assertTrue(self.failing(nginx, [("check, b", "ok")]))

    def checked(self, nginx, twinx, record=None):
        with tempfile.TemporaryDirectory() as directory:
            harness = Path(directory) / "harness"
            (harness / "nginx-tests" / "extra").mkdir(parents=True)
            (harness / "nginx-not-passing").mkdir()
            for module in ("release_counts.py", "run_tests.py", "ci.py"):
                shutil.copy(Path(release_counts.__file__).parent / module, harness)
            write_harness(harness, {DONE: "judged"})
            if record:
                (harness / "nginx-not-passing" / f"{DONE}.json").write_text(json.dumps(record))
            for target, files in (("nginx", nginx), ("twinx", twinx)):
                (harness.parent / f"nginx-tests-{target}-aarch64.json").write_text(json.dumps({"files": files}))
            return subprocess.run([sys.executable, harness / "release_counts.py", directory, "aarch64"],
                                  capture_output=True, text=True)

    def test_a_release_stops_when_a_file_fails(self):
        def written(states):
            return {DONE: {"planned": len(states), "tests": states}}
        for twinx, code in (({"1 a": "ok", "2 b": "ok"}, 0), ({"1 a": "ok", "2 b refused": "ok"}, 0),
                            ({"1 a": "ok", "2 b": "not ok"}, 1), ({"1 a": "ok", "2 b": "skip"}, 1)):
            done = self.checked(written({"1 a": "ok", "2 b": "ok"}), written(twinx))
            self.assertEqual(done.returncode, code)
            self.assertEqual(DONE in done.stderr, code == 1)

    def test_a_release_stops_when_a_file_did_not_run_on_nginx(self):
        none = {DONE: {"planned": None, "skip_all": None, "tests": {}, "exit": 1}}
        passed = {DONE: {"planned": 1, "skip_all": None, "tests": {"1 a": "ok"}, "exit": 0}}
        failed = {DONE: {"planned": 1, "skip_all": None, "tests": {"1 a": "not ok"}, "exit": 1}}
        skipped = {DONE: {"planned": 0, "skip_all": "no x", "tests": {}, "exit": 0}}
        late = {DONE: {**passed[DONE], "exit": None, "timed_out": True}}
        for nginx, twinx in ((none, failed), ({}, failed), (none, none), ({}, {}), (skipped, failed), (late, passed)):
            with self.subTest(nginx=nginx, twinx=twinx):
                done = self.checked(nginx, twinx)
                self.assertEqual(done.returncode, 1)
                self.assertIn(f"1 files did not run on nginx on aarch64: {DONE}", done.stderr)
        self.assertEqual(self.checked(passed, passed).returncode, 0)
        self.assertEqual(self.checked(none, failed, {"did_not_run": "exit 1"}).returncode, 0)
        self.assertEqual(self.checked(skipped, failed, {"skip_all": "no x"}).returncode, 0)

    def test_one_failing_of_a_name_that_occurs_twice(self):
        nginx = [("a", "ok"), ("a", "ok")]
        self.assertFalse(self.failing(nginx, nginx))
        self.assertTrue(self.failing(nginx, [("a", "ok"), ("a", "not ok")]))
        self.assertTrue(self.failing(nginx, [("a", "ok")]))
        self.assertFalse(self.failing(nginx, [("a", "ok")] * 3))
        self.assertTrue(self.failing(nginx, [("a", "ok"), ("a", "not ok"), ("a", "ok")]))
        self.assertTrue(self.failing([("", "ok"), ("", "ok")], [("", "ok"), ("", "not ok")]))

    def test_a_subtest_nginx_does_not_pass(self):
        nginx = [("a", "not ok"), ("a", "ok")]
        self.assertFalse(self.failing(nginx, nginx))
        self.assertTrue(self.failing(nginx, [("a", "ok"), ("a", "not ok")]))


class GeneratedTests(unittest.TestCase):
    def test_the_committed_file_is_what_the_generator_writes(self):
        extra = Path("harness", "nginx-tests", "extra")
        generators = sorted((run_tests.REPO / "scripts").glob("twinx-*-t.py"))
        self.assertTrue(generators)
        for generator in generators:
            with self.subTest(generator.name), tempfile.TemporaryDirectory() as tmp:
                tmp = Path(tmp)
                (tmp / "scripts").mkdir()
                (tmp / extra).mkdir(parents=True)
                (tmp / "crates").symlink_to(run_tests.REPO / "crates")
                script = shutil.copy(generator, tmp / "scripts")
                subprocess.run([sys.executable, script], check=True, capture_output=True)
                written = list((tmp / extra).iterdir())
                self.assertEqual(len(written), 1)
                committed = run_tests.REPO / extra / written[0].name
                self.assertTrue(written[0].read_bytes() == committed.read_bytes(),
                                f"run scripts/{generator.name}: {committed.name} is not what it writes")


if __name__ == "__main__":
    unittest.main()
