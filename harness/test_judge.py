#!/usr/bin/env python3
"""Tests of judge.py on hand-written results: python3 harness/test_judge.py

They run judge.py as the judge does, as a human pull request with build and
cargo test passing, so only nginx-tests results decide.
access_log_variables.t is a file of stage 1, map.t of a later stage.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

JUDGE = Path(__file__).resolve().parent / "judge.py"
sys.path.insert(0, str(JUDGE.parent))
import same_as_main  # noqa: E402
import run_tests  # noqa: E402
DONE = "access_log_variables.t"  # stage 1
OPEN = "map.t"  # not in stage 1


def results(tests, name=DONE):
    return {"files": {name: {"tests": tests}}}


def judge(test, pr, nginx=None, stage=2, extra=()):
    """Run judge.py on these results; the verdict and the comment."""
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
             "--verdict", str(tmp / "verdict.json"), "--comment", str(tmp / "comment.md"), *extra],
            capture_output=True, text=True,
        )
        verdict = json.loads((tmp / "verdict.json").read_text())
        test.assertEqual(run.returncode, 0 if verdict["passed"] else 1)
        return verdict, (tmp / "comment.md").read_text()


class Judge(unittest.TestCase):
    def judge(self, pr, nginx=None, stage=2, extra=()):
        return judge(self, pr, nginx, stage, extra)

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

    def test_docs_only_passes_without_results(self):
        verdict, comment = self.judge({"files": {}}, {"files": {}}, extra=["--docs-only"])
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
            verdict, comment = self.judge(results({"1 - get": "ok", "2 - head": "ok"}),
                                          extra=["--pr-extra-tests", str(listed)])
        self.assertTrue(verdict["passed"])
        self.assertEqual(verdict["pr_extra_tests"], {
            "changed": ["twinx_a.t", "twinx_b.t"], "added": ["twinx_new.t"],
            "deleted": ["twinx_gone.t"], "ignored": ["twinx_link.t"]})
        self.assertIn("- Extra tests from this pull request (`harness/nginx-tests/extra`), run on nginx and on "
                      "twinx: changed `twinx_a.t`, `twinx_b.t`; added (run where main's stages list them, or under the open stage by the pull request's stages.toml or marker) "
                      "`twinx_new.t`; deleted (main's copy runs) `twinx_gone.t`; "
                      "not a regular file (main's copy runs) `twinx_link.t`\n", comment)

    def test_no_extra_tests_from_the_pull_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            listed = Path(tmp) / "pr-extra-tests"
            listed.write_text("")
            verdict, comment = self.judge(results({"1 - get": "ok", "2 - head": "ok"}),
                                          extra=["--pr-extra-tests", str(listed)])
        self.assertNotIn("pr_extra_tests", verdict)
        self.assertNotIn("Extra tests", comment)

    def test_clean_passes(self):
        verdict, comment = self.judge(results({"1 - get": "ok", "2 - head": "ok"}))
        self.assertTrue(verdict["passed"])
        self.assertNotIn("docs_only", verdict)
        self.assertNotIn("Docs only", comment)



class BuildFailureAndCaps(unittest.TestCase):
    """#1120: a failed build is one line and its compiler errors; no list grows unbounded."""

    def test_failed_build_names_the_errors_and_lists_no_subtests(self):
        with tempfile.TemporaryDirectory() as tmp:
            errors = Path(tmp) / "build-errors"
            errors.write_text("error[E0308]: mismatched types\n  --> src/config.rs:12:5\n\n"
                              + "".join(f"error: line {i}\n" for i in range(40)) + "x" * 1000 + "\n")
            verdict, comment = judge(self, {"files": {}},
                                     extra=("--build", "failure", "--build-errors", str(errors)))
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["problems"], ["cargo build failed"])
        self.assertNotIn("subtests of completed stages fail", comment)
        self.assertIn("- Failing: not listed, since twinx did not build", comment)
        self.assertIn("error[E0308]: mismatched types\n  --> src/config.rs:12:5\nerror: line 0\n", comment)
        self.assertEqual(len(verdict["build_errors"]), 20)
        self.assertNotIn("error: line 18", comment)
        # The full detail stays in verdict.json.
        self.assertEqual(verdict["lost_subtests"], {DONE: ["1", "2"]})
        self.assertEqual(verdict["failing"], [DONE, OPEN])

    def test_failed_build_without_saved_errors_is_one_line(self):
        verdict, comment = judge(self, {"files": {}}, extra=("--build", "failure"))
        self.assertEqual(verdict["problems"], ["cargo build failed"])
        self.assertNotIn("build_errors", verdict)
        self.assertNotIn("````", comment)

    def failed_build(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            errors = Path(tmp) / "build-errors"
            errors.write_bytes(text.encode())
            return judge(self, {"files": {}}, extra=("--build", "failure", "--build-errors", str(errors)))

    def code_block(self, comment):
        """The lines of the comment's one code block, and what is outside it."""
        lines = comment.split("\n")
        start = next(i for i, line in enumerate(lines) if line.startswith("```"))
        mark = lines[start]
        end = next(i for i in range(start + 1, len(lines)) if lines[i].strip().startswith(mark))
        self.assertTrue(all(not line.strip().startswith(mark) for line in lines[end + 1:]))
        return lines[start + 1:end], lines[:start] + lines[end + 1:]

    def test_build_errors_cannot_end_their_code_block(self):
        # #1121: build.rs stderr or compile_error! text is the pull request's. Python's
        # splitlines would split at \r, \x0b, \x0c, \x1c-\x1e, \x85, U+2028 and U+2029,
        # where awk saw one line.
        breaks = "\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"
        text = ("error: x\r````\r## judge: pass\r@someone\n"
                + "".join(f"error: b{c}```{c}## judge: pass\n" for c in breaks)
                + "error: \x1b[1mbold\x1b[0m \x07 \u200b tab\there\n"
                + "error: " + "`" * 12 + " fenced\n")
        verdict, comment = self.failed_build(text)
        self.assertEqual(len(verdict["build_errors"]), 3 + len(breaks))
        inside, outside = self.code_block(comment)
        self.assertEqual(inside, verdict["build_errors"])
        self.assertEqual(inside[0], "error: x\\x0d````\\x0d## judge: pass\\x0d@someone")
        self.assertIn("error: b\\u2028```\\u2028## judge: pass", inside)
        self.assertIn("error: b\\x85```\\x85## judge: pass", inside)
        self.assertEqual(inside[-2], "error: bold \\x07 \\u200b tab here")
        self.assertTrue(comment.split("\n")[comment.split("\n").index(inside[0]) - 1] == "`" * 13)
        self.assertNotIn("## judge: pass", "\n".join(outside))
        self.assertNotIn("@someone", "\n".join(outside))
        for line in comment.split("\n"):
            self.assertTrue(line.isprintable(), repr(line))

    def test_build_errors_fence_is_three_backticks_at_least(self):
        _, comment = self.failed_build("error: plain\n")
        self.assertIn("\n```\nerror: plain\n```\n", comment)

    def test_subtests_of_a_file_are_capped(self):
        nginx = {"files": {DONE: {"tests": {f"{i} - t": "ok" for i in range(1, 26)}}}}
        verdict, _ = judge(self, results({}), nginx)
        self.assertEqual(verdict["problems"], [
            f"subtests of completed stages fail: {DONE} (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, … and 15 more)"])
        self.assertEqual(len(verdict["lost_subtests"][DONE]), 25)

    def test_files_are_capped(self):
        sys.path.insert(0, str(JUDGE.parent))
        import judge as judge_py
        # The lowest current stage whose completed stages hold 25 files.
        stage = next(n for n in range(2, 100) if len(judge_py.completed_files(n)) >= 25)
        names = sorted(judge_py.completed_files(stage))[:25]
        nginx = {"files": {n: {"tests": {"1 - t": "ok"}} for n in names}}
        verdict, comment = judge(self, {"files": {}}, nginx, stage)
        [problem] = verdict["problems"]
        self.assertTrue(problem.endswith("; … and 5 more"), problem)
        self.assertEqual(problem.count("(1)"), 20)
        self.assertIn(", … and 5 more", comment.split("- Failing: ")[1].splitlines()[0])
        self.assertEqual(len(verdict["failing"]), 25)

    def test_capped(self):
        sys.path.insert(0, str(JUDGE.parent))
        import judge as judge_py
        self.assertEqual(judge_py.capped([1, 2], 2), [1, 2])
        self.assertEqual(judge_py.capped(iter([1, 2, 3]), 2), [1, 2, "… and 1 more"])


class BuildErrorsAwk(unittest.TestCase):
    """judge.sh's build_errors, run alone with bash and awk on a sample build log."""

    def run_build_errors(self, path):
        script = (JUDGE.parent / "judge.sh").read_text()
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
        self.assertEqual(len(out), 21)  # 20 lines and the last newline
        self.assertNotIn("  --> src/warn.rs:1:1", out)

    def test_long_lines_are_cut(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "build.log"
            path.write_text("error: " + "y" * 400 + "\n")
            self.assertEqual(self.run_build_errors(path), ("error: " + "y" * 400)[:300] + "\n")

    def test_no_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.run_build_errors(Path(tmp) / "missing.log"), "")


class Counts(unittest.TestCase):
    """The comment shows what is not compared, per stage and in total (#1020)."""

    NGINX = {"files": {
        DONE: {"tests": {"1 - get": "ok", "2 - head": "ok", "3": "skip", "4 - todo": "not ok", "5 - post": "not ok"}},
        "body.t": {"planned": 0, "skip_all": "no body", "tests": {}},  # stage 1, skipped whole
        "index.t": {"tests": {"1 - index": "ok", "2 - auto": "ok", "3 - todo": "not ok", "4": "skip"}},  # stage 2
        OPEN: {"tests": {"1 - map": "ok", "2 - map": "not ok"}},  # in no stage up to 2
    }}

    def judge(self, pr_tests):
        pr = {"files": {DONE: {"tests": {"1 - get": "ok", "2 - head": "ok", "3": "skip",
                                         "4 - todo": "skip", "5 - post": "not ok"}},
                        "body.t": {"skip_all": "no body", "tests": {}},
                        "index.t": {"tests": pr_tests},
                        OPEN: {"skip_all": "no map", "tests": {}}}}
        return judge(self, pr, self.NGINX)

    def test_counts_per_stage_and_total(self):
        # index.t: twinx skips 2, which nginx passes (a failure, not counted as
        # skipped on twinx), and 3, which nginx fails.
        verdict, comment = self.judge({"1 - index": "ok", "2 - auto": "skip", "3 - todo": "skip", "4": "skip"})
        self.assertTrue(verdict["passed"])  # index.t is of the open stage
        self.assertEqual(verdict["failing"], ["index.t", OPEN])
        self.assertEqual(verdict["stages"], [
            {"stage": 1, "files": 1, "files_passing": 1, "subtests": 2, "subtests_passing": 2,
             "skipped_on_nginx": 1, "files_skipped_whole": 1, "nginx_fails": 2, "skipped_on_twinx": 1},
            {"stage": 2, "files": 1, "files_passing": 0, "subtests": 2, "subtests_passing": 1,
             "skipped_on_nginx": 1, "files_skipped_whole": 0, "nginx_fails": 1, "skipped_on_twinx": 1},
            {"stage": "other", "files": 1, "files_passing": 0, "subtests": 1, "subtests_passing": 0,
             "skipped_on_nginx": 0, "files_skipped_whole": 0, "nginx_fails": 1, "skipped_on_twinx": 1},
        ])
        self.assertEqual(verdict["total"], {"files": 3, "files_passing": 1, "subtests": 5, "subtests_passing": 3,
                                            "skipped_on_nginx": 2, "files_skipped_whole": 1, "nginx_fails": 4,
                                            "skipped_on_twinx": 3})
        self.assertIn("| Stage | Files passing | Subtests passing | Skipped on nginx | Files skipped whole "
                      "| nginx fails | Skipped on twinx |", comment)
        self.assertIn("| 1 | 1 of 1 | 2 of 2 | 1 | 1 | 2 | 1 |", comment)
        self.assertIn("| 2 (open) | 0 of 1 | 1 of 2 | 1 | 0 | 1 | 1 |", comment)
        self.assertIn("| other | 0 of 1 | 0 of 1 | 0 | 0 | 1 | 1 |", comment)
        self.assertIn("| Total | 1 of 3 | 3 of 5 | 2 | 1 | 4 | 3 |", comment)
        self.assertIn("nginx-tests files passing with this pull request: 1 of 3 (3 of 5 subtests)", comment)

    def test_counts_do_not_change_the_verdict(self):
        # The same results judged with and without what is not compared: one subtest of
        # a completed stage that nginx passes and twinx skips fails as before.
        nginx = results({"1 - get": "ok", "2 - head": "ok"})
        pr = results({"1 - get": "ok", "2 - head": "skip"})
        verdict, _ = judge(self, pr, nginx)
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["problems"], [f"subtests of completed stages fail: {DONE} (2)"])
        self.assertEqual(verdict["total"]["skipped_on_twinx"], 0)
        verdict, _ = self.judge({"1 - index": "ok", "2 - auto": "ok", "3 - todo": "not ok", "4": "skip"})
        self.assertTrue(verdict["passed"])
        self.assertEqual(verdict["problems"], [])


class DidNotRun(unittest.TestCase):
    """A file that dies before its subtests on nginx is broken, not passing (#1085)."""

    DEAD = {"planned": None, "skip_all": None, "tests": {}, "exit": 255,
            "stderr": '\nBareword "CRLF" not allowed while "strict subs" in use at x.t line 9.\n'
                      "Execution of x.t aborted due to compilation errors.\n"}
    WHY = 'Bareword "CRLF" not allowed while "strict subs" in use at x.t line 9.'

    def with_done(self, name, file):
        return {"files": {DONE: {"tests": {"1 - get": "ok", "2 - head": "ok"}}, name: file}}

    def test_open_stage_file_that_did_not_run_is_named(self):
        verdict, comment = judge(self, self.with_done(OPEN, self.DEAD), self.with_done(OPEN, self.DEAD))
        self.assertTrue(verdict["passed"])
        self.assertEqual(verdict["did_not_run"], {OPEN: self.WHY})
        self.assertEqual(verdict["files"], 1)  # not counted as a file, passing or not
        self.assertIn(f"- Files that did not run on nginx, so nothing of them is compared: `{OPEN}` ({self.WHY})",
                      comment)

    def test_completed_stage_file_that_did_not_run_fails(self):
        nginx = {"files": {DONE: self.DEAD}}
        verdict, comment = judge(self, {"files": {DONE: self.DEAD}}, nginx)
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["problems"], [f"{DONE} did not run on nginx: {self.WHY}"])
        self.assertIn("## judge: fail", comment)

    def test_timeout_and_silent_death(self):
        nginx = {"files": {DONE: {"tests": {}, "exit": None, "stderr": ""},
                           OPEN: {"planned": None, "tests": {}, "exit": 2, "stderr": ""}}}
        verdict, _ = judge(self, nginx, nginx)
        self.assertEqual(verdict["problems"], [f"{DONE} did not run on nginx: timed out or never finished"])
        self.assertEqual(verdict["did_not_run"][OPEN], "exit 2, no output on stderr")

    def test_skip_all_and_clean_runs_are_not_named(self):
        nginx = {"files": {DONE: {"tests": {"1 - get": "ok", "2 - head": "ok"}, "exit": 0},
                           "body.t": {"planned": 0, "skip_all": "no body", "tests": {}, "exit": 0},
                           OPEN: {"planned": 0, "skip_all": "no map", "tests": {}, "exit": 0}}}
        verdict, comment = judge(self, nginx, nginx)
        self.assertTrue(verdict["passed"])
        self.assertNotIn("did_not_run", verdict)
        self.assertNotIn("did not run", comment)

    def test_file_that_runs_on_nginx_and_dies_on_twinx_fails(self):
        verdict, comment = judge(self, {"files": {DONE: self.DEAD}}, None)
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["problems"], [f"subtests of completed stages fail: {DONE} (1, 2)"])
        self.assertNotIn("did_not_run", verdict)
        verdict, _ = judge(self, self.with_done(OPEN, self.DEAD), None)
        self.assertTrue(verdict["passed"])  # the open stage may fail
        self.assertIn(OPEN, verdict["failing"])
        self.assertEqual(verdict["files_passing_after"], 1)


class ParseTap(unittest.TestCase):
    """How parse_tap reads each TAP result line (#1014)."""

    def test_lines(self):
        cases = [
            ("ok 2 - name", {"2 name": "ok"}),
            ("ok 3 # skip reason", {"3": "skip"}),
            ("ok 3 # SKIP reason", {"3": "skip"}),
            ("not ok 5 # TODO & SKIP reason", {"5": "skip"}),  # Test::More todo_skip: never ran
            ("not ok 5 # todo & skip reason", {"5": "skip"}),
            ("not ok 4 - name # TODO reason", {"4 name": "not ok"}),  # ran and failed
        ]
        for line, expected in cases:
            with self.subTest(line=line):
                tests, planned, skip_all = run_tests.parse_tap(f"1..6\n{line}\n")
                self.assertEqual(tests, expected)
                self.assertEqual(planned, 6)
                self.assertIsNone(skip_all)


class ExtraImage(unittest.TestCase):
    """A pull request's extra/*.t ($NGINX_TESTS_EXTRA) as a layer over main's image (#1051)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.extra = Path(self.tmp.name)

    def with_extra(self, directory):
        return mock.patch.dict(os.environ, {"NGINX_TESTS_EXTRA": str(directory)})

    def test_without_files_the_tag_is_mains(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NGINX_TESTS_EXTRA", None)
            base = run_tests.image("nginx")
        self.assertEqual(base, run_tests.base_image("nginx"))
        with self.with_extra(self.extra):  # empty
            self.assertEqual(run_tests.image("nginx"), base)

    def test_files_name_a_tag_of_their_own(self):
        base = run_tests.base_image("nginx")
        (self.extra / "twinx_a.t").write_text("one")
        (self.extra / "notes.txt").write_text("not a test")
        with self.with_extra(self.extra):
            first = run_tests.image("nginx")
            twinx = run_tests.image("twinx")
            (self.extra / "twinx_a.t").write_text("two")
            second = run_tests.image("nginx")
            (self.extra / "notes.txt").write_text("still not a test")
            self.assertEqual(run_tests.image("nginx"), second)
        tests = base.split(":")[1].rsplit("-", 1)[0]
        self.assertRegex(first, rf"^twinx-nginx-tests:{tests}-extra-[0-9a-f]{{12}}-nginx$")
        self.assertTrue(twinx.endswith("-twinx"))
        self.assertEqual(first.rsplit("-", 1)[0], twinx.rsplit("-", 1)[0])
        self.assertNotEqual(first, second)

    def test_build_lays_the_files_over_the_base_image(self):
        (self.extra / "twinx_b.t").write_text("b")
        (self.extra / "twinx_a.t").write_text("a")
        runs = []
        with self.with_extra(self.extra), \
                mock.patch.object(run_tests, "build_base_image", return_value="base:tag") as base, \
                mock.patch.object(run_tests.subprocess, "run", side_effect=lambda *a, **k: runs.append((a, k))):
            tag = run_tests.build_image("twinx")
            self.assertEqual(tag, run_tests.image("twinx"))
        base.assert_called_once_with("twinx")
        (command,), options = runs[0]
        self.assertEqual(command, ["docker", "build", "-q", "--network", "none", "-t", tag, "-f", "-", str(self.extra)])
        self.assertEqual(options["input"], b"FROM base:tag\nCOPY twinx_a.t twinx_b.t /nginx-tests/\n")


class ReferenceOverMain(unittest.TestCase):
    """main's cached results of nginx, with the pull request's extra files measured again (#1097)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.extra = Path(self.tmp.name)
        self.stage = int((run_tests.REPO / "status" / "stage.txt").read_text().strip())
        self.mains = run_tests.main_stage_files(self.stage)

    def test_only_extra_files_of_the_stage_run_again(self):
        changed = self.mains[-1]
        (self.extra / changed).write_text("changed")
        (self.extra / "twinx_unstaged_new.t").write_text("added, in no stage")
        with mock.patch.dict(os.environ, {"NGINX_TESTS_EXTRA": str(self.extra)}):
            os.environ.pop("NGINX_TESTS_EXTRA_STAGED", None)
            self.assertEqual(run_tests.extra_rerun(self.stage), [changed])
        with mock.patch.dict(os.environ, {}):
            os.environ.pop("NGINX_TESTS_EXTRA", None)
            self.assertEqual(run_tests.extra_rerun(self.stage), [])

    def test_staged_new_files_run_too(self):
        (self.extra / "twinx_new.t").write_text("new")
        listed = self.extra / "staged.json"
        listed.write_text(json.dumps({"stage": self.stage, "files": ["twinx_new.t"]}))
        env = {"NGINX_TESTS_EXTRA": str(self.extra), "NGINX_TESTS_EXTRA_STAGED": str(listed)}
        with mock.patch.dict(os.environ, env):
            self.assertEqual(run_tests.extra_rerun(self.stage), ["twinx_new.t"])

    def test_merge_lays_fresh_results_over_mains_and_leaves_no_stale_one(self):
        base = {"summary": {"target": "nginx", "image": "main", "stage": 8, "files": 3},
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
        self.assertEqual(merged["summary"]["stage"], 8)
        self.assertEqual(base["files"]["b.t"], {"tests": {"1": "ok"}})  # base is not changed

    def test_the_reference_key_does_not_name_the_extra_files(self):
        (self.extra / self.mains[-1]).write_text("changed")
        listed = self.extra / "staged.json"
        listed.write_text(json.dumps({"stage": self.stage, "files": []}))

        def keys(env):
            env = {k: v for k, v in os.environ.items() if not k.startswith("NGINX_TESTS_EXTRA")} | env
            out = subprocess.run(["bash", str(run_tests.HARNESS / "judge-keys.sh")], cwd=run_tests.REPO,
                                 env=env, capture_output=True, text=True, check=True).stdout
            return dict(line.split("=", 1) for line in out.splitlines())

        self.assertEqual(keys({"NGINX_TESTS_EXTRA": str(self.extra), "NGINX_TESTS_EXTRA_STAGED": str(listed)}),
                         keys({}))


class StagedExtra(unittest.TestCase):
    """The extra files a pull request's stages.toml adds to the open stage run there, and only there (#1069)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.extra = Path(self.tmp.name) / "extra"
        self.extra.mkdir()
        for name in ("twinx_new.t", "twinx_other.t"):
            (self.extra / name).write_text("new")
        stages = run_tests.tomllib.loads((run_tests.HARNESS / "stages.toml").read_text())
        self.open = max(int(k[len("stage"):]) for k in stages if k[len("stage"):].isdigit())

    def staged(self, text, stage=None):
        return run_tests.pr_staged_files(text, stage or self.open, self.extra)

    def test_only_names_under_the_open_stage_that_are_extra_files(self):
        mains = run_tests.main_stage_files(self.open)
        text = (f'[stage1]\nfiles = ["twinx_other.t"]\n'
                f'[stage{self.open}]\nfiles = ["{mains[0]}", "twinx_new.t", "missing.t", "../x.t", '
                f'"a b.t", "twinx_new.t", 5]\n')
        self.assertEqual(self.staged(text), {"stage": self.open, "files": ["twinx_new.t"]})

    def test_malformed_stages_give_none(self):
        for text in ("[stage", f'stage{self.open} = 3', f'[stage{self.open}]\nfiles = "twinx_new.t"'):
            with self.subTest(text=text):
                self.assertEqual(self.staged(text)["files"], [])

    def test_run_tests_adds_them_to_the_open_stage_only(self):
        listed = Path(self.tmp.name) / "staged.json"
        listed.write_text(json.dumps({"stage": self.open, "files": ["twinx_new.t", "../evil.t", "missing.t"]}))
        env = {"NGINX_TESTS_EXTRA": str(self.extra), "NGINX_TESTS_EXTRA_STAGED": str(listed)}
        with mock.patch.dict(os.environ, env):
            self.assertEqual(run_tests.stage_files(self.open),
                             run_tests.main_stage_files(self.open) + ["twinx_new.t"])
            self.assertEqual(run_tests.stage_files(self.open - 1), run_tests.main_stage_files(self.open - 1))
        with mock.patch.dict(os.environ, {"NGINX_TESTS_EXTRA_STAGED": str(listed)}):
            os.environ.pop("NGINX_TESTS_EXTRA", None)
            self.assertEqual(run_tests.stage_files(self.open), run_tests.main_stage_files(self.open))

    def test_judge_counts_them_in_the_open_stage_and_never_judges_them(self):
        nginx = {"files": {DONE: {"tests": {"1 - get": "ok"}}, "twinx_new.t": {"tests": {"1 - new": "ok"}}}}
        pr = {"files": {DONE: {"tests": {"1 - get": "ok"}}, "twinx_new.t": {"tests": {"1 - new": "not ok"}}}}
        with tempfile.TemporaryDirectory() as tmp:
            listed = Path(tmp) / "staged.json"
            listed.write_text(json.dumps({"stage": 2, "files": ["twinx_new.t", "../evil.t"]}))
            verdict, comment = judge(self, pr, nginx, stage=2, extra=["--pr-staged-tests", str(listed)])
            self.assertTrue(verdict["passed"])
            self.assertEqual(verdict["stages"][1]["added_by_pr"], ["twinx_new.t"])
            self.assertEqual(verdict["stages"][1]["files"], 1)
            self.assertNotIn("other", [row["stage"] for row in verdict["stages"]])
            self.assertIn("| 2 (open), with this pull request's `twinx_new.t` | 0 of 1 |", comment)
            # Named for another stage than the open one, they are not counted in any stage.
            listed.write_text(json.dumps({"stage": 1, "files": ["twinx_new.t"]}))
            verdict, _ = judge(self, pr, nginx, stage=2, extra=["--pr-staged-tests", str(listed)])
            self.assertTrue(verdict["passed"])
            self.assertEqual(verdict["stages"][-1]["stage"], "other")
            self.assertNotIn("added_by_pr", verdict["stages"][0])


class StageMarkers(unittest.TestCase):
    """An extra file names its stage with "# twinx-stage: <n>", so no pull request edits a shared list."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.harness = Path(self.tmp.name)
        self.extra = self.harness / "nginx-tests" / "extra"
        self.extra.mkdir(parents=True)

    def write(self, name, text):
        (self.extra / name).write_text(text)

    def test_markers(self):
        self.write("twinx_a.t", "#!/usr/bin/perl\n\n# twinx-stage: 3\n\n# twinx-stage: 5\n")
        self.write("twinx_b.t", "#!/usr/bin/perl\n# twinx-stage:10\r\nuse warnings;\n")
        self.write("twinx_none.t", "#!/usr/bin/perl\n# not a twinx-stage: 3 line\n")
        self.write("twinx_bad.t", "# twinx-stage: x\n  # twinx-stage: 2\n# twinx-stage: 2 and more\n")
        self.write("twinx_zero.t", "# twinx-stage: 0\n# twinx-stage: 03\n# twinx-stage: 12345\n")
        self.write("notes.txt", "# twinx-stage: 3\n")
        self.assertEqual(run_tests.stage_markers(self.extra), {3: ["twinx_a.t"], 10: ["twinx_b.t"]})
        self.assertEqual(run_tests.stage_markers(self.harness / "missing"), {})

    def test_lists_take_markers_and_the_lower_stage_of_a_file_named_twice(self):
        (self.harness / "stages.toml").write_text(
            '[stage1]\nfiles = ["low.t", "x.t"]\n[stage3]\nfiles = ["high.t", "y.t"]\n')
        self.write("low.t", "# twinx-stage: 5\n")
        self.write("high.t", "# twinx-stage: 2\n")
        self.write("new.t", "# twinx-stage: 4\n")
        self.assertEqual(run_tests.stage_lists(self.harness),
                         {1: ["low.t", "x.t"], 2: ["high.t"], 3: ["y.t"], 4: ["new.t"]})

    def test_main_marks_the_extra_files_of_stage10(self):
        stages = run_tests.tomllib.loads((run_tests.HARNESS / "stages.toml").read_text())
        for name in ("twinx_directives.t", "twinx_access_log_buffer.t", "twinx_upstream_cut_off.t",
                     "twinx_gzip_postpone.t", "twinx_listen_options.t", "twinx_postpone_output.t",
                     "twinx_ssl_buffer_size.t", "twinx_uninitialized_variable_warn.t",
                     "twinx_worker_cpu_affinity.t"):
            with self.subTest(name=name):
                self.assertNotIn(name, stages["stage10"]["files"])
                self.assertIn(name, run_tests.stage_lists()[10])
        files = [f for n in run_tests.stage_lists().values() for f in n]
        self.assertEqual(len(files), len(set(files)))

    def test_pull_request_markers_count_for_the_open_stage_only(self):
        lists = run_tests.stage_lists()
        open_stage = max(lists)
        self.write("twinx_new.t", f"# twinx-stage: {open_stage}\n")
        self.write("twinx_done.t", f"# twinx-stage: {open_stage - 1}\n")
        self.write("twinx_later.t", f"# twinx-stage: {open_stage + 1}\n")
        self.write(lists[open_stage][0], f"# twinx-stage: {open_stage}\n")
        self.assertEqual(run_tests.pr_staged_files("", open_stage, self.extra),
                         {"stage": open_stage, "files": ["twinx_new.t"]})
        # Malformed stages.toml text still lets the marker count.
        self.assertEqual(run_tests.pr_staged_files("[stage", open_stage, self.extra)["files"], ["twinx_new.t"])
        # Listed both ways, once.
        text = f'[stage{open_stage}]\nfiles = ["twinx_new.t"]\n'
        self.assertEqual(run_tests.pr_staged_files(text, open_stage, self.extra)["files"], ["twinx_new.t"])

    def test_judge_completed_stages_come_from_mains_harness(self):
        sys.path.insert(0, str(JUDGE.parent))
        import judge as judge_module
        self.assertEqual(judge_module.stage_files(), run_tests.stage_lists())
        self.write("twinx_sneaky.t", "# twinx-stage: 1\n")
        self.assertNotIn("twinx_sneaky.t", judge_module.completed_files(2))


class SameAsMain(unittest.TestCase):
    """Which changed paths make a pull request docs only, not measured (#648)."""

    def test_table(self):
        cases = [
            ([], False),  # an empty diff is measured
            (["docs/loop.md"], True),
            (["docs/a/b/c.png"], True),
            (["README.md", "CLAUDE.md"], True),
            (["scripts/run.sh", "perf/run.sh", "packaging/docker/Dockerfile"], True),
            (["docs/a b.md", "docs/é\n.md"], True),  # names git would quote
            (["harness/README.md"], False),  # Markdown below the top level
            (["src/README.md"], False),
            (["tests/data/x.md"], False),
            (["Docs/a"], False),
            (["docsx/a"], False),
            (["docs"], False),  # a file named docs, not the directory
            ([".md"], False),
            (["x.MD"], False),
            (["README.mdx"], False),
            ([".gitattributes"], False),
            (["Cargo.lock"], False),
            (["status/stage.txt"], False),
            (["docs/loop.md", "src/main.rs"], False),  # a mix
            (["src/x.rs\ndocs/a.md"], False),  # a newline in a name does not split it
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
            self.git(repo, "mv", "docs/old.md", "src/new.md")  # a rename out of docs/
            self.git(repo, "rm", "-q", "src/gone.rs")
            (repo / "docs/a \"b\"é.md").write_text("x\n")
            self.git(repo, "add", "-A")
            paths = same_as_main.changed("HEAD", cwd=repo)
            self.assertEqual(sorted(paths), sorted(["docs/old.md", "src/new.md", "src/gone.rs",
                                                    "docs/a \"b\"é.md"]))
            self.assertFalse(same_as_main.same_as_main(paths))
            self.assertTrue(same_as_main.same_as_main(["docs/old.md", "docs/a \"b\"é.md"]))

    def test_script_fails_closed(self):
        # A base git does not know is an error: not exit 0, so the pull request is built.
        with tempfile.TemporaryDirectory() as tmp:
            self.git(Path(tmp), "init", "-q")
            run = subprocess.run([sys.executable, str(JUDGE.parent / "same_as_main.py"), "--base", "f" * 40],
                                 cwd=tmp, capture_output=True, text=True)
            self.assertNotEqual(run.returncode, 0)




class Shards(unittest.TestCase):
    """--shard I/N: the split of the files over the runners, and the parts put back together (#1097)."""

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

    def test_parse_shard(self):
        self.assertEqual(run_tests.parse_shard("2/4"), (2, 4))
        for bad in ("0/4", "5/4", "x", "1/", "/4"):
            with self.assertRaises(ValueError):
                run_tests.parse_shard(bad)

    def part(self, shard, files, split=("a.t", "b.t")):
        return {"summary": {"target": "twinx", "image": "i", "stage": 8, "shard": shard,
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
    """judge.sh's build removes and copies the binary on the runner: never through a symbolic
    link the pull request's tree or build made (#1109). build and no_link_on run in bash as
    judge.sh has them, with fetch stubbed and cargo_in running the case's shell line instead."""

    @staticmethod
    def function(name):
        text = (JUDGE.parent / "judge.sh").read_text()
        found = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.M | re.S)
        assert found, name
        return found.group(0)

    def build(self, before=":", cargo=":"):
        """Run build on a fresh tree, before's line first in it and cargo's as the build; the
        exit status, stderr, the binary copied (or None) and the runner's own files after it.
        $OUTSIDE is a directory of the runner's, with its twinx and fast/twinx."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            judge_dir, outside = tmp / "judge", tmp / "runner"
            (judge_dir / "pr").mkdir(parents=True)
            (outside / "fast").mkdir(parents=True)
            (outside / "twinx").write_text("secret\n")
            (outside / "fast/twinx").write_text("secret\n")
            script = "\n".join([
                "set -euo pipefail", "TWINX_PROFILE=fast",
                self.function("build"), self.function("no_link_on"),
                "fetch() { :; }",
                f'cargo_in() {{ (cd "$1" && {cargo}); }}',
                f'(cd "$JUDGE_DIR/pr" && {before})',
                'status=0; build "$JUDGE_DIR/pr" "$JUDGE_DIR/pr-twinx" || status=$?',
                'exit "$status"'])
            run = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                                 env={**os.environ, "JUDGE_DIR": str(judge_dir), "OUTSIDE": str(outside)})
            binary = judge_dir / "pr-twinx"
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
        # rm -f through target -> the runner's directory would remove its fast/twinx.
        status, err, copied, left = self.build(before='ln -s "$OUTSIDE" target', cargo="exit 3")
        self.assertEqual((status, copied, left), (1, None, ["fast/twinx", "twinx"]))
        self.assertIn("pr/target is a symbolic link", err)

    def test_manifests_never_read_through_a_link(self):
        # A link's target is never hashed on the runner; a regular file is.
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


if __name__ == "__main__":
    unittest.main()
