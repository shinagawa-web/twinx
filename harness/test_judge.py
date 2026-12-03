#!/usr/bin/env python3
"""Tests of judge.py on hand-written results: python3 harness/test_judge.py

They run judge.py as the judge does, as a human pull request with build and
cargo test passing, so only nginx-tests results and "twinx check" decide.
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

JUDGE = Path(__file__).resolve().parent / "judge.py"
sys.path.insert(0, str(JUDGE.parent))
import same_as_main  # noqa: E402
UNKNOWN = 'unknown directive "unknown_directive", perhaps from a third-party module'


def files(checks):
    """Results in which a.t passes, with the given "checks" (None for results without them)."""
    file = {"tests": {"1 - get": "ok"}}
    if checks is not None:
        file["checks"] = checks
    return {"files": {"a.t": file}}


def check(notes=(), exit=0):
    return {"notes": list(notes) + ["read 1 included file"], "exit": exit}


class Judge(unittest.TestCase):
    def judge(self, main, pr, extra=()):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            for name, data in (("nginx", files(None)), ("main", main), ("pr", pr)):
                (tmp / f"{name}.json").write_text(json.dumps(data))
            run = subprocess.run(
                [sys.executable, str(JUDGE), "--branch", "human", "--base", "0" * 40, "--head", "1" * 40,
                 "--build", "success", "--test", "success", "--reference", str(tmp / "nginx.json"),
                 "--baseline", str(tmp / "main.json"), "--results", str(tmp / "pr.json"),
                 "--verdict", str(tmp / "verdict.json"), "--comment", str(tmp / "comment.md"), *extra],
                capture_output=True, text=True,
            )
            verdict = json.loads((tmp / "verdict.json").read_text())
            self.assertEqual(run.returncode, 0 if verdict["passed"] else 1)
            return verdict, (tmp / "comment.md").read_text()

    def test_new_note_fails(self):
        verdict, comment = self.judge(files([check()]), files([check([f"%%TESTDIR%%/nginx.conf:7: {UNKNOWN}"])]))
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["checks_judged"], [f"a.t: %%TESTDIR%%/nginx.conf:7: {UNKNOWN}"])
        self.assertIn("## judge: fail", comment)
        self.assertIn("main's check of the same file does not", comment)

    def test_note_main_has_passes(self):
        # The line moved: notes are matched without line numbers.
        verdict, comment = self.judge(files([check([f"%%TESTDIR%%/bad.conf:12: {UNKNOWN}"], 1)]),
                                      files([check([f"%%TESTDIR%%/bad.conf:14: {UNKNOWN}"], 1)]))
        self.assertTrue(verdict["passed"])
        self.assertEqual(verdict["checks_judged"], [])
        self.assertEqual(verdict["checks"], [f"a.t: %%TESTDIR%%/bad.conf:14: {UNKNOWN}"])
        self.assertIn("as on main; recorded, not judged", comment)

    def test_note_main_has_in_another_start_fails(self):
        verdict, _ = self.judge(files([check([f"x.conf:1: {UNKNOWN}"]), check()]),
                                files([check(), check([f"x.conf:1: {UNKNOWN}"])]))
        self.assertFalse(verdict["passed"])

    def test_new_exit_fails(self):
        verdict, _ = self.judge(files([check()]), files([check(['unknown "x" variable'], 1)]))
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["checks_judged"], ['a.t: exit 1, unknown "x" variable'])

    def test_exit_main_has_passes(self):
        verdict, _ = self.judge(files([check(["refused"], 1)]), files([check(["refused"], 1)]))
        self.assertTrue(verdict["passed"])
        self.assertEqual(verdict["checks"], [])

    def test_main_without_checks_passes(self):
        verdict, comment = self.judge(files(None), files([check([f"nginx.conf:3: {UNKNOWN}"], 1)]))
        self.assertTrue(verdict["passed"])
        self.assertEqual(verdict["checks_judged"], [])
        self.assertEqual(verdict["checks"], [f"a.t: nginx.conf:3: {UNKNOWN}"])
        self.assertIn("main's results have no checks to compare with", comment)

    def test_clean_passes(self):
        verdict, comment = self.judge(files([check()]), files([check()]))
        self.assertTrue(verdict["passed"])
        self.assertNotIn("twinx check", comment)

    def test_baseline_commit_defaults_to_base(self):
        verdict, comment = self.judge(files([check()]), files([check()]))
        self.assertEqual(verdict["baseline_commit"], "0" * 40)
        self.assertNotIn("compared with main", comment)

    def test_baseline_commit_same_as_base_is_not_shown(self):
        verdict, comment = self.judge(files([check()]), files([check()]), ["--baseline-commit", "0" * 40])
        self.assertEqual(verdict["baseline_commit"], "0" * 40)
        self.assertNotIn("compared with main", comment)

    def test_older_baseline_commit_is_shown(self):
        verdict, comment = self.judge(files([check()]), files([check()]), ["--baseline-commit", "2" * 40])
        self.assertTrue(verdict["passed"])
        self.assertEqual(verdict["baseline_commit"], "2" * 40)
        self.assertIn("compared with main `2222222`: main's results for `0000000` are missing", comment)

    def test_older_baseline_commit_still_judges_regressions(self):
        pr = {"files": {"a.t": {"tests": {"1 - get": "not ok"}, "checks": [check()]}}}
        verdict, comment = self.judge(files([check()]), pr, ["--baseline-commit", "2" * 40])
        self.assertFalse(verdict["passed"])
        self.assertIn("subtests that pass on main no longer pass: a.t (1)", comment)
        self.assertIn("compared with main `2222222`", comment)

    def test_measured_by_main_is_recorded(self):
        verdict, comment = self.judge(files([check()]), files([check()]), ["--measured-by-main", "0" * 40])
        self.assertTrue(verdict["passed"])
        self.assertEqual(verdict["measured_by_main"], "0" * 40)
        self.assertIn(f"Not built or measured: the pull request changes only {same_as_main.DESCRIPTION}, "
                      "so main's results for `0000000` stand for its own", comment)

    def test_measured_pull_request_says_nothing_of_main(self):
        verdict, comment = self.judge(files([check()]), files([check()]))
        self.assertIsNone(verdict["measured_by_main"])
        self.assertNotIn("Not built or measured", comment)


class SameAsMain(unittest.TestCase):
    """Which changed paths let main's results stand for a pull request's (#648)."""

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


if __name__ == "__main__":
    unittest.main()
