"""clean deletes its own backups.

A backup is the transcript as it was before a mask, so it holds every value
the mask took out. The report said to delete them and left the reader to
find the folder and do it. `ranwhat clean --delete-backups`, and `backups
delete` in the review, do it: only the folders clean made, never anything
else kept beside them.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import isolated_home  # noqa: E402,F401  ranwhat's state, never ~/.ranwhat
import agents_fixtures as af  # noqa: E402
from ranwhat import clean, cli  # noqa: E402

BODY = ("DATABASE_URL=postgresql://admin:sup3rS3cretPw@db:5432/app\n"
        "JWT_ACCESS_SECRET=8f3a9c2e1b7d4f6a0c5e8b2d7f1a4c9e\n")


def _run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.object(sys, "argv", ["ranwhat"] + list(argv)), \
         mock.patch.dict(os.environ, {"NO_COLOR": "1", "RANWHAT_WIDTH": "200",
                                      "RANWHAT_NO_HINTS": "1"}), \
         contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            status = cli.main()
        except SystemExit as e:
            status = e.code
    return status, out.getvalue(), err.getvalue()


class _Backups(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="clean-backups-")
        self.addCleanup(shutil.rmtree, self.root, True)
        patch = mock.patch.object(clean, "BACKUP_ROOT", self.root)
        patch.start()
        self.addCleanup(patch.stop)

    def masked(self):
        """A transcript masked once: its path, and one backup under root."""
        history = tempfile.mkdtemp(prefix="clean-t-")
        self.addCleanup(shutil.rmtree, history, True)
        os.makedirs(os.path.join(history, "proj"))
        path = af.write(os.path.join(history, "proj", "s.jsonl"), [json.dumps(
            {"type": "user", "message": {"content": [
                {"type": "tool_result", "content": BODY}]}})])
        clean.scan(root=history, apply=True)
        return history, path


class Counting(_Backups):
    def test_none_before_a_mask(self):
        self.assertEqual(clean.backups(), (0, 0))

    def test_none_when_the_folder_is_not_there(self):
        with mock.patch.object(clean, "BACKUP_ROOT",
                               os.path.join(self.root, "never-made")):
            self.assertEqual(clean.backups(), (0, 0))
            self.assertEqual(clean.delete_backups(), (0, 0, []))

    def test_one_file_a_masked_transcript(self):
        _history, path = self.masked()
        files, size = clean.backups()
        self.assertEqual(files, 1)
        self.assertGreater(size, len(BODY))


class Deleting(_Backups):
    def test_the_backup_is_gone_and_the_transcript_stays_masked(self):
        _history, path = self.masked()
        files, size, left = clean.delete_backups()
        self.assertEqual((files, left), (1, []))
        self.assertGreater(size, 0)
        self.assertEqual(os.listdir(self.root), [])
        self.assertEqual(clean.backups(), (0, 0))
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("sup3rS3cretPw", text)

    def test_what_clean_did_not_make_is_left(self):
        """RANWHAT_HOME may be a folder someone keeps other things in."""
        self.masked()
        os.makedirs(os.path.join(self.root, "notes"))
        with open(os.path.join(self.root, "notes", "keep.txt"), "w",
                  encoding="utf-8") as fh:
            fh.write("mine")
        with open(os.path.join(self.root, "20260101-000000-000000.txt"), "w",
                  encoding="utf-8") as fh:
            fh.write("a file, not a backup folder")
        clean.delete_backups()
        self.assertEqual(sorted(os.listdir(self.root)),
                         ["20260101-000000-000000.txt", "notes"])

    @unittest.skipIf(os.name == "nt", "needs symlinks")
    def test_a_link_is_not_followed(self):
        elsewhere = tempfile.mkdtemp(prefix="clean-elsewhere-")
        self.addCleanup(shutil.rmtree, elsewhere, True)
        with open(os.path.join(elsewhere, "keep.txt"), "w",
                  encoding="utf-8") as fh:
            fh.write("mine")
        os.symlink(elsewhere, os.path.join(self.root, "20260101-000000-000000"))
        self.assertEqual(clean.backups(), (0, 0))
        self.assertEqual(clean.delete_backups(), (0, 0, []))
        self.assertTrue(os.path.exists(os.path.join(elsewhere, "keep.txt")))

    def test_one_that_cannot_be_removed_is_named(self):
        self.masked()
        with mock.patch.object(shutil, "rmtree",
                               side_effect=PermissionError(13, "Permission denied")):
            files, size, left = clean.delete_backups()
        self.assertEqual((files, size), (0, 0))
        self.assertEqual(len(left), 1)
        self.assertEqual(left[0][1], "Permission denied")
        self.assertEqual(clean.backups()[0], 1)


class TheFlag(_Backups):
    def test_deletes_and_says_how_many(self):
        self.masked()
        status, out, _err = _run("clean", "--delete-backups")
        self.assertEqual(status, 0)
        self.assertIn("Deleted 1 backup, ", out)
        self.assertIn("Backups: %s" % self.root, out)
        self.assertEqual(os.listdir(self.root), [])

    def test_nothing_to_delete_is_not_an_error(self):
        status, out, _err = _run("clean", "--delete-backups")
        self.assertEqual(status, 0)
        self.assertIn("None to delete.", out)

    def test_json(self):
        self.masked()
        status, out, _err = _run("clean", "--delete-backups", "--json")
        doc = json.loads(out)["backups"]
        self.assertEqual(status, 0)
        self.assertEqual((doc["deleted"], doc["not_deleted"]), (1, {}))
        self.assertEqual(doc["path"], self.root)
        self.assertGreater(doc["bytes"], 0)

    def test_exits_1_when_one_is_left(self):
        self.masked()
        with mock.patch.object(shutil, "rmtree",
                               side_effect=PermissionError(13, "Permission denied")):
            status, out, _err = _run("clean", "--delete-backups")
        self.assertEqual(status, 1)
        self.assertIn("Could not delete", out)

    def test_a_folder_it_cannot_read_is_not_an_empty_one(self):
        """Read as empty, it said there was nothing to delete, exited 0,
        and left every backup where it was."""
        self.masked()
        with mock.patch.object(os, "listdir",
                               side_effect=PermissionError(13, "Permission denied")):
            status, out, _err = _run("clean", "--delete-backups")
        self.assertEqual(status, 1)
        self.assertIn("Could not read it (Permission denied). Nothing was "
                      "deleted.", out)
        self.assertNotIn("None to delete", out)
        self.assertEqual(clean.backups()[0], 1)

    def test_searches_nothing(self):
        with mock.patch.object(clean, "scan_sources",
                               side_effect=AssertionError("searched")):
            status, _out, _err = _run("clean", "--delete-backups")
        self.assertEqual(status, 0)

    def test_not_with_apply(self):
        """One run that masked and deleted its own backups would have none."""
        self.masked()
        status, _out, err = _run("clean", "--apply", "--delete-backups")
        self.assertEqual(status, 2)
        self.assertIn("runs on its own", err)
        self.assertEqual(clean.backups()[0], 1)

    def test_only_for_clean(self):
        self.masked()
        for command in ("check", "watch"):
            status, _out, err = _run(command, "--delete-backups")
            self.assertEqual(status, 2, command)
            self.assertIn("--delete-backups is only for clean", err)
        self.assertEqual(clean.backups()[0], 1)


class TheReport(_Backups):
    def test_a_mask_names_the_command(self):
        finding = {"fingerprint": "f" * 12, "label": "DB_PASSWORD", "length": 16,
                   "hint": "Qm…z", "files": {"/p/s.jsonl"}, "origins": set(),
                   "projects": {"/p"}, "count": 1}
        with mock.patch.dict(os.environ, {"NO_COLOR": "1", "RANWHAT_WIDTH": "200"}):
            text = clean.render({finding["fingerprint"]: finding}, 1,
                                ["/p/s.jsonl"], True)
        self.assertIn("ranwhat clean --delete-backups deletes them.", text)

    def test_a_later_run_says_they_are_still_there(self):
        history, _path = self.masked()
        status, out, _err = _run("clean", "--source", "claude-code", "--root",
                                 history, "--no-interactive")
        self.assertEqual(status, 0)
        self.assertIn("1 backup, ", out)
        self.assertIn("Each still holds every value masked in it.", out)
        self.assertIn("ranwhat clean --delete-backups deletes them.", out)

    def test_and_nothing_once_they_are_deleted(self):
        history, _path = self.masked()
        clean.delete_backups()
        _status, out, _err = _run("clean", "--source", "claude-code", "--root",
                                  history, "--no-interactive")
        self.assertNotIn("backup", out)


class TheReview(_Backups):
    def review(self, *commands):
        out = io.StringIO()
        answers = iter(list(commands) + ["quit"])
        with mock.patch.dict(os.environ, {"NO_COLOR": "1", "RANWHAT_WIDTH": "200"}), \
             mock.patch("builtins.input", lambda *_a: next(answers)):
            clean.review({}, 0, stream=out)
        return out.getvalue()

    def test_backups_counts_and_names_its_own_command(self):
        self.masked()
        text = self.review("backups")
        self.assertIn("1 backup, ", text)
        self.assertIn("backups delete deletes them.", text)
        self.assertEqual(clean.backups()[0], 1)

    def test_backups_delete(self):
        self.masked()
        text = self.review("backups delete", "backups")
        self.assertIn("Deleted 1 backup, ", text)
        self.assertIn("None there.", text)
        self.assertEqual(clean.backups(), (0, 0))

    def test_a_mistyped_word_deletes_nothing(self):
        self.masked()
        text = self.review("backups delet")
        self.assertIn("backups, or backups delete", text)
        self.assertEqual(clean.backups()[0], 1)

    def test_every_line_fits_a_narrow_terminal(self):
        self.masked()
        for width in ("46", "60"):
            out = io.StringIO()
            answers = iter(["backups", "backups delete", "backups", "quit"])
            with mock.patch.dict(os.environ, {"NO_COLOR": "1",
                                              "RANWHAT_WIDTH": width}), \
                 mock.patch("builtins.input", lambda *_a: next(answers)):
                clean.review({}, 0, stream=out)
            for line in out.getvalue().split("\n"):
                self.assertLessEqual(len(line), int(width), repr(line))

    def test_help_lists_it(self):
        self.assertIn("backups [delete]", self.review("help"))


if __name__ == "__main__":
    unittest.main()
