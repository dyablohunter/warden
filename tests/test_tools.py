"""File tools: the write path runs as root, so a symlink must never be able to steer it."""
import os
import tempfile
import unittest
from pathlib import Path

from tests.helpers import make_db, make_settings
from warden import tools


def _ctx():
    return tools.ToolContext(settings=make_settings(), db=make_db())


def _can_symlink(tmp: Path) -> bool:
    try:
        (tmp / "_probe").write_text("x")
        os.symlink(tmp / "_probe", tmp / "_link")
        return True
    except (OSError, NotImplementedError, AttributeError):
        return False


class WriteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="warden-write-"))
        self.ctx = _ctx()

    def test_writes_and_backs_up(self):
        target = self.tmp / "conf.txt"
        self.assertIn("OK", tools._write(self.ctx, str(target), "one\n", "first"))
        self.assertEqual(target.read_text(), "one\n")
        self.assertIn("OK", tools._write(self.ctx, str(target), "two\n", "second"))
        self.assertEqual(target.read_text(), "two\n")

    def test_two_writes_in_the_same_second_keep_both_backups(self):
        target = self.tmp / "conf.txt"
        target.write_text("original\n")
        tools._write(self.ctx, str(target), "a\n", "first")
        tools._write(self.ctx, str(target), "b\n", "second")
        backups = sorted(p for p in self.ctx.settings.backup_dir.rglob("conf.txt*") if p.is_file())
        self.assertEqual(len(backups), 2, backups)
        self.assertIn("original\n", [p.read_text() for p in backups])

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_a_new_file_is_readable_by_its_service(self):
        """mkstemp creates 0600; a new conf.d file must get the usual 0644 (with umask 022)."""
        old = os.umask(0o022)
        try:
            tools._UMASK = 0o022
            target = self.tmp / "new.conf"
            tools._write(self.ctx, str(target), "x\n", "r")
            self.assertEqual(target.stat().st_mode & 0o777, 0o644)
        finally:
            os.umask(old)

    def test_rejects_a_bad_mode(self):
        out = tools._write(self.ctx, str(self.tmp / "x"), "y", "r", mode="not-octal")
        self.assertIn("ERROR", out)
        self.assertFalse((self.tmp / "x").exists())

    def test_refuses_secret_and_protected_paths(self):
        for path in ("/etc/warden/warden.env", "/etc/shadow", "/opt/warden/warden/tools.py", "relative/path"):
            with self.subTest(path=path):
                self.assertIn("BLOCKED", tools._write(self.ctx, path, "x", "r"))

    @unittest.skipUnless(hasattr(os, "symlink"), "no symlinks on this platform")
    def test_a_symlink_is_followed_but_the_target_is_still_guarded(self):
        """/etc/nginx/sites-enabled/* are symlinks, so these must work — but a link pointing at
        a protected file must not turn into a root write there."""
        if not _can_symlink(self.tmp):
            self.skipTest("symlinks not permitted for this user")
        real = self.tmp / "site.conf"
        real.write_text("server {}\n")
        link = self.tmp / "enabled.conf"
        os.symlink(real, link)
        self.assertIn("OK", tools._write(self.ctx, str(link), "server { listen 80; }\n", "r"))
        self.assertEqual(real.read_text(), "server { listen 80; }\n")
        self.assertTrue(link.is_symlink(), "the symlink was replaced by a regular file")

    @unittest.skipUnless(hasattr(os, "symlink"), "no symlinks on this platform")
    def test_a_symlink_cannot_reach_a_protected_file(self):
        if not _can_symlink(self.tmp):
            self.skipTest("symlinks not permitted for this user")
        link = self.tmp / "innocent.conf"
        os.symlink("/etc/shadow", link)
        self.assertIn("BLOCKED", tools._write(self.ctx, str(link), "pwned\n", "r"))

    def test_the_predictable_temp_name_is_no_longer_used(self):
        """The old code wrote to `.<name>.warden-tmp`. Anyone who could write to the directory
        could pre-create that name (as a symlink) and capture a root write. Runs everywhere."""
        target = self.tmp / "app.conf"
        target.write_text("old\n")
        planted = self.tmp / ".app.conf.warden-tmp"
        planted.write_text("planted\n")
        self.assertIn("OK", tools._write(self.ctx, str(target), "new\n", "r"))
        self.assertEqual(target.read_text(), "new\n")
        self.assertEqual(planted.read_text(), "planted\n", "the write went through the predictable temp name")
        leftovers = [p.name for p in self.tmp.iterdir() if p.name.endswith(".warden-tmp") and p != planted]
        self.assertEqual(leftovers, [], "a temp file was left behind")

    @unittest.skipUnless(hasattr(os, "symlink"), "no symlinks on this platform")
    def test_a_planted_temp_file_symlink_cannot_capture_the_write(self):
        if not _can_symlink(self.tmp):
            self.skipTest("symlinks not permitted for this user")
        victim = self.tmp / "victim.txt"
        victim.write_text("untouched\n")
        target = self.tmp / "app.conf"
        target.write_text("old\n")
        os.symlink(victim, self.tmp / ".app.conf.warden-tmp")
        self.assertIn("OK", tools._write(self.ctx, str(target), "new\n", "r"))
        self.assertEqual(target.read_text(), "new\n")
        self.assertEqual(victim.read_text(), "untouched\n")

    @unittest.skipUnless(hasattr(os, "symlink"), "no symlinks on this platform")
    def test_read_file_follows_symlinks_before_the_secret_check(self):
        if not _can_symlink(self.tmp):
            self.skipTest("symlinks not permitted for this user")
        fake_env = self.tmp / "warden.env"
        fake_env.write_text("LLM_API_KEY=sk-secret\n")
        link = self.tmp / "innocent.txt"
        os.symlink(fake_env, link)
        self.assertIn("BLOCKED", tools.t_read_file(self.ctx, str(link)))
        self.assertIn("BLOCKED", tools.t_read_file(self.ctx, str(fake_env)))


if __name__ == "__main__":
    unittest.main()
