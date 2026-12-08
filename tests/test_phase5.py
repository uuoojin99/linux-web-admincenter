"""Phase 5 테스트 - Encryption·Compression·Backup·Integrity. 시스템을 바꾸지 않는다.

- helper 는 plan_*() 로 실행 계획만 검사한다. 백업 실제 수행은 BACKUP_* 경로를 임시 디렉터리로 바꿔
  일반 권한으로 돌린다 (/etc/lac, /var/backups/lac, /etc/cron.d 는 건드리지 않음).
- 압축·해제·해시·GPG 는 테스트가 만든 임시 디렉터리 안에서만 실행하고 지운다.
"""
import gzip
import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
import threading
import unittest
import zipfile
from unittest import mock

from test_app import Base, csrf_of  # noqa: F401  (LAC_HOME 을 임시 디렉터리로)
from test_phase3 import H, helper_installed, plan

from lac.core import audit, jobs, privilege
from lac.core.jobs import JobError
from lac.modules.compression import service as comp
from lac.modules.integrity import service as integ
from lac.modules.registry import BY_ID


class TempDir(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="lac-test-")
        self.addCleanup(shutil.rmtree, self.d, True)

    def write(self, rel, data="x"):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(data)
        return p

    def assertCode(self, code, action, params):
        with self.assertRaises(H.HelperError) as cm:
            plan(action, params)
        self.assertEqual(cm.exception.code, code, cm.exception.detail)


def run_job(job, timeout=60):
    j = jobs.wait(job.id, timeout)
    return j


# ==================================================================== Integrity
class IntegrityTest(TempDir):
    def test_hash_and_scan(self):
        p = self.write("a.txt", "hello")
        self.assertEqual(H.hash_file(p, ["md5", "sha256"]),
                         {"md5": hashlib.md5(b"hello").hexdigest(), "sha256": hashlib.sha256(b"hello").hexdigest()})
        self.write("sub/b", "b")
        os.symlink("a.txt", os.path.join(self.d, "link"))
        locked = self.write("locked", "secret")
        os.chmod(locked, 0)
        self.addCleanup(os.chmod, locked, 0o600)
        scan = H.scan_tree(self.d, "sha256")
        f = scan["files"]
        self.assertEqual(f["a.txt"]["h"], hashlib.sha256(b"hello").hexdigest())
        self.assertEqual(f["link"]["l"], "a.txt")
        self.assertEqual(f["sub/b"]["m"], oct(os.stat(os.path.join(self.d, "sub/b")).st_mode & 0o7777)[2:])
        if os.geteuid() != 0:
            self.assertEqual(f["locked"]["e"], "unreadable")
        self.assertEqual(len(H.scan_tree(self.d, "sha256", limit=2)["files"]), 2)

    def test_helper_read_rules(self):
        for raw, code in (("/proc/1/environ", "helper.path_denied"), ("/run/x", "helper.path_denied"),
                          ("relative", "helper.invalid"), ("/no/such/zz", "helper.not_found"), ("/etc", "helper.invalid")):
            self.assertCode(code, "integrity.hash", {"path": raw})
        self.assertCode("helper.invalid", "integrity.hash", {"path": "/etc/hosts", "algorithms": ["crc32"]})
        self.assertEqual(plan("integrity.hash", {"path": "/etc/shadow"})[0].show, ["hash", "sha256", "/etc/shadow"])
        self.assertCode("helper.invalid", "integrity.tree", {"path": "/"})
        self.assertCode("helper.path_denied", "integrity.tree", {"path": "/sys"})
        self.assertEqual(plan("integrity.tree", {"path": "/etc/../etc"})[0].show, ["hash-tree", "sha256", "/etc"])

    def test_service_hash_expected_and_permission(self):
        p = self.write("f", "abc")
        r = integ.hash_file(p, ["md5"], expected=hashlib.sha1(b"abc").hexdigest().upper())
        self.assertTrue(r["expected"]["match"])
        self.assertEqual(r["expected"]["algorithm"], "sha1")
        self.assertEqual(r["weak"], ["md5", "sha1"])
        self.assertFalse(integ.hash_file(p, expected="0" * 64)["expected"]["match"])
        for bad in ("xyz", "0" * 63):
            with self.assertRaises(JobError):
                integ.hash_file(p, expected=bad)
        if os.geteuid() != 0:
            with self.assertRaises(JobError) as cm:
                integ.hash_file("/etc/shadow")
            self.assertEqual(cm.exception.code, "integrity.permission")

    def test_baseline_and_check(self):
        root = os.path.join(self.d, "tree")
        a = self.write("tree/a", "1")
        b = self.write("tree/b", "2")
        os.chmod(self.write("tree/c", "3"), 0o644)
        name = "t" + os.path.basename(self.d).replace("lac-test-", "").replace("_", "")[:20]
        self.addCleanup(lambda: (integ._dir() / f"{name}.json").unlink(missing_ok=True))
        j = run_job(integ.create_baseline(name, root))
        self.assertEqual((j.state, j.result["count"]), ("success", 3), j.error)
        with self.assertRaises(JobError):
            integ.create_baseline(name, root)
        open(a, "w").write("changed")
        os.remove(b)
        self.write("tree/new", "n")
        os.chmod(os.path.join(root, "c"), 0o600)
        j = run_job(integ.check(name))
        self.assertEqual(j.result["counts"], {"modified": 1, "removed": 1, "added": 1, "meta": 1})
        self.assertEqual(integ.history(1)[0]["baseline"], name)
        self.assertEqual(next(x for x in integ.baselines() if x["name"] == name)["last_check"]["total"], 4)
        j = run_job(integ.create_baseline(name, root, replace=True))
        self.assertEqual(run_job(integ.check(name)).result["total"], 0)
        self.assertEqual(audit.read(1)[0]["action"], "integrity.check")
        integ.delete_baseline(name)
        with self.assertRaises(JobError):
            integ.check(name)


# ==================================================================== Compression
class CompressionTest(TempDir):
    def test_member_issue(self):
        ok = [("a/b", "file", None), ("a/link", "symlink", "../x"), ("a/b/l", "symlink", "../c"), ("d", "dir", None)]
        bad = [("/etc/passwd", "file", None, "unsafe_path"), ("../x", "file", None, "unsafe_path"),
               ("a/../../x", "file", None, "unsafe_path"), ("C:/x", "file", None, "unsafe_path"),
               ("l", "symlink", "/etc", "unsafe_link"), ("a/l", "symlink", "../../x", "unsafe_link"),
               ("h", "hardlink", "../x", "unsafe_link"), ("dev", "special", None, "special_file")]
        for name, typ, link in ok:
            self.assertIsNone(comp.member_issue(name, typ, link), name)
        for name, typ, link, issue in bad:
            self.assertEqual(comp.member_issue(name, typ, link), issue, name)

    def test_roundtrip_all_formats(self):
        self.write("src/a.txt", "hello" * 50)
        self.write("src/sub/b.txt", "b")
        os.symlink("a.txt", os.path.join(self.d, "src/link"))
        os.makedirs(os.path.join(self.d, "out"))
        for fmt in comp.FORMATS:
            j = run_job(comp.create([os.path.join(self.d, "src")], os.path.join(self.d, "out"), "t", fmt))
            self.assertEqual(j.state, "success", (fmt, j.code, j.error))
            out = j.result["output"]
            self.assertTrue(out.endswith(comp.FORMATS[fmt]))
            info = comp.list_archive(out)
            self.assertIn("src/sub/b.txt", [e["name"] for e in info["entries"]])
            self.assertEqual(info["issues"], [])
            dest = os.path.join(self.d, f"x-{fmt}")
            j = run_job(comp.extract(out, dest))
            self.assertEqual(j.state, "success", (fmt, j.code, j.error))
            self.assertEqual(open(os.path.join(dest, "src/a.txt")).read(), "hello" * 50)
            j = run_job(comp.extract(out, dest))  # 다시 풀면 기존 파일과 겹침
            self.assertEqual((j.state, j.code), ("failed", "compression.exists"))
            with self.assertRaises(JobError):  # 같은 이름으로 다시 압축하지 않음
                comp.create([os.path.join(self.d, "src")], os.path.join(self.d, "out"), "t", fmt)
        self.assertFalse([f for f in os.listdir(os.path.join(self.d, "out")) if f.endswith(".part")])

    def test_unsafe_archives_extract_nothing(self):
        evil_tar = os.path.join(self.d, "evil.tar.gz")
        with tarfile.open(evil_tar, "w:gz") as tf:
            for name, data in (("ok.txt", b"ok"), ("../escape.txt", b"bad")):
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            ti = tarfile.TarInfo("etc-link")
            ti.type, ti.linkname = tarfile.SYMTYPE, "/etc"
            tf.addfile(ti)
        evil_zip = os.path.join(self.d, "evil.zip")
        with zipfile.ZipFile(evil_zip, "w") as zf:
            zf.writestr("ok.txt", "ok")
            zf.writestr("../../escape.txt", "bad")
        for arc, n in ((evil_tar, 2), (evil_zip, 1)):
            info = comp.list_archive(arc)
            self.assertEqual(len(info["issues"]), n, info["issues"])
            dest = os.path.join(self.d, "dest-" + os.path.basename(arc))
            j = run_job(comp.extract(arc, dest))
            self.assertEqual((j.state, j.code), ("failed", "compression.unsafe_archive"))
            self.assertFalse(os.path.exists(os.path.join(dest, "ok.txt")))
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(self.d), "escape.txt")))

    def test_space_and_paths(self):
        arc = os.path.join(self.d, "a.tar.gz")
        with tarfile.open(arc, "w:gz") as tf:
            ti = tarfile.TarInfo("big")
            ti.size = 10
            tf.addfile(ti, io.BytesIO(b"0" * 10))
        with mock.patch.object(comp.shutil, "disk_usage", return_value=mock.Mock(free=5)):
            j = run_job(comp.extract(arc, os.path.join(self.d, "x")))
        self.assertEqual(j.code, "compression.no_space")
        gz = os.path.join(self.d, "one.txt.gz")
        open(gz, "wb").write(gzip.compress(b"one"))
        j = run_job(comp.extract(gz, os.path.join(self.d, "single")))
        self.assertEqual(open(os.path.join(self.d, "single/one.txt")).read(), "one")
        for args, code in ((([os.path.join(self.d, "nope")], self.d, "x", "zip"), "compression.not_found"),
                           ((["/proc/self"], self.d, "x", "zip"), "compression.path_denied"),
                           (([self.d], self.d, "x", "rar"), "compression.unknown_format"),
                           (([self.d], self.d, "a/b", "zip"), "compression.invalid_name"),
                           (([self.d], "/", "x", "zip"), "compression.not_writable")):
            if code == "compression.not_writable" and os.geteuid() == 0:
                continue
            with self.assertRaises(JobError) as cm:
                comp.create(*args)
            self.assertEqual(cm.exception.code, code)
        self.write("p/x", "1")
        self.write("q/x", "2")
        with self.assertRaises(JobError) as cm:
            comp.create([os.path.join(self.d, "p/x"), os.path.join(self.d, "q/x")], self.d, "dup", "zip")
        self.assertEqual(cm.exception.code, "compression.duplicate_name")


# ==================================================================== Encryption
LUKS2_DUMP = """LUKS header information
Version:       \t2
UUID:          \t1234abcd-0000-4000-8000-000000000000
Data segments:
  0: crypt
\toffset: 16777216 [bytes]
\tcipher: aes-xts-plain64
Keyslots:
  0: luks2
\tKey:        512 bits
  3: luks2
\tKey:        512 bits
Tokens:
Digests:
"""
LUKS1_DUMP = """LUKS header information for /dev/sdb1

Version:       \t1
Cipher name:   \taes
Cipher mode:   \txts-plain64
UUID:          \tabcd
Key Slot 0: ENABLED
Key Slot 1: DISABLED
Key Slot 2: ENABLED
"""


class EncryptionHelperTest(TempDir):
    def test_parse_dump(self):
        self.assertEqual(H.parse_luks_dump(LUKS2_DUMP),
                         {"version": 2, "cipher": "aes-xts-plain64", "keyslots": [0, 3], "uuid": "1234abcd-0000-4000-8000-000000000000"})
        self.assertEqual(H.parse_luks_dump(LUKS1_DUMP), {"version": 1, "cipher": "aes-xts-plain64", "keyslots": [0, 2], "uuid": "abcd"})

    def test_open_plan(self):
        root_dev = next(s for s, t in H._mounts() if t == "/" and s.startswith("/dev/"))
        base = {"device": root_dev, "name": "vol", "passphrase": "pw"}
        self.assertCode("helper.invalid", "crypt.open", base)  # LUKS 가 아님
        for bad in ({**base, "device": "/dev/../etc/passwd"}, {**base, "device": "sda"}):
            self.assertCode("helper.invalid", "crypt.open", bad)
        self.assertCode("helper.not_found", "crypt.open", {**base, "device": "/dev/no-such-zz"})
        with mock.patch.object(H, "_blkid", return_value={"fstype": "crypto_LUKS"}), mock.patch.object(H, "_dm_mappings", return_value={}):
            for bad in ({**base, "name": "bad/name"}, {**base, "name": "-x"}, {**base, "passphrase": "a\nb"},
                        {**base, "passphrase": ""}, {**base, "passphrase": "x" * 513}, {**base, "readonly": "yes"}):
                self.assertCode("helper.invalid", "crypt.open", bad)
            step = plan("crypt.open", {**base, "passphrase": "s3cret pass", "readonly": True})[0]
            self.assertEqual(step.argv, ["/usr/sbin/cryptsetup", "open", "--type", "luks", "--tries", "1", "--readonly", root_dev, "vol"])
            self.assertEqual(step.stdin, "s3cret pass\n")
            self.assertNotIn("s3cret", " ".join(step.show))
            self.assertEqual(step.errors, {2: "helper.bad_secret"})
        with mock.patch.object(H, "_blkid", return_value={"fstype": "crypto_LUKS"}), \
                mock.patch.object(H, "_dm_mappings", return_value={"vol": {"uuid": "CRYPT-x", "slaves": [], "holders": [], "dm": "dm-0"}}):
            self.assertCode("helper.exists", "crypt.open", base)
        with mock.patch.object(H, "_blkid", return_value={"fstype": "crypto_LUKS"}), \
                mock.patch.object(H, "_dm_mappings", return_value={"o": {"uuid": "CRYPT-x", "slaves": [os.path.realpath(root_dev)], "holders": [], "dm": "dm-0"}}):
            self.assertCode("helper.in_use", "crypt.open", base)

    def test_exit_code_mapping(self):
        with self.assertRaises(H.HelperError) as cm:
            H.execute([H.Step([sys.executable, "-c", "import sys; sys.exit(2)"], errors={2: "helper.bad_secret"})])
        self.assertEqual(cm.exception.code, "helper.bad_secret")
        with self.assertRaises(H.HelperError) as cm:
            H.execute([H.Step([sys.executable, "-c", "import sys; sys.exit(1)"], errors={2: "helper.bad_secret"})])
        self.assertEqual(cm.exception.code, "helper.failed")

    def test_close_plan(self):
        maps = {"plain": {"uuid": "LVM-abc", "slaves": [], "holders": [], "dm": "dm-1"},
                "busy": {"uuid": "CRYPT-LUKS2-x-busy", "slaves": [], "holders": ["dm-5"], "dm": "dm-2"},
                "mnt": {"uuid": "CRYPT-LUKS2-x-mnt", "slaves": [], "holders": [], "dm": "dm-3"},
                "free": {"uuid": "CRYPT-LUKS2-x-free", "slaves": [], "holders": [], "dm": "dm-4"}}
        with mock.patch.object(H, "_dm_mappings", return_value=maps), \
                mock.patch.object(H, "_mounts", return_value=[("/dev/mapper/mnt", "/mnt/x")]):
            self.assertCode("helper.not_found", "crypt.close", {"name": "nope"})
            self.assertCode("helper.protected", "crypt.close", {"name": "plain"})
            self.assertCode("helper.in_use", "crypt.close", {"name": "busy"})
            self.assertCode("helper.in_use", "crypt.close", {"name": "mnt"})
            self.assertEqual(plan("crypt.close", {"name": "free"})[0].argv, ["/usr/sbin/cryptsetup", "close", "free"])
            self.assertCode("helper.invalid", "crypt.close", {"name": "../x"})


class GpgTest(TempDir):
    def test_encrypt_decrypt(self):
        from lac.modules.encryption import service as enc
        src = self.write("s.txt", "top secret")
        with self.assertRaises(JobError):
            enc.gpg_encrypt(src, "short")
        j = run_job(enc.gpg_encrypt(src, "correct horse"), 120)
        self.assertEqual(j.state, "success", j.error)
        self.assertEqual(os.stat(src + ".gpg").st_mode & 0o777, 0o600)
        self.assertNotIn(b"top secret", open(src + ".gpg", "rb").read())
        with self.assertRaises(JobError):  # 결과 파일이 있으면 덮어쓰지 않음
            enc.gpg_encrypt(src, "correct horse")
        out = os.path.join(self.d, "plain.txt")
        j = run_job(enc.gpg_decrypt(src + ".gpg", "wrong pass", out), 120)
        self.assertEqual((j.state, j.code, os.path.exists(out)), ("failed", "encryption.bad_passphrase", False))
        j = run_job(enc.gpg_decrypt(src + ".gpg", "correct horse", out), 120)
        self.assertEqual(open(out).read(), "top secret")
        e = audit.read(1)[0]
        self.assertEqual(e["action"], "crypt.gpg_decrypt")
        self.assertNotIn("correct horse", json.dumps(audit.read(5)))


# ==================================================================== Backup
class BackupHelperTest(TempDir):
    def setUp(self):
        super().setUp()
        self.root = os.path.join(self.d, "backups")
        conf = os.path.join(self.d, "conf")
        p = [mock.patch.object(H, "BACKUP_ROOT", self.root), mock.patch.object(H, "BACKUP_CONF", conf),
             mock.patch.object(H, "BACKUP_CRON", os.path.join(self.d, "cron-lac-backup")),
             mock.patch.object(H, "BACKUP_HISTORY", os.path.join(self.root, "history.jsonl")),
             mock.patch.object(H, "BACKUP_DEST_ROOTS", (self.root, "/mnt", "/media")),
             mock.patch.object(H, "BACKUP_SRC_DENY", ("/proc", "/sys", "/dev", "/run", self.root)),
             mock.patch.object(H, "RESTORE_ROOTS", (self.root + "/restore", "/srv", "/mnt", "/media", "/home"))]
        for x in p:
            x.start()
            self.addCleanup(x.stop)
        self.src = os.path.join(self.d, "data")
        self.write("data/a.txt", "A")
        self.write("data/sub/b.txt", "B")

    def prof(self, **kw):
        return {"name": "t1", "sources": [self.src], "format": "tar.gz", "keep": 2, "schedule": "", **kw}

    def test_profile_validation(self):
        p = H.check_backup_profile(self.prof(dest=None, schedule="0 2 * * *", excludes=["*.log"]))
        self.assertEqual(p["dest"], f"{self.root}/t1")
        for bad, code in ((self.prof(name="Bad Name"), "helper.invalid"), (self.prof(sources=[]), "helper.invalid"),
                          (self.prof(sources=["/"]), "helper.path_denied"), (self.prof(sources=["/proc/1"]), "helper.path_denied"),
                          (self.prof(sources=[self.root + "/x"]), "helper.path_denied"),
                          (self.prof(sources=["/no/such/zz"]), "helper.not_found"), (self.prof(sources=["rel"]), "helper.invalid"),
                          (self.prof(dest="/etc/backup"), "helper.path_denied"), (self.prof(dest="/mnt"), "helper.path_denied"),
                          (self.prof(format="rar"), "helper.invalid"), (self.prof(keep=0), "helper.invalid"),
                          (self.prof(keep=True), "helper.invalid"), (self.prof(schedule="@reboot"), "helper.invalid"),
                          (self.prof(schedule="* * * *"), "helper.invalid"), (self.prof(schedule="0 2 * * * x"), "helper.invalid"),
                          (self.prof(excludes=["a\nb"]), "helper.invalid")):
            with self.assertRaises(H.HelperError, msg=bad) as cm:
                H.check_backup_profile(bad)
            self.assertEqual(cm.exception.code, code, bad)
        link = os.path.join(self.root, "link")
        os.makedirs(self.root)
        os.symlink("/etc", link)
        with self.assertRaises(H.HelperError) as cm:
            H.check_backup_profile(self.prof(dest=link + "/x"))
        self.assertEqual(cm.exception.code, "helper.path_denied")

    def test_save_cron_list_delete(self):
        H.execute(plan("backup.save", {**self.prof(schedule="30 1 * * *"), "create": True}))
        self.assertCode("helper.exists", "backup.save", {**self.prof(), "create": True})
        self.assertCode("helper.not_found", "backup.save", {**self.prof(name="nope"), "create": False})
        conf = json.load(open(os.path.join(H.BACKUP_CONF, "t1.json")))
        self.assertEqual(conf["sources"], [self.src])
        self.assertEqual(os.stat(os.path.join(H.BACKUP_CONF, "t1.json")).st_mode & 0o777, 0o600)
        cron = open(H.BACKUP_CRON).read()
        self.assertIn(f"30 1 * * * root {H.HELPER_SELF} backup.exec t1 >/dev/null 2>&1", cron)
        H.execute(plan("backup.save", {**self.prof(), "create": False}))  # 예약 없음 → cron 파일 삭제
        self.assertFalse(os.path.exists(H.BACKUP_CRON))
        data = H.execute(plan("backup.list", {}))["data"]
        self.assertEqual(list(data["profiles"]), ["t1"])
        # 실행 중(잠금)이면 삭제 거부, 끝나면 설정과 함께 잠금 파일도 지운다 (실제 검증에서 발견)
        import fcntl
        lock_path = os.path.join(H.BACKUP_ROOT, ".lock-t1")
        os.makedirs(H.BACKUP_ROOT, exist_ok=True)
        with open(lock_path, "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            with self.assertRaises(H.HelperError) as cm:
                H.execute(plan("backup.delete", {"name": "t1"}))
            self.assertEqual(cm.exception.code, "helper.busy")
        self.assertIn("t1", H._profiles())
        H.execute(plan("backup.delete", {"name": "t1", "delete_archives": True}))
        self.assertEqual(H._profiles(), {})
        self.assertFalse(os.path.exists(lock_path))

    def test_run_retention_contents_restore(self):
        H.execute(plan("backup.save", {**self.prof(format="tar.zst", excludes=["*.skip"]), "create": True}))
        self.write("data/x.skip", "S")
        made = []
        for i in range(3):
            with mock.patch("time.time", return_value=1800000000 + i):  # 백업 파일 이름(초 단위)이 겹치지 않게
                made.append(H._run_backup("t1"))
        self.assertEqual([m["status"] for m in made], ["success"] * 3)
        arch = H._archives(H._profiles()["t1"])
        self.assertEqual(len(arch), 2)                      # keep=2 → 가장 오래된 것 삭제
        self.assertEqual(made[2]["removed"], [made[0]["archive"]])
        self.assertEqual(os.stat(os.path.join(f"{self.root}/t1", arch[-1]["file"])).st_mode & 0o777, 0o600)
        hist = H._history()
        self.assertEqual([h["trigger"] for h in hist], ["manual" if os.environ.get("INVOCATION_ID") else "schedule"] * 3)
        lines = H.execute(plan("backup.contents", {"name": "t1", "archive": arch[-1]["file"]}))["data"]["lines"]
        names = [l.split()[-1] for l in lines]
        self.assertIn(self.src.lstrip("/") + "/sub/b.txt", names)
        self.assertFalse(any(n.endswith(".skip") for n in names))
        for bad in ("../t1-20200101-000000.tar.gz", "other-20200101-000000.tar.gz", "t1-1.tar.gz"):
            self.assertCode("helper.invalid", "backup.contents", {"name": "t1", "archive": bad})
        target = f"{self.root}/restore/r1"
        steps = plan("backup.restore", {"name": "t1", "archive": arch[-1]["file"], "target": target, "members": ["etc/hosts"]})
        tar_cmd = steps[2].argv[steps[2].argv.index("--") + 1:]
        self.assertEqual(tar_cmd[:2], ["/usr/bin/tar", "--extract"])
        self.assertEqual(tar_cmd[-2:], ["--", "etc/hosts"])
        for t, code in (("/etc/restore", "helper.path_denied"), ("/home/guru", "helper.path_denied"), ("/srv", "helper.path_denied"),
                        (self.src, "helper.path_denied")):
            self.assertCode(code, "backup.restore", {"name": "t1", "archive": arch[-1]["file"], "target": t})
        os.makedirs(f"{self.root}/restore/full")
        open(f"{self.root}/restore/full/f", "w").close()
        self.assertCode("helper.exists", "backup.restore", {"name": "t1", "archive": arch[-1]["file"], "target": f"{self.root}/restore/full"})
        for m in (["/etc/hosts"], ["a/../../x"], "x"):
            self.assertCode("helper.invalid", "backup.restore", {"name": "t1", "archive": arch[-1]["file"], "target": target, "members": m})
        with mock.patch.object(H, "_units", return_value=[]):
            argv = plan("backup.run", {"name": "t1"})[1].argv
        self.assertEqual(argv[-3:], [H.HELPER_SELF, "backup.exec", "t1"])
        # 같은 1초 안에 연달아 복구해도 작업 이름이 겹치지 않아야 한다 (실제 검증에서 발견)
        units = set()
        for ms in (1800000000.101, 1800000000.102):
            with mock.patch("time.time", return_value=ms):
                st = plan("backup.restore", {"name": "t1", "archive": arch[-1]["file"], "target": f"{target}-{ms}"})
            units.add(st[-1].show[1])
        self.assertEqual(len(units), 2, units)
        with mock.patch.object(H, "_units", return_value=[("lac-bk-t1-1.service", "active", "running")]):
            self.assertCode("helper.busy", "backup.run", {"name": "t1"})

    def test_tar_argv_excludes_destination(self):
        prof = H.check_backup_profile(self.prof(sources=[self.d]))
        argv = H.backup_tar_argv(prof, "/x.part")
        self.assertIn(f"--exclude={prof['dest'].lstrip('/')}", argv)
        self.assertEqual(argv[argv.index("--") + 1:], [self.d.lstrip("/")])


# ==================================================================== 웹
class Phase5WebTest(Base):
    def setUp(self):
        super().setUp()
        self.login()
        self.token = csrf_of(self.c.get("/").get_data(as_text=True))
        self.d = tempfile.mkdtemp(prefix="lac-web-")
        self.addCleanup(shutil.rmtree, self.d, True)

    def send(self, method, url, body=None):
        return getattr(self.c, method)(url, json=body or {}, headers={"X-CSRF-Token": self.token})

    def wait(self, job_id):
        j = jobs.wait(job_id, 60)
        return self.c.get(f"/api/jobs/{job_id}").get_json() if j else None

    def test_pages(self):
        for mid in ("encryption", "compression", "backup", "integrity"):
            self.assertEqual(BY_ID[mid].status, "done")
            html = self.c.get(f"/{mid}").get_data(as_text=True)
            self.assertIn(f"js/{mid}.js", html)
        self.assertIn('class="card priv-banner"', self.c.get("/backup").get_data(as_text=True))
        self.assertNotIn('class="card priv-banner"', self.c.get("/compression").get_data(as_text=True))
        self.assertEqual(self.c.get("/api/jobs/nope").status_code, 404)
        self.c.post("/logout", headers={"X-CSRF-Token": self.token})
        self.assertEqual(self.c.get("/api/jobs").status_code, 401)

    def test_compression_flow(self):
        src = os.path.join(self.d, "src")
        os.makedirs(src)
        open(os.path.join(src, "f.txt"), "w").write("data")
        r = self.send("post", "/api/compression/create", {"sources": [src], "dest": self.d, "name": "arc", "format": "tar.xz"})
        self.assertEqual(r.status_code, 202)
        j = self.wait(r.get_json()["job"])
        self.assertEqual(j["state"], "success", j)
        self.assertIn("== success", j["log"][-1])
        listing = self.c.get("/api/compression/list?path=" + j["result"]["output"]).get_json()
        self.assertEqual(listing["format"], "tar.xz")
        r = self.send("post", "/api/compression/create", {"sources": ["/proc/self"], "dest": self.d, "name": "x", "format": "zip"})
        self.assertEqual((r.status_code, r.get_json()["code"]), (400, "compression.path_denied"))
        self.assertEqual(self.c.get("/api/compression/list?path=/etc/hostname").get_json()["code"], "compression.unknown_format")
        self.assertEqual(self.send("post", "/api/compression/extract", {"archive": "rel", "dest": self.d}).status_code, 400)
        self.assertEqual(audit.read(1)[0]["action"], "compress.create")

    def test_jobs_busy(self):
        gate = threading.Event()
        started = [jobs.start("test", "block", lambda j: gate.wait(10), action="test.block") for _ in range(jobs.MAX_RUNNING)]
        try:
            src = os.path.join(self.d, "f")
            open(src, "w").write("x")
            r = self.send("post", "/api/compression/create", {"sources": [src], "dest": self.d, "name": "y", "format": "zip"})
            self.assertEqual((r.status_code, r.get_json()["code"]), (409, "jobs.busy"))
        finally:
            gate.set()
            for j in started:
                jobs.wait(j.id, 10)

    def test_integrity_flow(self):
        f = os.path.join(self.d, "h")
        open(f, "w").write("abc")
        r = self.send("post", "/api/integrity/hash", {"path": f, "algorithms": ["sha256", "md5"], "expected": hashlib.md5(b"abc").hexdigest()})
        self.assertTrue(r.get_json()["expected"]["match"])
        r = self.send("post", "/api/integrity/hash", {"path": "/etc/shadow", "root": True})
        self.assertIn(r.status_code, (400, 403))  # helper 없음 → priv.unavailable(403), 읽기 가능하면(root) 다른 결과
        r = self.send("post", "/api/integrity/compare", {"a": f, "b": f})
        self.assertTrue(r.get_json()["same"])
        r = self.send("post", "/api/integrity/baselines", {"name": "bad name", "path": self.d})
        self.assertEqual(r.get_json()["code"], "integrity.invalid_name")
        r = self.send("post", "/api/integrity/baselines", {"name": "w1", "path": self.d, "root": True})
        self.assertEqual(r.get_json()["code"], "integrity.needs_helper")
        r = self.send("post", "/api/integrity/baselines", {"name": "w1", "path": self.d})
        self.assertEqual(self.wait(r.get_json()["job"])["state"], "success")
        open(f, "w").write("changed")
        j = self.wait(self.send("post", "/api/integrity/baselines/w1/check").get_json()["job"])
        self.assertEqual(j["result"]["counts"], {"modified": 1})
        self.assertEqual(self.send("delete", "/api/integrity/baselines/w1", {"confirm": "x"}).status_code, 400)
        self.assertEqual(self.send("delete", "/api/integrity/baselines/w1", {"confirm": "w1"}).status_code, 200)
        self.assertEqual(self.c.get("/api/integrity").get_json()["history"][0]["baseline"], "w1")

    def test_encryption_and_backup_need_helper(self):
        ov = self.c.get("/api/encryption").get_json()
        self.assertTrue({"cryptsetup", "devices", "mappings"} <= set(ov))
        self.assertEqual(self.c.get("/api/backup").get_json(), {"available": False})
        r = self.send("post", "/api/encryption/open", {"device": "/dev/sda", "name": "v", "passphrase": "pw"})
        self.assertEqual((r.status_code, r.get_json()["code"]), (403, "priv.unavailable"))
        self.assertEqual(audit.read(1)[0]["params"]["passphrase"], "***")
        self.assertEqual(self.send("post", "/api/encryption/close", {"name": "v"}).get_json()["code"], "common.confirm_mismatch")
        self.assertEqual(self.send("post", "/api/encryption/gpg/sign", {}).status_code, 400)

    def test_backup_with_fake_helper(self):
        # 실제 /etc/lac/backup.d(root 0700)가 있어도 영향받지 않도록 임시 경로 사용
        with helper_installed(), mock.patch.object(H, "BACKUP_CONF", os.path.join(self.d, "conf")):
            for body, code in (({"name": "w", "sources": ["/"]}, "helper.path_denied"),
                               ({"name": "w", "sources": ["/etc"], "dest": "/etc/x"}, "helper.path_denied"),
                               ({"name": "w", "sources": ["/etc"], "schedule": "@reboot"}, "helper.invalid"),
                               ({"name": "W!", "sources": ["/etc"]}, "helper.invalid")):
                r = self.send("post", "/api/backup/profiles", body)
                self.assertEqual(r.get_json()["code"], code, body)
            self.assertEqual(self.send("delete", "/api/backup/profiles/x", {"confirm": "y"}).status_code, 400)
            r = self.send("post", "/api/backup/profiles/no-such-zz/archives/no-such-zz-20200101-000000.tar.gz/restore", {"target": "/srv/r"})
            self.assertEqual((r.status_code, r.get_json()["code"]), (404, "helper.not_found"))
        self.assertEqual(self.c.get("/api/backup/jobs/evil;x").status_code, 404)

    def test_privileged_actions_match_helper(self):
        self.assertEqual(set(privilege.PRIVILEGED_ACTIONS), set(H.ACTIONS))


if __name__ == "__main__":
    unittest.main()
