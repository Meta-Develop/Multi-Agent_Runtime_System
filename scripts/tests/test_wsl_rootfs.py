import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/wsl/verify-wsl-rootfs.py"
SPEC = importlib.util.spec_from_file_location("verify_rootfs", SCRIPT)
verifier = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verifier)

CONF = b"""[boot]
systemd=true
[user]
default=mars
[automount]
enabled=true
options="metadata,umask=077"
"""
DROP = "etc/systemd/system/user@.service.d/delegate.conf"
PASSWD = b"root:!:0:0:root:/root:/bin/bash\nmars:!:1000:1000:MARS:/home/mars:/bin/bash\n"
SERVICE = b"[Service]\nDelegate=cpu cpuset io memory pids\n"
META = dict(schema_version=1, package_version="1", source_revision="a" * 40,
            source_state="clean", arch="x86_64", licenses=["MIT"])


class RootfsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.archive = self.directory / "rootfs.tar.gz"
        self.receipt = self.directory / "receipt.json"

    def build(self, config=CONF, service=SERVICE, binary=b"mars", extra=(),
              passwd=PASSWD, binary_path="usr/bin/mars", binary_mode=0o755,
              binary_uid=0, binary_gid=0, files=()):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as tar:
            for name, data in [("etc/wsl.conf", config), ("etc/passwd", passwd),
                               (DROP, service), (binary_path, binary), *files]:
                if data is not None:
                    item = tarfile.TarInfo(name)
                    item.size = len(data)
                    if name == binary_path:
                        item.mode, item.uid, item.gid = binary_mode, binary_uid, binary_gid
                    tar.addfile(item, io.BytesIO(data))
            for item in extra:
                tar.addfile(item)
        content = raw.getvalue()
        blob = gzip.compress(content)
        self.archive.write_bytes(blob)
        self.record = dict(META, archive_bytes=len(blob), uncompressed_bytes=len(content),
                           archive_sha256=hashlib.sha256(blob).hexdigest(),
                           wsl_conf_sha256=hashlib.sha256(config or b"").hexdigest())
        self.receipt.write_text(json.dumps(self.record))

    def verify(self):
        return verifier.verify(self.archive, self.receipt)

    def cli(self, ok):
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), "--archive", str(self.archive),
                                 "--receipt", str(self.receipt), "--json"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0 if ok else 1, result.stderr)
        self.assertIs(json.loads(result.stdout)["ok"], ok)

    def test_cli(self):
        self.build()
        self.cli(True)
        self.archive.write_bytes(b"bad")
        self.cli(False)

    def test_valid_masks(self):
        self.build(config=CONF.replace(b"umask=077", b"fmask=077,dmask=077"))
        self.assertEqual(self.verify(), self.record["archive_sha256"])

    def test_multiline_configuration(self):
        for original, folded in [(b"metadata,umask", b"metadata,\n    umask"),
                                 (b"systemd=true", b"systemd=true\ncommand=a\n  b"),
                                 (b"default=mars", b"default=mars\nextra=a\n  b")]:
            with self.subTest(original=original):
                self.build(config=CONF.replace(original, folded))
                with self.assertRaisesRegex(ValueError, "multiline"):
                    self.verify()

    def test_configuration(self):
        for old, new in [(b"systemd=true", b"systemd=false"), (b"mars", b"root"),
                         (b"mars", b"0"), (b"default=mars", b""), (b"enabled=true", b""),
                         (b"enabled=true", b"enabled=false"), (b"metadata", b"nometadata"),
                         (b"umask=077", b"umask=022"), (b"umask", b"fmask"),
                         (b"umask", b"dmask"), (b"umask", b"fmask=022,dmask"),
                         (b"umask", b"umask=000,umask")]:
            with self.subTest(old=old, new=new), self.assertRaises((ValueError, KeyError)):
                self.build(config=CONF.replace(old, new))
                self.verify()

    def test_default_account(self):
        self.build(config=CONF.replace(b"default=mars", b"default=guest"),
                   passwd=PASSWD.replace(b"mars:!:1000", b"guest:!:1200"))
        self.verify()
        for passwd in [None, b"", PASSWD.replace(b"mars:", b"other:"),
                       PASSWD + b"mars:!:0:0:alias:/root:/bin/bash\n",
                       PASSWD.replace(b"1000:", b"0:", 1),
                       PASSWD.replace(b"1000:", b"000:", 1),
                       PASSWD.replace(b"1000:", b"4294967296:", 1),
                       PASSWD.replace(b"1000:MARS", b"invalid:MARS"),
                       PASSWD.replace(b"1000:", b"invalid:", 1)]:
            with self.subTest(passwd=passwd), self.assertRaisesRegex(ValueError, "passwd|account"):
                self.build(passwd=passwd)
                self.verify()
        self.build(config=CONF.replace(b"default=mars", b"default=alias"),
                   passwd=PASSWD + b"alias:!:0:0:alias:/root:/bin/bash\n")
        self.cli(False)

    def test_required_files(self):
        for kwargs in [dict(config=None), dict(service=None), dict(binary=None),
                       dict(binary=b""), dict(service=b"[Service]\nDelegate=no\n")]:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.build(**kwargs)
                self.verify()

    def test_delegation_syntax(self):
        for service in [b"[Service]\nDelegate=no\n  cpu memory pids\n",
                        b"[Service]\nDelegate=cpu \\\n  memory pids\n",
                        b"[Service]\nDelegate=yes\n  Delegate=no\n",
                        b"[Service]\nDelegate=yes\nTasksMax=1024\rDelegate=no\n",
                        b"[Service]\nDelegate=cpu memory\n",
                        b"[Unit]\nDelegate=yes\n", b"[Service]\nTasksMax=1024\n"]:
            with self.subTest(service=service), self.assertRaises(ValueError):
                self.build(service=service)
                self.verify()
        self.build(service=b"[Service]\r\n  Delegate = yes\r\n")
        self.verify()

    def test_delegation_dropins(self):
        disabled = b"[Service]\nDelegate=no\n"
        unrelated = b"[Service]\nTasksMax=1024\n"
        early = DROP.replace("delegate.conf", "10-early.conf")
        late = DROP.replace("delegate.conf", "zz-late.conf")
        self.build(files=[(early, disabled), (late, unrelated)])
        self.verify()
        self.build(service=b"[Service]\nDelegate=cpu memory\n",
                   files=[(late, b"[Service]\nDelegate=pids\n")])
        self.verify()
        self.build(files=[(late.replace("user@", "user@1001"), disabled)])
        self.verify()
        for path, data in [(late, disabled), (late, b"[Service]\nDelegate=\n"),
                           (late.replace("user@.", ""), disabled),
                           (DROP.replace("user@", "user@1000"), unrelated)]:
            with self.subTest(path=path, data=data), self.assertRaises(ValueError):
                self.build(files=[(path, data)])
                self.verify()

    def test_dropin_search_paths(self):
        disabled = b"[Service]\nDelegate=no\n"
        for root in ("run", "usr/lib", "lib"):
            with self.subTest(root=root):
                path = DROP.replace("etc/", root + "/")
                self.build(files=[(path, disabled)])
                self.verify()
                self.build(files=[(path.replace("delegate", "10-early"), disabled)])
                self.verify()
                self.build(files=[(path.replace("delegate", "zz-late"), disabled)])
                with self.assertRaisesRegex(ValueError, "disabled"):
                    self.verify()

    def test_dropin_directory_alias(self):
        self.build(files=[("vendor/zz-late.conf", b"[Service]\nDelegate=no\n")],
                   extra=[self.link("run/systemd/system/user@.service.d", "../../../vendor")])
        with self.assertRaisesRegex(ValueError, "disabled"):
            self.verify()

    def test_dropin_alias_intermediate_directory(self):
        alias = self.link("run/systemd/system/user@.service.d", "../../../missing/../vendor")
        files = [("vendor/zz-late.conf", SERVICE),
                 ("usr/lib/systemd/system/user@.service.d/zz-late.conf", b"[Service]\nDelegate=no\n")]
        for extra in ([], [tarfile.TarInfo("missing")]):
            with self.subTest(extra=extra):
                self.build(files=files, extra=[alias, *extra])
                with self.assertRaisesRegex(ValueError, "disabled"):
                    self.verify()

        # An explicit or implicit directory makes the higher-priority alias usable.
        directory = tarfile.TarInfo("missing")
        directory.type, directory.mode = tarfile.DIRTYPE, 0o755
        self.build(files=files, extra=[alias, directory])
        self.verify()
        self.build(files=files + [("missing/child", b"")], extra=[alias])
        self.verify()

    def test_members(self):
        for name in ["/absolute", "../escape", "a/../b", "bad\npath", "bad\x7f", "etc/wsl.conf"]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.build(extra=[tarfile.TarInfo(name)])
                self.verify()
        for kind, mode in [(tarfile.CHRTYPE, 0), (tarfile.BLKTYPE, 0), (tarfile.FIFOTYPE, 0),
                           (tarfile.REGTYPE, 0o4755), (tarfile.REGTYPE, 0o2755)]:
            item = tarfile.TarInfo("bad")
            item.type, item.mode = kind, mode
            with self.subTest(kind=kind, mode=mode), self.assertRaises(ValueError):
                self.build(extra=[item])
                self.verify()

    @staticmethod
    def link(name, target):
        item = tarfile.TarInfo(name)
        item.type, item.linkname = tarfile.SYMTYPE, target
        return item

    def test_links(self):
        self.build(extra=[self.link("bin/mars", "../usr/bin/mars")])
        self.verify()
        for links in [[self.link("a/b", "../../escape")], [self.link("a", "/absolute")],
                      [self.link("a", "bad\tpath")], [self.link("a", "a")],
                      [self.link("etc", "elsewhere")],
                      [self.link("a/b", ".."), self.link("c", "a/b/../escape")]]:
            with self.subTest(links=links), self.assertRaises(ValueError):
                self.build(extra=links)
                self.verify()

    def test_executable_path(self):
        # The archive need not list directories that contain members.
        empty = tarfile.TarInfo("usr/bin/empty")
        empty.type = tarfile.DIRTYPE
        empty.mode = 0o755
        for target in ["./real", "../bin/real", "empty/../real", "alias/real"]:
            with self.subTest(target=target):
                self.build(binary_path="usr/bin/real", extra=[
                    empty, self.link("usr/bin/alias", "."), self.link("usr/bin/mars", target)])
                self.verify()
        for target in ["real/", "real/.", "real/../real", "missing/../real", "missing"]:
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.build(binary_path="usr/bin/real", extra=[
                    self.link("usr/bin/mars", "alias"), self.link("usr/bin/alias", target)])
                self.verify()

    def test_executable_permissions(self):
        for mode, uid, gid in [(0o700, 0, 0), (0o750, 0, 0), (0o011, 1000, 1000),
                               (0o701, 0, 1000), (0o644, 0, 0)]:
            with self.subTest(mode=mode, uid=uid, gid=gid), self.assertRaisesRegex(
                    ValueError, "executable"):
                self.build(binary_mode=mode, binary_uid=uid, binary_gid=gid)
                self.verify()
        for mode, uid, gid in [(0o700, 1000, 0), (0o750, 0, 1000), (0o701, 0, 0)]:
            with self.subTest(mode=mode, uid=uid, gid=gid):
                self.build(binary_mode=mode, binary_uid=uid, binary_gid=gid)
                self.verify()
        self.build(config=CONF.replace(b"default=mars", b"default=guest"),
                   passwd=PASSWD.replace(b"mars:!:1000", b"guest:!:1200"),
                   binary_mode=0o700, binary_uid=1200)
        self.verify()

    def test_linked_executable_permissions(self):
        link = self.link("usr/bin/mars", "../../nix/store/pkg/bin/mars")
        group = b"tools:x:42:other,mars\n"
        for mode, groups in [(0o700, group), (0o701, group), (0o750, b"#" + group)]:
            with self.subTest(mode=mode, groups=groups), self.assertRaisesRegex(
                    ValueError, "executable"):
                self.build(binary_path="nix/store/pkg/bin/mars", binary_mode=mode,
                           binary_gid=42, files=[("etc/group", groups)], extra=[link])
                self.verify()
        self.build(binary_path="nix/store/pkg/bin/mars", binary_mode=0o750,
                   binary_gid=42, files=[("etc/group", group)], extra=[link])
        self.verify()

    def test_directory_permissions(self):
        for path in [".", "usr", "usr/bin", "nix/store", "nix/store/private"]:
            directory = tarfile.TarInfo(path)
            directory.type, directory.mode = tarfile.DIRTYPE, 0o700
            target = "private/../real" if path == "nix/store/private" else "real"
            link = self.link("usr/bin/mars", "../../nix/store/" + target)
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "directory"):
                self.build(binary_path="nix/store/real", extra=[directory, link])
                self.verify()
            with self.subTest(searchable=path):
                directory.mode, directory.gid = 0o710, 1000
                self.build(binary_path="nix/store/real", extra=[directory, link])
                self.verify()

    def test_input_links(self):
        self.build()
        for path in (self.archive, self.receipt):
            target = path.rename(path.with_suffix(".real"))
            try:
                path.symlink_to(target)
            except OSError as exc:
                self.skipTest(str(exc))
            with self.assertRaises(ValueError):
                self.verify()
            path.unlink()
            target.rename(path)

    def test_receipt(self):
        self.build()
        for key, value in [("archive_sha256", "0" * 64), ("wsl_conf_sha256", "0" * 64),
                           ("schema_version", True), ("licenses", []), ("archive_bytes", 1),
                           ("uncompressed_bytes", 1), ("archive_bytes", 5368709120),
                           ("uncompressed_bytes", 5368709120)]:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.receipt.write_text(json.dumps({**self.record, key: value}))
                self.verify()

    def test_actual_size_limits(self):
        self.build()
        self.assertEqual(verifier.LIMIT, 5368709120)
        with self.assertRaises(ValueError):
            verifier.regular(self.archive, self.archive.stat().st_size)
        size = self.record["uncompressed_bytes"]
        self.receipt.write_text(json.dumps({**self.record, "uncompressed_bytes": size - 1}))
        with patch.object(verifier, "LIMIT", size), self.assertRaisesRegex(ValueError, "too large"):
            self.verify()

    def test_builder_archive(self):
        # Exercise the exact archive writer on a miniature store closure without Nix.
        image = (ROOT / "packaging/wsl-rootfs/image.nix").read_text()
        writer = textwrap.dedent(image.split("<<'PY'\n")[1].split("\n  PY\n")[0])
        metadata = self.directory / "metadata.json"
        metadata.write_text(json.dumps(META))
        root = self.directory / "root"
        for path, data in [("etc/wsl.conf", CONF), ("etc/passwd", PASSWD),
                           (DROP, SERVICE), ("nix/store/pkg/bin/mars", b"x")]:
            file = root / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(data)
        file.chmod(0o755)
        (root / "usr/bin").mkdir(parents=True)
        (root / "home/mars").mkdir(parents=True)
        # Mirror the derivation's creation modes regardless of the test runner's umask.
        for path in root.rglob("*"):
            if path.is_dir():
                path.chmod(0o700 if path == root / "home/mars" else 0o755)
        try:
            (root / "usr/bin/mars").symlink_to("/nix/store/pkg/bin/mars")
        except OSError as exc:
            self.skipTest(str(exc))
        for _ in range(2):
            subprocess.run([sys.executable, "-B", "-c", writer, str(self.archive),
                            str(self.receipt), str(metadata)], cwd=self.directory, check=True)
            self.verify()
            if _ == 0:
                first = self.receipt.read_bytes()
        self.assertEqual(first, self.receipt.read_bytes())
        with tarfile.open(self.archive) as tar:
            self.assertEqual(tar.getmember("home/mars").uid, 1000)


if __name__ == "__main__":
    unittest.main()
