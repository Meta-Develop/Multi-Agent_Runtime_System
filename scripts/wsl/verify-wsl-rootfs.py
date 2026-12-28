#!/usr/bin/env python3
"""Verify a managed WSL rootfs without extracting it."""
import argparse
import configparser
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import zlib

LIMIT = 5368709120
CHUNK = 1024 * 1024
UNIT_PATHS = ("etc/systemd/system", "run/systemd/system",
              "usr/lib/systemd/system", "lib/systemd/system")
CONFIG = "etc/wsl.conf"
PASSWD = "etc/passwd"
GROUP = "etc/group"


def check(condition, message):
    if not condition:
        raise ValueError(message)


def regular(path, limit):
    info = path.lstat()
    check(stat.S_ISREG(info.st_mode), f"expected regular non-symlink input: {path}")
    check(info.st_size < limit, f"input too large: {path}")
    stream = path.open("rb")
    if not os.path.samestat(info, os.fstat(stream.fileno())):
        stream.close()
        raise ValueError("input changed during open")
    return stream


def parse_ini(data):
    cfg = configparser.ConfigParser(interpolation=None, delimiters=("=",))
    cfg.optionxform = str
    cfg.read_string(data.decode("utf-8"))
    check(not cfg.defaults(), "unexpected DEFAULT options")
    for section in ("boot", "user", "automount"):
        check(all("\n" not in value and "\r" not in value for value in cfg[section].values()),
              "multiline WSL configuration value")
    return cfg


def account_id(value):
    check(re.fullmatch(r"[0-9]{1,10}", value) and int(value) < 2**32 - 1,
          "invalid default account ID")
    return int(value)


def verify_account(user, passwd, group):
    check(passwd and b"\0" not in passwd, "missing or invalid etc/passwd")
    accounts = [line.split(":") for line in passwd.decode("utf-8").split("\n")
                if line.lstrip().startswith(user + ":")]
    check(len(accounts) == 1, "missing or ambiguous default account")
    fields = accounts[0]
    check(len(fields) == 7 and fields[0] == user, "invalid default account")
    uid, gid = map(account_id, fields[2:4])
    check(uid != 0, "default account has UID 0")
    groups = {gid}
    check(b"\0" not in group, "invalid etc/group")
    for line in group.decode("utf-8").split("\n"):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        fields = line.split(":")
        check(len(fields) == 4 and fields[0], "invalid etc/group")
        if user in fields[3].split(","):
            groups.add(account_id(fields[2]))
    return uid, groups


def verify_config(data, passwd, group):
    cfg = parse_ini(data)
    check(cfg["boot"]["systemd"] == "true", "systemd required")
    user = cfg["user"]["default"]
    check(re.fullmatch(r"[a-z_][a-z0-9_-]*", user) and user != "root",
          "non-root default user required")
    mount = cfg["automount"]
    check(mount["enabled"] == "true", "automount required")
    options = mount["options"]
    if options.startswith('"') and options.endswith('"'):
        options = options[1:-1]
    flags = {}
    for option in options.split(","):
        key, _, value = option.strip().partition("=")
        check(key and key not in flags, "invalid or duplicate automount option")
        flags[key] = value
    check(flags.get("metadata") == "" and "nometadata" not in flags, "metadata required")
    masks = {key for key in ("umask", "fmask", "dmask") if key in flags}
    check(("umask" in masks or masks == {"fmask", "dmask"})
          and all(flags[key] == "077" for key in masks), "unsafe automount masks")
    return verify_account(user, passwd, group)


def delegate_values(data):
    # Indentation never continues a systemd assignment. The managed format
    # only supports single physical lines, so reject explicit continuations.
    section = None
    check(b"\0" not in data, "invalid systemd drop-in")
    for raw in data.decode("utf-8").replace("\r\n", "\n").split("\n"):
        check("\r" not in raw, "invalid systemd line ending")
        line = raw.strip(" \t")
        if not line or line.startswith(("#", ";")):
            continue
        check(not line.endswith("\\"), "unsupported systemd continuation")
        if line.startswith("[") and line.endswith("]"):
            section = line
            continue
        key, sep, value = line.partition("=")
        check(sep and section, "invalid systemd assignment")
        if section == "[Service]" and key.rstrip(" \t") == "Delegate":
            yield value.lstrip(" \t")


def verify_delegation(entries, links, parents, uid, stream):
    # Resolve directories after the full scan, since aliases can follow their targets.
    archive_dirs = parents.union(name for name, item in entries.items() if item.isdir())
    directories = {}
    for units in ((f"user@{uid}.service", "user@.service"), ("service",)):
        for root in UNIT_PATHS:
            for unit in units:
                directory = resolve(f"{root}/{unit}.d", links, archive_dirs)
                # An unreachable alias cannot shadow files in a lower-priority path.
                if directory is not None:
                    directories.setdefault(directory, (unit, {}))

    for path, item in entries.items():
        directory, _, name = path.rpartition("/")
        if directory not in directories or name.startswith(".") or not name.endswith(".conf"):
            continue
        _, candidates = directories[directory]
        candidates[name] = item

    selected = {}
    for unit, candidates in directories.values():
        for name, item in candidates.items():
            selected.setdefault(name, (unit, item))

    # Read only winning files in archive order to avoid repeated gzip rewinds.
    files = {}
    for name, (unit, item) in sorted(selected.items(), key=lambda pair: pair[1][1].offset_data):
        check(item.isfile() and item.size <= 65536, "invalid configuration file")
        stream.seek(item.offset_data)
        files[name] = (unit, stream.read(item.size))
    required = {"cpu", "memory", "pids"}
    controllers = set()
    user_setting = False
    for name in sorted(files):
        unit, data = files[name]
        for value in delegate_values(data):
            if value.lower() in ("", "no", "false", "off", "0"):
                controllers.clear()
                user_setting = False
                continue
            if value.lower() in ("yes", "true", "on", "1"):
                controllers.update(required)
            else:
                names = set(re.split(r"[ \t]+", value))
                check(names <= {"cpu", "cpuset", "io", "memory", "pids"},
                      "unsupported delegation controllers")
                controllers.update(names)
            if unit != "service":
                user_setting = True
    check(user_setting and required <= controllers, "missing or disabled user delegation")


def parts(name):
    check(name and not name.startswith("/") and "\\" not in name
          and not re.search(r"[\x00-\x1f\x7f-\x9f]", name), "unsafe tar path")
    return name.split("/")


def resolve(name, links, directories=None):
    # Expand intermediate links before handling '..' in the outer target.
    pending = name.split("/")[::-1]
    stack = []
    hops = 0
    while pending:
        part = pending.pop()
        if part in ("", "."):
            continue
        if part == "..":
            check(stack, "escaping symlink")
            stack.pop()
            continue
        stack.append(part)
        current = "/".join(stack)
        target = links.get(current)
        if target is not None:
            hops += 1
            check(hops <= 40, "cyclic or excessive symlink chain")
            stack.pop()
            pending.extend(reversed(target))
        elif pending and directories is not None and current not in directories:
            # Even a trailing slash, "." or ".." requires a real directory.
            return None
    return "/".join(stack)


def verify_binary(entries, links, parents, uid, groups):
    def executable(item):
        # POSIX selects one permission class, even when another grants more access.
        if item.uid == uid:
            return item.mode & stat.S_IXUSR
        if item.gid in groups:
            return item.mode & stat.S_IXGRP
        return item.mode & stat.S_IXOTH

    # Omitted parent directories are implicit. Check explicit directories
    # during traversal, including those left via '..' in a symlink target.
    directories = parents.difference(entries)
    directories.update(name for name, item in entries.items() if item.isdir() and executable(item))
    check("" not in entries or "" in directories, "inaccessible root directory")
    path = resolve("usr/bin/mars", links, directories)
    check(path is not None, "missing or inaccessible intermediate directory")
    binary = entries.get(path)
    check(binary and binary.isfile() and binary.size and executable(binary),
          "missing or inaccessible executable usr/bin/mars")


class BoundedReader:
    """Count the full inflated tar stream, including headers and padding."""
    def __init__(self, stream):
        self.stream = stream
        self.size = 0

    def read(self, size):
        data = self.stream.read(min(size, CHUNK, LIMIT - self.size))
        self.size += len(data)
        check(self.size < LIMIT, "uncompressed archive too large")
        return data


def inspect_archive(stream):
    entries = {}
    parents = set()
    links = {}
    configs = {}
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for item in archive:
            path = [part for part in parts(item.name) if part not in ("", ".")]
            check(".." not in path and (path or item.isdir()), "unsafe tar member")
            name = "/".join(path)
            check(name not in entries, "duplicate tar member")
            check(not item.mode & 0o6000, "setuid/setgid forbidden")
            check(item.isdir() or item.issym() or item.isfile(), "unsupported member type")
            check(0 <= item.size < LIMIT and item.sparse is None, "invalid member size")
            parents.update("/".join(path[:i]) for i in range(1, len(path)))
            entries[name] = item
            if item.issym():
                links[name] = parts(item.linkname)
            if name in (CONFIG, PASSWD, GROUP):
                check(item.isfile() and item.size <= 65536, "invalid configuration file")
                configs[name] = archive.extractfile(item).read()
        # Consume the remainder to verify gzip CRC and reject hidden members.
        while True:
            block = archive.fileobj.read(CHUNK)
            if not block:
                break
            check(not block.strip(b"\0"), "unexpected data after tar end")
    check(all(entries[p].isdir() for p in parents & entries.keys()), "non-directory parent")
    for link in links:
        resolve(link, links)
    config = configs.get(CONFIG)
    check(config, "missing wsl.conf")
    uid, groups = verify_config(config, configs.get(PASSWD), configs.get(GROUP, b""))
    verify_binary(entries, links, parents, uid, groups)
    verify_delegation(entries, links, parents, uid, stream.stream)
    return hashlib.sha256(config).hexdigest()


def verify(archive, receipt):
    with regular(receipt, CHUNK) as source:
        record = json.load(source)
    check(isinstance(record, dict) and type(record.get("schema_version")) is int
          and record["schema_version"] == 1, "invalid receipt schema")
    for field in ("package_version", "source_revision", "source_state", "arch"):
        check(isinstance(record.get(field), str) and record[field], f"invalid {field}")
    check(isinstance(record.get("licenses"), list) and record["licenses"], "invalid licenses")
    for field in ("archive_bytes", "uncompressed_bytes"):
        check(type(record.get(field)) is int and 0 < record[field] < LIMIT, f"invalid {field}")
    with regular(archive, LIMIT) as source:
        digest = hashlib.sha256()
        for chunk in iter(lambda: source.read(CHUNK), b""):
            digest.update(chunk)
        check(source.tell() == record["archive_bytes"], "archive size mismatch")
        check(digest.hexdigest() == record.get("archive_sha256"), "archive SHA-256 mismatch")
        source.seek(0)
        with gzip.GzipFile(fileobj=source) as inflated:
            stream = BoundedReader(inflated)
            config_hash = inspect_archive(stream)
            check(stream.size == record["uncompressed_bytes"], "uncompressed size mismatch")
            check(config_hash == record.get("wsl_conf_sha256"), "wsl.conf SHA-256 mismatch")
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        result = {"ok": True, "archive_sha256": verify(args.archive, args.receipt)}
    except (OSError, ValueError, KeyError, EOFError, tarfile.TarError, zlib.error,
            configparser.Error, RecursionError) as exc:
        result = {"ok": False, "error": str(exc)}
    print(json.dumps(result) if args.json else result.get("error", "WSL rootfs verified"))
    return int(not result["ok"])


if __name__ == "__main__":
    raise SystemExit(main())
