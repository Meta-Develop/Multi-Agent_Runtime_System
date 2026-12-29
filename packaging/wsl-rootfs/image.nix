{
  pkgs,
  lib,
  marsPackage,
  marsSourceIdentity,
}:

assert lib.assertMsg pkgs.stdenv.hostPlatform.isLinux "WSL rootfs requires Linux";

let
  packages = [
    marsPackage
    pkgs.systemd
    pkgs.pam
    pkgs.dbus
    pkgs.git
    pkgs.ripgrep
    pkgs.bubblewrap
    pkgs.python3
    pkgs.coreutils
    pkgs.bashInteractive
    pkgs.util-linux
    pkgs.procps
    pkgs.shadow
    pkgs.cacert
  ];
  closure = pkgs.closureInfo { rootPaths = packages ++ map lib.getBin packages; };
  licenseRecord = pkg: {
    inherit (pkg) name;
    licenses = map
      (lic: if builtins.isAttrs lic then lic.spdxId or lic.shortName or "unknown" else lic)
      (lib.toList (pkg.meta.license or "unknown"));
  };
  metadata = pkgs.writeText "wsl-metadata.json" (builtins.toJSON {
    schema_version = 1;
    package_version = marsPackage.version;
    source_revision = marsSourceIdentity.revision;
    source_state = marsSourceIdentity.state;
    arch = pkgs.stdenv.hostPlatform.parsed.cpu.name;
    default_user = "mars";
    default_uid = 1000;
    default_gid = 1000;
    licenses = map licenseRecord packages;
  });
in
pkgs.runCommand "mars-wsl-rootfs-${marsPackage.version}" {
  nativeBuildInputs = [ pkgs.python3 pkgs.coreutils ];
  passthru = { inherit closure marsPackage; };
  meta = {
    description = "Managed WSL rootfs archive and receipt for MARS";
    license = lib.licenses.agpl3Plus;
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
    ];
  };
} ''
  set -euo pipefail
  shopt -s nullglob
  # Staged directories become root-owned and must remain searchable by mars.
  umask 022
  mkdir -p "$out" root/{dev,proc,sys,run,tmp,root,home/mars,nix/store,mnt,sbin,usr/bin,usr/share} \
    root/etc/{ssl/certs,systemd/system/user@.service.d,systemd/user,dbus-1,pam.d} \
    root/nix/var/nix/profiles/default/lib/systemd \
    root/var/lib/systemd/linger
  chmod 1777 root/tmp
  chmod 0700 root/{root,home/mars}
  while read -r storePath; do
    cp -a "$storePath" root/nix/store/
  done < ${closure}/store-paths

  for program in ${lib.concatMapStringsSep " " (pkg: "${lib.getBin pkg}/bin/*") packages}; do
    if test -x "$program" && ! test -L "root/usr/bin/$(basename "$program")"; then
      ln -s "$program" root/usr/bin/
    fi
  done
  ln -s usr/bin root/bin
  ln -sf bash root/usr/bin/sh
  test -x ${marsPackage}/bin/mars
  test -L root/usr/bin/mars

  test -x ${pkgs.systemd}/lib/systemd/systemd
  ln -s ${pkgs.systemd}/lib/systemd/systemd root/sbin/init
  test -d ${pkgs.systemd}/lib
  ln -s ${pkgs.systemd}/lib root/usr/lib
  test -f ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt
  ln -s ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt root/etc/ssl/certs/ca-certificates.crt

  test -f ${pkgs.dbus}/share/dbus-1/session.conf
  test -f ${pkgs.dbus}/share/dbus-1/system.conf
  grep -Fq '<user>messagebus</user>' ${pkgs.dbus}/share/dbus-1/system.conf
  ln -s ${pkgs.dbus}/share/dbus-1/session.conf root/etc/dbus-1/
  ln -s ${pkgs.dbus}/share/dbus-1/system.conf root/etc/dbus-1/
  test -d ${pkgs.dbus}/share/dbus-1
  ln -s ${pkgs.dbus}/share/dbus-1 root/usr/share/

  # nixpkgs systemd moves units into $out/example/systemd/{system,user};
  # patched path-lookup.c searches /nix/var/nix/profiles/default/lib/systemd/system
  # for system units and /etc/systemd/user for user-manager units.
  test -d ${pkgs.systemd}/example/systemd/system
  test -d ${pkgs.systemd}/example/systemd/user
  ln -s ${pkgs.systemd}/example/systemd/system root/nix/var/nix/profiles/default/lib/systemd/system
  ln -s ${pkgs.systemd}/example/systemd/user root/nix/var/nix/profiles/default/lib/systemd/user
  for entry in ${pkgs.systemd}/example/systemd/user/*; do
    name="$(basename "$entry")"
    if test -d "$entry" && ! test -L "$entry"; then
      mkdir -p "root/etc/systemd/user/$name"
      for child in "$entry"/*; do
        test -e "$child"
        ln -s "$child" "root/etc/systemd/user/$name/"
      done
    else
      test -e "$entry"
      ln -s "$entry" "root/etc/systemd/user/$name"
    fi
  done

  for manager in system user; do
    units="root/etc/systemd/$manager"
    mkdir -p "$units/sockets.target.wants"
    for unit in ${pkgs.dbus}/etc/systemd/"$manager"/dbus.socket ${pkgs.dbus}/etc/systemd/"$manager"/dbus.service; do
      test -f "$unit"
      ln -sf "$unit" "$units/"
    done
    ln -sf ../dbus.socket "$units/sockets.target.wants/dbus.socket"
  done

  test -f ${pkgs.systemd}/example/systemd/system/multi-user.target
  ln -s ${pkgs.systemd}/example/systemd/system/multi-user.target root/etc/systemd/system/default.target
  for unit in multi-user.target basic.target sockets.target sysinit.target user@.service user-runtime-dir@.service systemd-logind.service; do
    test -f "root/nix/var/nix/profiles/default/lib/systemd/system/$unit"
  done
  for unit in default.target basic.target sockets.target dbus.socket dbus.service sockets.target.wants/dbus.socket; do
    test -f "root/etc/systemd/user/$unit"
  done
  for unit in default.target dbus.socket dbus.service sockets.target.wants/dbus.socket; do
    test -f "root/etc/systemd/system/$unit"
  done

  test -f ${pkgs.pam}/lib/security/pam_permit.so
  test -f ${pkgs.systemd}/lib/security/pam_systemd.so

  touch root/etc/machine-id root/var/lib/systemd/linger/mars
  cat > root/etc/os-release <<'EOF'
  NAME="MARS WSL Rootfs"
  ID=mars-wsl
  PRETTY_NAME="MARS WSL Rootfs (${marsPackage.version})"
  VERSION_ID="${marsPackage.version}"
  EOF
  cat > root/etc/nsswitch.conf <<'EOF'
  passwd: files
  group: files
  hosts: files dns
  EOF
  cat > root/etc/passwd <<'EOF'
  root:!:0:0:root:/root:/bin/bash
  messagebus:!:81:81:Message bus:/:/bin/false
  mars:!:1000:1000:MARS:/home/mars:/bin/bash
  EOF
  cat > root/etc/group <<'EOF'
  root:x:0:
  messagebus:x:81:
  mars:x:1000:
  EOF
  cat > root/etc/pam.d/systemd-user <<'EOF'
  account required ${pkgs.pam}/lib/security/pam_permit.so
  session required ${pkgs.systemd}/lib/security/pam_systemd.so
  EOF
  cat > root/etc/systemd/system/user@.service.d/delegate.conf <<'EOF'
  [Service]
  Delegate=cpu cpuset io memory pids
  EOF
  cat > root/etc/wsl.conf <<'EOF'
  [boot]
  systemd=true
  [user]
  default=mars
  [automount]
  enabled=true
  options="metadata,umask=077"
  EOF
  chmod 0644 root/etc/{passwd,group,os-release,nsswitch.conf,wsl.conf,machine-id} \
    root/etc/pam.d/systemd-user \
    root/etc/systemd/system/user@.service.d/delegate.conf

  # Fail closed if any staged symlink escapes or dangles inside root/.
  python3 - root <<'CHECK_PY'
  import os
  from pathlib import Path
  import sys

  root = Path(sys.argv[1]).resolve()

  def check_link(start):
      rel = start.relative_to(root).as_posix()
      pending = rel.split("/")[::-1]
      stack = []
      hops = 0
      while pending:
          part = pending.pop()
          if part in ("", "."):
              continue
          if part == "..":
              if not stack:
                  raise SystemExit(f"symlink escapes rootfs: {start}")
              stack.pop()
              continue
          stack.append(part)
          cur = root.joinpath(*stack)
          if cur.is_symlink():
              hops += 1
              if hops > 40:
                  raise SystemExit(f"symlink loop: {start}")
              target = os.readlink(cur)
              if target.startswith("/"):
                  stack = []
                  pending.extend(reversed(target.lstrip("/").split("/")))
              else:
                  stack.pop()
                  pending.extend(reversed(target.split("/")))
      final = root.joinpath(*stack)
      if not final.exists():
          raise SystemExit(f"dangling symlink in rootfs: {start} -> {final}")

  for subtree in ("sbin", "bin", "usr", "etc", "nix/var"):
      base = root / subtree
      if base.is_symlink():
          check_link(base)
          continue
      if not base.exists():
          continue
      for path in sorted(base.rglob("*")):
          if path.is_symlink():
              check_link(path)
  CHECK_PY

  archive="$out/rootfs.tar.gz"
  receipt="$out/receipt.json"
  python3 - "$archive" "$receipt" ${metadata} <<'PY'
  import gzip
  import hashlib
  import json
  import os
  from pathlib import Path
  import sys
  import tarfile

  archive, receipt, metadata = map(Path, sys.argv[1:])
  limit = 5368709120

  def normalize(info):
      info.uid = info.gid = 1000 if info.name == "home/mars" else 0
      info.uname = info.gname = ""
      info.mtime = 0
      if info.issym() and info.linkname.startswith("/"):
          info.linkname = os.path.relpath(info.linkname, "/" + os.path.dirname(info.name))
      return info

  # Add files individually to avoid host-dependent hardlink records.
  with archive.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz:
      with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tar:
          for path in sorted(Path("root").rglob("*")):
              tar.inodes.clear()
              tar.add(path, arcname=str(path.relative_to("root")), recursive=False, filter=normalize)
              if gz.tell() >= limit:
                  raise SystemExit("rootfs exceeds size limit")
      size = gz.tell()

  if max(size, archive.stat().st_size) >= limit:
      raise SystemExit("rootfs exceeds size limit")
  digest = hashlib.sha256()
  with archive.open("rb") as source:
      for block in iter(lambda: source.read(1048576), b""):
          digest.update(block)
  record = json.loads(metadata.read_text())
  record.update(archive_bytes=archive.stat().st_size, archive_sha256=digest.hexdigest(),
                uncompressed_bytes=size,
                wsl_conf_sha256=hashlib.sha256(Path("root/etc/wsl.conf").read_bytes()).hexdigest())
  receipt.write_text(json.dumps(record, sort_keys=True) + "\n")
  PY
  python3 ${../../scripts/wsl/verify-wsl-rootfs.py} --archive "$archive" --receipt "$receipt"
''
