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
    licenses = map licenseRecord packages;
  });
in
pkgs.runCommand "mars-wsl-rootfs-${marsPackage.version}" {
  nativeBuildInputs = [ pkgs.python3 pkgs.coreutils ];
  passthru = { inherit closure marsPackage; };
} ''
  set -euo pipefail
  # Staged directories become root-owned and must remain searchable by mars.
  umask 022
  mkdir -p "$out" root/{dev,proc,sys,run,tmp,root,home/mars,nix/store,mnt,sbin,usr/bin,usr/share} \
    root/etc/{ssl/certs,systemd/system/user@.service.d,dbus-1,pam.d} \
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
  ln -s ${pkgs.systemd}/lib/systemd/systemd root/sbin/init
  ln -s ${pkgs.systemd}/lib root/usr/lib
  ln -s ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt root/etc/ssl/certs/ca-certificates.crt
  ln -s ${pkgs.dbus}/share/dbus-1/{session,system}.conf root/etc/dbus-1/
  ln -s ${pkgs.dbus}/share/dbus-1 root/usr/share/
  for manager in system user; do
    units="root/etc/systemd/$manager"
    mkdir -p "$units/sockets.target.wants"
    for unit in ${pkgs.dbus}/lib/systemd/"$manager"/dbus.{socket,service}; do
      test -f "$unit"
      ln -s "$unit" "$units/"
    done
    ln -s ../dbus.socket "$units/sockets.target.wants/"
  done
  ln -s ${pkgs.systemd}/lib/systemd/system/multi-user.target root/etc/systemd/system/default.target
  touch root/etc/machine-id root/var/lib/systemd/linger/mars
  cat > root/etc/passwd <<'EOF'
  root:!:0:0:root:/root:/bin/bash
  dbus:!:81:81:Message bus:/:/bin/false
  mars:!:1000:1000:MARS:/home/mars:/bin/bash
  EOF
  cat > root/etc/group <<'EOF'
  root:x:0:
  dbus:x:81:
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
