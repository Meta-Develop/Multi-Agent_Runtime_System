{
  pkgs,
  lib,
  marsPackage,
  marsSourceIdentity,
  imageSrc,
  flakeLockPath,
  cargoLockPath,
}:

assert lib.assertMsg pkgs.stdenv.hostPlatform.isLinux
  "darwin-vm-image is a Linux guest image derivation (aarch64-linux or x86_64-linux)";

let
  kernelPackages = pkgs.linuxPackages;
  kernel = kernelPackages.kernel;
  kernelTarget = pkgs.stdenv.hostPlatform.linux-kernel.target;
  kernelFileName =
    if pkgs.stdenv.hostPlatform.isAarch64 then "Image" else "vmlinuz";
  nixSystem = pkgs.stdenv.hostPlatform.system;

  # Phase 5v-a guest package set: Linux mars closure + systemd (delegated user
  # manager + cgroup v2), D-Bus, namespaces, Git, ripgrep, and bubblewrap.
  # Guest service wiring, firewall rules, Codex CLI, and gh land in 5v-b..5v-d.
  guestPackages = [
    marsPackage
    pkgs.systemd
    pkgs.dbus
    pkgs.git
    pkgs.ripgrep
    pkgs.bubblewrap
    pkgs.coreutils
    pkgs.bashInteractive
    pkgs.util-linux
    pkgs.iproute2
    pkgs.procps
    pkgs.kmod
    pkgs.shadow
    pkgs.cacert
  ];

  closure = pkgs.closureInfo { rootPaths = guestPackages; };

  licenseRecord = pkg:
    let
      meta = pkg.meta or { };
      rawLicense = meta.license or "unknown";
      formatOne = lic:
        if builtins.isAttrs lic then
          lic.spdxId or lic.shortName or lic.fullName or "unknown"
        else
          toString lic;
      licenses =
        if builtins.isList rawLicense then
          map formatOne rawLicense
        else
          [ (formatOne rawLicense) ];
    in
    {
      name = pkg.name or (pkg.pname or "unknown");
      licenses = licenses;
    };

  licensesJson = pkgs.writeText "mars-darwin-vm-licenses.json" (
    builtins.toJSON {
      schema_version = 1;
      nix_system = nixSystem;
      packages = map licenseRecord (guestPackages ++ [ kernel ]);
    }
  );

  kernelConfigFile =
    if kernel ? configfile then
      kernel.configfile
    else
      pkgs.writeText "kernel-config-missing" "configfile unavailable\n";

  initrdInitScript = pkgs.writeScript "mars-vm-initrd-init" ''
    #!/bin/sh
    set -eu
    mount -t proc proc /proc
    mount -t sysfs sysfs /sys
    mount -t devtmpfs devtmpfs /dev || true

    # Load required virtio and ext4 modules when built as loadable modules.
    if [ -d /lib/modules ]; then
      for mod in virtio virtio_ring virtio_pci virtio_mmio virtio_blk virtio_rng vsock vmw_vsock_virtio_transport_common vmw_vsock_virtio_transport crc16 crc32c_generic mbcache jbd2 ext4; do
        modprobe "$mod" 2>/dev/null || true
      done
    fi

    mkdir -p /newroot
    mount -t ext4 -o ro /dev/vda /newroot
    exec switch_root /newroot /sbin/init
  '';
in
pkgs.runCommand "mars-darwin-vm-image-${nixSystem}-${marsPackage.version}"
  {
    nativeBuildInputs = [
      pkgs.busybox
      pkgs.cpio
      pkgs.e2fsprogs
      pkgs.findutils
      pkgs.gzip
      pkgs.kmod
      pkgs.python3
    ];
    passthru = {
      inherit kernel kernelPackages marsPackage closure;
      inherit nixSystem kernelFileName;
    };
    meta = {
      description = "Immutable Linux micro-VM kernel, initrd, and ext4 rootfs for MARS on macOS";
      license = lib.licenses.agpl3Plus;
      platforms = [
        "aarch64-linux"
        "x86_64-linux"
      ];
    };
  }
  ''
    set -euo pipefail
    mkdir -p "$out/guest"

    # 1. Native architecture kernel image (Image on arm64, vmlinuz on x86_64).
    kernel_src="${kernel}/${kernelTarget}"
    test -f "$kernel_src"
    cp "$kernel_src" "$out/guest/${kernelFileName}"
    chmod 0444 "$out/guest/${kernelFileName}"

    cp "${kernelConfigFile}" "$out/kernel-config.txt"
    chmod 0444 "$out/kernel-config.txt"

    # 2. Minimal initrd with busybox, kmod, and virtio/ext4 modules.
    initrd_dir="$TMPDIR/initrd"
    mkdir -p "$initrd_dir/bin" "$initrd_dir/sbin" "$initrd_dir/proc" "$initrd_dir/sys" "$initrd_dir/dev" "$initrd_dir/newroot" "$initrd_dir/lib/modules"
    cp "${pkgs.busybox}/bin/busybox" "$initrd_dir/bin/busybox"
    chmod 0755 "$initrd_dir/bin/busybox"
    for applet in sh mount mkdir switch_root modprobe depmod true; do
      ln -s busybox "$initrd_dir/bin/$applet"
    done
    cp "${initrdInitScript}" "$initrd_dir/init"
    chmod 0755 "$initrd_dir/init"
    if [ -d "${kernel.modules or kernel}/lib/modules" ]; then
      cp -a "${kernel.modules or kernel}/lib/modules/." "$initrd_dir/lib/modules/"
    fi
    (
      cd "$initrd_dir"
      find . -print0 | LC_ALL=C sort -z | cpio --null -o -H newc --reproducible | gzip -n -9 > "$out/guest/initrd.img"
    )
    chmod 0444 "$out/guest/initrd.img"

    # 3. Immutable ext4 root filesystem (< 5 GiB strictly enforced).
    rootfs_dir="$TMPDIR/rootfs"
    mkdir -p \
      "$rootfs_dir/bin" \
      "$rootfs_dir/sbin" \
      "$rootfs_dir/usr/bin" \
      "$rootfs_dir/etc/systemd" \
      "$rootfs_dir/nix/store" \
      "$rootfs_dir/proc" \
      "$rootfs_dir/sys" \
      "$rootfs_dir/dev" \
      "$rootfs_dir/run" \
      "$rootfs_dir/tmp" \
      "$rootfs_dir/var/tmp"

    chmod 1777 "$rootfs_dir/tmp" "$rootfs_dir/var/tmp"

    while IFS= read -r store_path; do
      cp -a "$store_path" "$rootfs_dir/nix/store/"
    done < "${closure}/store-paths"

    ln -s "${pkgs.bashInteractive}/bin/sh" "$rootfs_dir/bin/sh"
    ln -s "${pkgs.coreutils}/bin/env" "$rootfs_dir/usr/bin/env"
    ln -s "${pkgs.systemd}/lib/systemd/systemd" "$rootfs_dir/sbin/init"
    ln -s "${marsPackage}/bin/mars" "$rootfs_dir/usr/bin/mars"
    ln -s "${pkgs.git}/bin/git" "$rootfs_dir/usr/bin/git"
    ln -s "${pkgs.ripgrep}/bin/rg" "$rootfs_dir/usr/bin/rg"
    ln -s "${pkgs.bubblewrap}/bin/bwrap" "$rootfs_dir/usr/bin/bwrap"

    cat > "$rootfs_dir/etc/os-release" <<'EOF'
    NAME="MARS Embedded Linux Guest"
    ID=mars-vm
    PRETTY_NAME="MARS Embedded Linux Guest (${nixSystem})"
    EOF

    cat > "$rootfs_dir/etc/systemd/system.conf" <<'EOF'
    [Manager]
    DefaultAccounting=yes
    DefaultCPUAccounting=yes
    DefaultMemoryAccounting=yes
    DefaultTasksAccounting=yes
    EOF

    payload_mb="$(du -sm "$rootfs_dir" | awk '{print $1}')"
    image_mb="$(( (payload_mb * 135) / 100 + 64 ))"
    max_mb="$(( 5 * 1024 ))"
    if [ "$image_mb" -ge "$max_mb" ]; then
      echo "error: computed rootfs size ''${image_mb} MiB meets or exceeds 5 GiB ceiling" >&2
      exit 1
    fi

    rootfs_img="$out/guest/rootfs.ext4"
    truncate -s "''${image_mb}M" "$rootfs_img"
    mkfs.ext4 -q -F -d "$rootfs_dir" -L mars-vm-root -m 0 -O ^has_journal "$rootfs_img"
    e2fsck -fn "$rootfs_img"
    chmod 0444 "$rootfs_img"

    # 4. Provenance receipts and strict < 5 GiB verification.
    cp "${closure}/store-paths" "$out/closure-paths.txt"
    chmod 0444 "$out/closure-paths.txt"
    cp "${licensesJson}" "$out/licenses.json"
    chmod 0444 "$out/licenses.json"

    python3 - \
      "$out" \
      "${nixSystem}" \
      "${kernelFileName}" \
      "${marsSourceIdentity.revision}" \
      "${marsSourceIdentity.state}" \
      "${marsPackage}" \
      "${imageSrc}" \
      "${flakeLockPath}" \
      "${cargoLockPath}" \
      "${pkgs.git}/bin/git" \
      "${pkgs.ripgrep}/bin/rg" \
      "${pkgs.bubblewrap}/bin/bwrap" <<'PY'
    import hashlib
    import json
    import pathlib
    import sys

    MAX_ROOTFS_BYTES = 5 * 1024 * 1024 * 1024

    (
        out_s,
        nix_system,
        kernel_name,
        source_revision,
        source_state,
        mars_pkg_s,
        image_src_s,
        flake_lock_s,
        cargo_lock_s,
        git_bin_s,
        rg_bin_s,
        bwrap_bin_s,
    ) = sys.argv[1:]

    out = pathlib.Path(out_s)
    mars_pkg = pathlib.Path(mars_pkg_s)
    image_src = pathlib.Path(image_src_s)

    def digest_and_size(path: pathlib.Path) -> tuple[str, int]:
        h = hashlib.sha256()
        size = 0
        with path.open("rb") as f:
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                size += len(chunk)
        return h.hexdigest(), size

    def tree_digest(root: pathlib.Path) -> str:
        entries = []
        for p in sorted(root.rglob("*"), key=lambda x: x.relative_to(root).as_posix()):
            rel = p.relative_to(root).as_posix()
            if p.is_file() and not p.is_symlink():
                sha, sz = digest_and_size(p)
                entries.append({"path": rel, "sha256": sha, "size": sz})
        raw = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    kernel_sha, kernel_size = digest_and_size(out / "guest" / kernel_name)
    initrd_sha, initrd_size = digest_and_size(out / "guest/initrd.img")
    rootfs_sha, rootfs_size = digest_and_size(out / "guest/rootfs.ext4")
    if rootfs_size >= MAX_ROOTFS_BYTES:
        raise SystemExit(f"error: rootfs.ext4 size {rootfs_size} >= {MAX_ROOTFS_BYTES}")

    mars_sha, mars_size = digest_and_size(mars_pkg / "bin/mars")
    source_manifest_sha, _ = digest_and_size(mars_pkg / "share/mars/source-manifest.json")
    closure_sha, _ = digest_and_size(out / "closure-paths.txt")
    kernel_config_sha, _ = digest_and_size(out / "kernel-config.txt")
    licenses_sha, _ = digest_and_size(out / "licenses.json")
    flake_lock_sha, _ = digest_and_size(pathlib.Path(flake_lock_s))
    cargo_lock_sha, _ = digest_and_size(pathlib.Path(cargo_lock_s))

    inventory = [
        {"relative_path": "usr/bin/mars", "sha256": mars_sha, "size_bytes": mars_size},
    ]
    for rel, bin_path in [
        ("usr/bin/git", pathlib.Path(git_bin_s)),
        ("usr/bin/rg", pathlib.Path(rg_bin_s)),
        ("usr/bin/bwrap", pathlib.Path(bwrap_bin_s)),
    ]:
        sha, sz = digest_and_size(bin_path)
        inventory.append({"relative_path": rel, "sha256": sha, "size_bytes": sz})

    receipt = {
        "schema_version": 1,
        "nix_system": nix_system,
        "source_revision": source_revision,
        "source_state": source_state,
        "flake_lock_sha256": flake_lock_sha,
        "cargo_lock_sha256": cargo_lock_sha,
        "image_fileset_sha256": tree_digest(image_src),
        "kernel": {
            "relative_path": f"guest/{kernel_name}",
            "sha256": kernel_sha,
            "size_bytes": kernel_size,
        },
        "initrd": {
            "relative_path": "guest/initrd.img",
            "sha256": initrd_sha,
            "size_bytes": initrd_size,
        },
        "rootfs": {
            "relative_path": "guest/rootfs.ext4",
            "encoded_sha256": rootfs_sha,
            "encoded_bytes": rootfs_size,
            "expanded_sha256": rootfs_sha,
            "expanded_bytes": rootfs_size,
            "filesystem": "ext4",
            "read_only": True,
        },
        "guest_mars_sha256": mars_sha,
        "guest_source_manifest_sha256": source_manifest_sha,
        "nix_closure_sha256": closure_sha,
        "kernel_config_sha256": kernel_config_sha,
        "executable_inventory": inventory,
        "license_provenance_sha256": licenses_sha,
    }
    receipt_path = out / "image-receipt.json"
    receipt_path.write_text(
        json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    receipt_path.chmod(0o444)
    PY
  ''
