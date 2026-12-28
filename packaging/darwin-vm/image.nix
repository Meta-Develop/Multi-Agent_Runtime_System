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

  # Require an actual kernel configfile; never accept a placeholder.
  kernelConfigFile =
    assert lib.assertMsg (kernel ? configfile)
      "darwin-vm-image requires kernel.configfile to verify guest kernel features";
    kernel.configfile;

  # Static BusyBox for early initrd userspace (verified static ELF at build time),
  # paired with kmod + its complete Nix store closure for compressed .ko loading.
  initrdBusybox = pkgs.pkgsStatic.busybox;
  initrdKmodClosure = pkgs.closureInfo { rootPaths = [ pkgs.kmod ]; };

  # Phase 5v-a..5v-d guest package set: Linux mars closure + systemd (delegated
  # user manager + cgroup v2), D-Bus, nftables firewall, namespaces, Git,
  # ripgrep, and bubblewrap.
  guestPackages = [
    marsPackage
    pkgs.systemd
    pkgs.dbus
    pkgs.nftables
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
      packages = map licenseRecord (guestPackages ++ [ kernel initrdBusybox ]);
    }
  );

  initrdInitScript = pkgs.writeScript "mars-vm-initrd-init" ''
    #!/bin/sh
    set -eu
    export PATH=/sbin:/bin

    mount -t proc proc /proc
    mount -t sysfs sysfs /sys
    if [ ! -c /dev/null ]; then
      mount -t devtmpfs devtmpfs /dev
    fi
    if [ ! -c /dev/null ]; then
      echo "mars-vm-initrd: /dev/null unavailable after mounting devtmpfs" >&2
      exit 1
    fi

    # Load every required virtio/ext4 module built as =m; fail loudly on error.
    if [ -s /etc/required-modules ]; then
      while IFS= read -r mod; do
        [ -n "$mod" ] || continue
        if ! /sbin/modprobe "$mod"; then
          echo "mars-vm-initrd: failed to load required kernel module: $mod" >&2
          exit 1
        fi
      done < /etc/required-modules
    fi

    attempts=0
    while [ ! -b /dev/vda ]; do
      attempts=$((attempts + 1))
      if [ "$attempts" -ge 50 ]; then
        echo "mars-vm-initrd: root block device /dev/vda did not appear" >&2
        exit 1
      fi
      /bin/sleep 0.1 2>/dev/null || /bin/sleep 1
    done

    mkdir -p /newroot
    mount -t ext4 -o ro /dev/vda /newroot
    if [ -L /newroot/sbin/init ]; then
      init_target="$(/bin/readlink /newroot/sbin/init)"
      case "$init_target" in
        /*)
          if [ ! -x "/newroot''${init_target}" ]; then
            echo "mars-vm-initrd: /newroot/sbin/init target '/newroot''${init_target}' is missing or not executable" >&2
            exit 1
          fi
          ;;
        *)
          if [ ! -x "/newroot/sbin/''${init_target}" ]; then
            echo "mars-vm-initrd: /newroot/sbin/init relative target '/newroot/sbin/''${init_target}' is missing or not executable" >&2
            exit 1
          fi
          ;;
      esac
    elif [ ! -x /newroot/sbin/init ]; then
      echo "mars-vm-initrd: /newroot/sbin/init is missing or not executable" >&2
      exit 1
    fi
    exec /bin/switch_root /newroot /sbin/init
  '';
in
pkgs.runCommand "mars-darwin-vm-image-${nixSystem}-${marsPackage.version}"
  {
    # Deliberately exclude busybox from nativeBuildInputs so BusyBox applets
    # can never shadow GNU cpio, findutils, coreutils, or gzip.
    nativeBuildInputs = [
      pkgs.coreutils
      pkgs.cpio
      pkgs.e2fsprogs
      pkgs.findutils
      pkgs.gzip
      pkgs.python3
    ];
    passthru = {
      inherit kernel kernelPackages marsPackage closure initrdBusybox;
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

    # 0. Reject dirty or unknown source identities before producing any artifacts.
    if [ "${marsSourceIdentity.state}" != "clean" ]; then
      echo "error: darwin-vm-image requires marsSourceIdentity.state=clean (got '${marsSourceIdentity.state}')" >&2
      exit 1
    fi
    case "${marsSourceIdentity.revision}" in
      [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f])
        ;;
      *)
        echo "error: darwin-vm-image requires a 40-hex clean Git revision (got '${marsSourceIdentity.revision}')" >&2
        exit 1
        ;;
    esac

    ${pkgs.coreutils}/bin/mkdir -p "$out/guest"

    # 1. Native architecture kernel image (Image on arm64, vmlinuz on x86_64)
    #    and real kernel configuration (verified below).
    kernel_src="${kernel}/${kernelTarget}"
    test -f "$kernel_src"
    test -f "${kernelConfigFile}"
    ${pkgs.coreutils}/bin/cp "$kernel_src" "$out/guest/${kernelFileName}"
    ${pkgs.coreutils}/bin/chmod 0444 "$out/guest/${kernelFileName}"
    ${pkgs.coreutils}/bin/cp "${kernelConfigFile}" "$out/kernel-config.txt"
    ${pkgs.coreutils}/bin/chmod 0444 "$out/kernel-config.txt"

    # 2. Initrd with verified static BusyBox, complete kmod closure, and
    #    verified virtio/ext4 kernel modules.
    initrd_dir="$TMPDIR/initrd"
    ${pkgs.coreutils}/bin/mkdir -p \
      "$initrd_dir/bin" \
      "$initrd_dir/sbin" \
      "$initrd_dir/etc" \
      "$initrd_dir/nix/store" \
      "$initrd_dir/proc" \
      "$initrd_dir/sys" \
      "$initrd_dir/dev" \
      "$initrd_dir/newroot" \
      "$initrd_dir/lib/modules"

    ${pkgs.coreutils}/bin/cp "${initrdBusybox}/bin/busybox" "$initrd_dir/bin/busybox"
    ${pkgs.coreutils}/bin/chmod 0755 "$initrd_dir/bin/busybox"
    for applet in sh mount mkdir switch_root readlink test sleep echo true; do
      ${pkgs.coreutils}/bin/ln -s busybox "$initrd_dir/bin/$applet"
    done

    while IFS= read -r store_path; do
      ${pkgs.coreutils}/bin/cp -a "$store_path" "$initrd_dir/nix/store/"
    done < "${initrdKmodClosure}/store-paths"
    ${pkgs.coreutils}/bin/ln -s "${pkgs.kmod}/bin/modprobe" "$initrd_dir/sbin/modprobe"
    ${pkgs.coreutils}/bin/ln -s "${pkgs.kmod}/bin/depmod" "$initrd_dir/sbin/depmod"

    ${pkgs.coreutils}/bin/cp "${initrdInitScript}" "$initrd_dir/init"
    ${pkgs.coreutils}/bin/chmod 0755 "$initrd_dir/init"
    if [ -d "${kernel.modules or kernel}/lib/modules" ]; then
      ${pkgs.coreutils}/bin/cp -a "${kernel.modules or kernel}/lib/modules/." "$initrd_dir/lib/modules/"
    fi

    # Validate kernel config requirements, required module availability,
    # static ELF invariants for BusyBox, and complete closure for kmod.
    ${pkgs.python3}/bin/python3 - \
      "$out/kernel-config.txt" \
      "$initrd_dir" \
      "${pkgs.kmod}/bin/modprobe" <<'PY'
    import pathlib
    import struct
    import sys

    config_path = pathlib.Path(sys.argv[1])
    initrd_dir = pathlib.Path(sys.argv[2])
    modprobe_path = pathlib.Path(sys.argv[3])

    cfg: dict[str, str] = {}
    for line in config_path.read_text(encoding="utf-8", errors="strict").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        cfg[k.strip()] = v.strip()

    if len(cfg) < 100:
        raise SystemExit(
            f"error: kernel-config.txt contains only {len(cfg)} entries; refusing incomplete config"
        )

    required_builtin = [
        "CONFIG_CGROUPS",
        "CONFIG_MEMCG",
        "CONFIG_CGROUP_PIDS",
        "CONFIG_FAIR_GROUP_SCHED",
        "CONFIG_CFS_BANDWIDTH",
        "CONFIG_NAMESPACES",
        "CONFIG_USER_NS",
        "CONFIG_PID_NS",
        "CONFIG_NET_NS",
        "CONFIG_IPC_NS",
        "CONFIG_UTS_NS",
        "CONFIG_DEVTMPFS",
        "CONFIG_TMPFS",
    ]
    missing_builtin = [opt for opt in required_builtin if cfg.get(opt) != "y"]
    if missing_builtin:
        raise SystemExit(
            f"error: kernel-config.txt missing required built-in options (=y): {', '.join(missing_builtin)}"
        )

    # Virtio transport must support PCI or MMIO; core virtio/ext4/vsock/rng must be =y or =m.
    if cfg.get("CONFIG_VIRTIO") not in ("y", "m"):
        raise SystemExit("error: kernel-config.txt missing CONFIG_VIRTIO=y|m")
    if cfg.get("CONFIG_VIRTIO_PCI") not in ("y", "m") and cfg.get("CONFIG_VIRTIO_MMIO") not in ("y", "m"):
        raise SystemExit("error: kernel-config.txt requires CONFIG_VIRTIO_PCI or CONFIG_VIRTIO_MMIO")

    driver_specs = [
        ("CONFIG_VIRTIO_PCI", "virtio_pci", False),
        ("CONFIG_VIRTIO_MMIO", "virtio_mmio", False),
        ("CONFIG_VIRTIO_BLK", "virtio_blk", True),
        ("CONFIG_VSOCKETS", "vsock", True),
        ("CONFIG_VIRTIO_VSOCKETS", "vmw_vsock_virtio_transport", True),
        ("CONFIG_HW_RANDOM_VIRTIO", "virtio_rng", True),
        ("CONFIG_EXT4_FS", "ext4", True),
        ("CONFIG_NF_TABLES", "nf_tables", True),
        ("CONFIG_NF_CONNTRACK", "nf_conntrack", True),
        ("CONFIG_NFT_CT", "nft_ct", True),
    ]
    required_modules: list[str] = []
    for opt, mod_name, mandatory in driver_specs:
        state = cfg.get(opt)
        if mandatory and state not in ("y", "m"):
            raise SystemExit(f"error: kernel-config.txt missing {opt}=y|m (got {state!r})")
        if state == "m":
            required_modules.append(mod_name)

    modules_root = initrd_dir / "lib/modules"
    if required_modules:
        ko_names: set[str] = set()
        for p in modules_root.rglob("*.ko*"):
            if p.is_file():
                stem = p.name.split(".ko", 1)[0].replace("-", "_")
                ko_names.add(stem)
        missing_mods = [m for m in required_modules if m.replace("-", "_") not in ko_names]
        if missing_mods:
            raise SystemExit(
                f"error: initrd /lib/modules missing required =m kernel modules: {', '.join(missing_mods)}"
            )

    (initrd_dir / "etc/required-modules").write_text(
        "".join(f"{m}\n" for m in required_modules), encoding="utf-8"
    )
    (initrd_dir / "etc/required-modules").chmod(0o644)

    def inspect_elf(path: pathlib.Path) -> tuple[bool, bool, str | None]:
        data = path.read_bytes()
        if len(data) < 64 or data[:4] != b"\x7fELF":
            raise SystemExit(f"error: {path} is not a valid ELF binary")
        ei_class = data[4]
        ei_data = data[5]
        endian = "<" if ei_data == 1 else ">" if ei_data == 2 else None
        if endian is None:
            raise SystemExit(f"error: {path} has unsupported ELF endianness {ei_data}")
        if ei_class == 2:  # ELF64
            e_phoff, = struct.unpack_from(endian + "Q", data, 32)
            e_phentsize, e_phnum = struct.unpack_from(endian + "HH", data, 54)
        elif ei_class == 1:  # ELF32
            e_phoff, = struct.unpack_from(endian + "I", data, 28)
            e_phentsize, e_phnum = struct.unpack_from(endian + "HH", data, 42)
        else:
            raise SystemExit(f"error: {path} has unsupported ELF class {ei_class}")
        has_dynamic = False
        has_interp = False
        interp_path = None
        for idx in range(e_phnum):
            off = e_phoff + idx * e_phentsize
            if ei_class == 2:
                p_type, _p_flags, p_offset, _vaddr, _paddr, p_filesz = struct.unpack_from(
                    endian + "IIQQQQ", data, off
                )
            else:
                p_type, p_offset, _vaddr, _paddr, p_filesz = struct.unpack_from(
                    endian + "IIIII", data, off
                )
            if p_type == 2:  # PT_DYNAMIC
                has_dynamic = True
            elif p_type == 3:  # PT_INTERP
                has_interp = True
                raw = data[p_offset : p_offset + p_filesz].split(b"\x00", 1)[0]
                interp_path = raw.decode("utf-8", errors="strict")
        return has_interp, has_dynamic, interp_path

    bb_interp, bb_dynamic, bb_interp_path = inspect_elf(initrd_dir / "bin/busybox")
    if bb_interp or bb_dynamic:
        raise SystemExit(
            f"error: initrd /bin/busybox is not statically linked (PT_INTERP={bb_interp_path!r}, PT_DYNAMIC={bb_dynamic})"
        )

    mp_interp, _, mp_interp_path = inspect_elf(modprobe_path)
    if mp_interp and mp_interp_path:
        staged_interp = initrd_dir / mp_interp_path.lstrip("/")
        if not staged_interp.exists():
            raise SystemExit(
                f"error: initrd missing dynamic loader {mp_interp_path} required by kmod"
            )
    PY

    (
      cd "$initrd_dir"
      ${pkgs.findutils}/bin/find . -print0 \
        | LC_ALL=C ${pkgs.coreutils}/bin/sort -z \
        | ${pkgs.cpio}/bin/cpio --null -o -H newc --reproducible \
        | ${pkgs.gzip}/bin/gzip -n -9 > "$out/guest/initrd.img"
    )
    ${pkgs.coreutils}/bin/chmod 0444 "$out/guest/initrd.img"

    # 3. Immutable ext4 root filesystem (< 5 GiB strictly enforced) with
    #    systemd, delegated user manager, D-Bus, and guest prerequisites.
    rootfs_dir="$TMPDIR/rootfs"
    ${pkgs.coreutils}/bin/mkdir -p \
      "$rootfs_dir/bin" \
      "$rootfs_dir/sbin" \
      "$rootfs_dir/usr/bin" \
      "$rootfs_dir/usr/sbin" \
      "$rootfs_dir/usr/libexec/mars" \
      "$rootfs_dir/etc/mars" \
      "$rootfs_dir/etc/systemd/system/multi-user.target.wants" \
      "$rootfs_dir/etc/systemd/system/user@.service.d" \
      "$rootfs_dir/etc/dbus-1" \
      "$rootfs_dir/root" \
      "$rootfs_dir/home/mars" \
      "$rootfs_dir/workspace" \
      "$rootfs_dir/lib/modules" \
      "$rootfs_dir/nix/store" \
      "$rootfs_dir/proc" \
      "$rootfs_dir/sys" \
      "$rootfs_dir/dev" \
      "$rootfs_dir/run" \
      "$rootfs_dir/tmp" \
      "$rootfs_dir/var/tmp"

    ${pkgs.coreutils}/bin/chmod 1777 "$rootfs_dir/tmp" "$rootfs_dir/var/tmp"
    ${pkgs.coreutils}/bin/chmod 0700 "$rootfs_dir/root" "$rootfs_dir/home/mars"
    ${pkgs.coreutils}/bin/chmod 0555 "$rootfs_dir/workspace"
    if [ -d "${kernel.modules or kernel}/lib/modules" ]; then
      ${pkgs.coreutils}/bin/cp -a "${kernel.modules or kernel}/lib/modules/." "$rootfs_dir/lib/modules/"
    fi

    while IFS= read -r store_path; do
      ${pkgs.coreutils}/bin/cp -a "$store_path" "$rootfs_dir/nix/store/"
    done < "${closure}/store-paths"

    ${pkgs.coreutils}/bin/ln -s "${pkgs.bashInteractive}/bin/sh" "$rootfs_dir/bin/sh"
    ${pkgs.coreutils}/bin/ln -s "${pkgs.coreutils}/bin/env" "$rootfs_dir/usr/bin/env"
    ${pkgs.coreutils}/bin/ln -s "${pkgs.coreutils}/bin/sleep" "$rootfs_dir/usr/bin/sleep"
    ${pkgs.coreutils}/bin/ln -s "${pkgs.coreutils}/bin/stat" "$rootfs_dir/usr/bin/stat"
    ${pkgs.coreutils}/bin/ln -s "${lib.getBin pkgs.util-linux}/bin/findmnt" "$rootfs_dir/usr/bin/findmnt"
    ${pkgs.coreutils}/bin/ln -s "${pkgs.systemd}/lib/systemd/systemd" "$rootfs_dir/sbin/init"
    ${pkgs.coreutils}/bin/ln -s "${pkgs.systemd}/bin/systemd-run" "$rootfs_dir/usr/bin/systemd-run"
    ${pkgs.coreutils}/bin/ln -s "${pkgs.systemd}/bin/systemctl" "$rootfs_dir/usr/bin/systemctl"
    ${pkgs.coreutils}/bin/ln -s "${pkgs.dbus}/bin/dbus-daemon" "$rootfs_dir/usr/bin/dbus-daemon"
    ${pkgs.coreutils}/bin/ln -s "${pkgs.nftables}/bin/nft" "$rootfs_dir/usr/sbin/nft"
    ${pkgs.coreutils}/bin/ln -s "${marsPackage}/bin/mars" "$rootfs_dir/usr/bin/mars"
    ${pkgs.coreutils}/bin/ln -s "${pkgs.git}/bin/git" "$rootfs_dir/usr/bin/git"
    ${pkgs.coreutils}/bin/ln -s "${pkgs.ripgrep}/bin/rg" "$rootfs_dir/usr/bin/rg"
    ${pkgs.coreutils}/bin/ln -s "${pkgs.bubblewrap}/bin/bwrap" "$rootfs_dir/usr/bin/bwrap"
    ${pkgs.coreutils}/bin/ln -s "/proc/self/mounts" "$rootfs_dir/etc/mtab"

    test -f "${pkgs.dbus}/share/dbus-1/system.conf"
    test -f "${pkgs.dbus}/share/dbus-1/session.conf"
    ${pkgs.coreutils}/bin/ln -s "${pkgs.dbus}/share/dbus-1/system.conf" "$rootfs_dir/etc/dbus-1/system.conf"
    ${pkgs.coreutils}/bin/ln -s "${pkgs.dbus}/share/dbus-1/session.conf" "$rootfs_dir/etc/dbus-1/session.conf"

    ${pkgs.coreutils}/bin/cat > "$rootfs_dir/etc/os-release" <<'EOF'
    NAME="MARS Embedded Linux Guest"
    ID=mars-vm
    PRETTY_NAME="MARS Embedded Linux Guest (${nixSystem})"
    EOF

    ${pkgs.coreutils}/bin/cat > "$rootfs_dir/etc/passwd" <<'EOF'
    root:x:0:0:root:/root:/bin/sh
    dbus:x:81:81:System message bus:/:/bin/false
    mars:x:1000:1000:MARS Guest Runner:/home/mars:/bin/sh
    EOF

    ${pkgs.coreutils}/bin/cat > "$rootfs_dir/etc/group" <<'EOF'
    root:x:0:
    dbus:x:81:
    systemd-journal:x:998:
    mars:x:1000:
    EOF

    ${pkgs.coreutils}/bin/cat > "$rootfs_dir/etc/nsswitch.conf" <<'EOF'
    passwd: files
    group: files
    shadow: files
    hosts: files
    EOF

    : > "$rootfs_dir/etc/machine-id"
    ${pkgs.coreutils}/bin/chmod 0444 "$rootfs_dir/etc/machine-id"

    ${pkgs.coreutils}/bin/cat > "$rootfs_dir/etc/systemd/system.conf" <<'EOF'
    [Manager]
    DefaultAccounting=yes
    DefaultCPUAccounting=yes
    DefaultIOAccounting=yes
    DefaultMemoryAccounting=yes
    DefaultTasksAccounting=yes
    EOF

    ${pkgs.coreutils}/bin/cat > "$rootfs_dir/etc/systemd/system/user@.service.d/delegate.conf" <<'EOF'
    [Service]
    Delegate=cpu cpuset io memory pids
    EOF

    ${pkgs.coreutils}/bin/cat > "$rootfs_dir/etc/systemd/user.conf" <<'EOF'
    [Manager]
    DefaultCPUAccounting=yes
    DefaultIOAccounting=yes
    DefaultMemoryAccounting=yes
    DefaultTasksAccounting=yes
    EOF

    ${pkgs.coreutils}/bin/cat > "$rootfs_dir/etc/systemd/logind.conf" <<'EOF'
    [Login]
    RuntimeDirectorySize=20%
    EOF

    # Fail-closed default guest nftables ruleset & canonical policy JSON
    # (Phase 5v-c: default drop input/forward/output; RFC1918, CGNAT,
    # link-local, multicast, IPv4-mapped IPv6, and IPv6 ULA/link-local blocked).
    # Must match Rust `GuestFirewallPolicyV1::for_offline_none()` byte-for-byte.
    ${pkgs.coreutils}/bin/cat > "$rootfs_dir/etc/mars/firewall.nft" <<'EOF'
    flush ruleset
    table inet mars_guest {
      set blocked_ipv4 {
        type ipv4_addr
        flags interval
        elements = { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4 }
      }
      set blocked_ipv6 {
        type ipv6_addr
        flags interval
        elements = { ::ffff:0:0/96, fc00::/7, fe80::/10, ff00::/8 }
      }
      chain input {
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        ct state established,related accept
      }
      chain forward {
        type filter hook forward priority 0; policy drop;
      }
      chain output {
        type filter hook output priority 0; policy drop;
        oifname "lo" accept
        ip daddr @blocked_ipv4 drop
        ip6 daddr @blocked_ipv6 drop
        ct state established,related accept
      }
    }
    EOF
    ${pkgs.coreutils}/bin/chmod 0444 "$rootfs_dir/etc/mars/firewall.nft"

    # Emit exact canonical UTF-8 JSON with ZERO trailing newline so SHA-256 matches
    # Rust `GuestFirewallPolicyV1::for_offline_none().canonical_sha256()` identically.
    ${pkgs.coreutils}/bin/printf '%s' '{"allow_established_related":true,"allow_loopback":true,"allow_nat_resolver_dns":false,"allowed_egress_tcp_ports":[],"blocked_egress_cidrs":["10.0.0.0/8","100.64.0.0/10","169.254.0.0/16","172.16.0.0/12","192.168.0.0/16","224.0.0.0/4","::ffff:0:0/96","fc00::/7","fe80::/10","ff00::/8"],"default_forward":"drop","default_input":"drop","default_output":"drop","network_profile":"none","schema_version":1}' > "$rootfs_dir/etc/mars/firewall-policy.json"
    ${pkgs.coreutils}/bin/chmod 0444 "$rootfs_dir/etc/mars/firewall-policy.json"

    ${pkgs.coreutils}/bin/cat > "$rootfs_dir/etc/systemd/system/mars-guest-firewall.service" <<'EOF'
    [Unit]
    Description=MARS Embedded Linux Guest Fail-Closed Firewall
    DefaultDependencies=no
    Before=network-pre.target multi-user.target
    Wants=network-pre.target

    [Service]
    Type=oneshot
    RemainAfterExit=yes
    CapabilityBoundingSet=CAP_NET_ADMIN
    AmbientCapabilities=
    NoNewPrivileges=yes
    PrivateTmp=yes
    PrivateDevices=yes
    ProtectSystem=strict
    ProtectHome=yes
    ProtectKernelTunables=yes
    ProtectKernelModules=yes
    ProtectControlGroups=yes
    RestrictAddressFamilies=AF_NETLINK
    ExecStart=/usr/sbin/nft -f /etc/mars/firewall.nft

    [Install]
    WantedBy=multi-user.target
    EOF
    ${pkgs.coreutils}/bin/chmod 0444 "$rootfs_dir/etc/systemd/system/mars-guest-firewall.service"

    # Hardened boot-readiness preflight unit. The live AF_VSOCK guest control
    # daemon and dynamic seed-disk reader land alongside Phase 5v-e live VM
    # qualification. `/workspace` stays a 0555 mountpoint for the per-run scratch disk.
    ${pkgs.coreutils}/bin/cat > "$rootfs_dir/etc/systemd/system/mars-guest-preflight.service" <<'EOF'
    [Unit]
    Description=MARS Embedded Linux Guest Boot Preflight Probe
    After=mars-guest-firewall.service dbus.service
    Requires=mars-guest-firewall.service

    [Service]
    Type=oneshot
    RemainAfterExit=yes
    User=mars
    Group=mars
    CapabilityBoundingSet=
    AmbientCapabilities=
    NoNewPrivileges=yes
    PrivateTmp=yes
    PrivateDevices=yes
    ProtectSystem=strict
    ProtectHome=read-only
    ProtectKernelTunables=yes
    ProtectKernelModules=yes
    ProtectControlGroups=yes
    RestrictAddressFamilies=AF_UNIX AF_VSOCK
    SystemCallFilter=@system-service
    ExecStart=/usr/bin/mars doctor --json

    [Install]
    WantedBy=multi-user.target
    EOF
    ${pkgs.coreutils}/bin/chmod 0444 "$rootfs_dir/etc/systemd/system/mars-guest-preflight.service"

    # Phase 5v-e seed-disk discovery. The seed's /dev/vdX letter is not fixed:
    # Helper.swift attaches it after the optional scratch and credential disks.
    # Select the one read-only non-root virtio disk carrying the `MARSSEED`
    # magic and stage it root-only under /run/mars. No seed disk is a clean
    # no-op; an ambiguous or oversized seed fails closed. Each candidate is
    # opened exactly once on fd 3. That descriptor is bound to the unfollowed
    # node by (st_dev, st_ino), its device identity and read-only state are
    # verified, and the magic probe and bounded copy read only from it. Full
    # framing, digest, and schema verification stays with the guest agent. The
    # MARS_SEED_* roots exist only for behavioral tests.
    #
    # Staged size cap: systemd limits a unit's credentials to 1 MiB (1048576
    # bytes) and counts the credential name, so `LoadCredential=mars-seed:`
    # needs size + len("mars-seed") <= 1048576. The cap is 255 * 4096 = 1044480
    # (1044480 + 9 <= 1048576), 4 KiB aligned and well above the largest seed
    # src/darwin_vm/seed.rs produces (266240 bytes).
    ${pkgs.coreutils}/bin/cat > "$rootfs_dir/usr/libexec/mars/stage-seed-disk" <<'EOF'
    #!/bin/sh
    set -euo pipefail
    export PATH=${pkgs.coreutils}/bin
    umask 077

    sys_block="''${MARS_SEED_SYS_BLOCK:-/sys/block}"
    dev_root="''${MARS_SEED_DEV_ROOT:-/dev}"
    run_dir="''${MARS_SEED_RUN_DIR:-/run/mars}"
    sys_dev_block="''${MARS_SEED_SYS_DEV_BLOCK:-/sys/dev/block}"
    # Test-only: waives the block-device requirement for unprivileged fixtures.
    allow_regular="''${MARS_SEED_ALLOW_REGULAR_FILES:-0}"

    refuse() {
      echo "mars-guest-seed: $1; refusing" >&2
      exit 1
    }

    partial=""
    staged=""
    trap 'rm -f "$partial" "$staged"' EXIT

    # Verify the already opened fd 3, which is the only source of staged bytes.
    # Matching the node's lstat identity against fstat of fd 3 proves the open
    # did not follow a symlink to another inode.
    verify_fd() {
      if [ "$allow_regular" != 1 ]; then
        [ -b /proc/self/fd/3 ] || refuse "opened $dev is not a block device"
      fi
      [ ! -L "$dev" ] || refuse "device node $dev is a symlink"
      node_id="$(stat -c '%d:%i' "$dev")"
      fd_id="$(stat -L -c '%d:%i' /proc/self/fd/3)"
      [ "$node_id" = "$fd_id" ] \
        || refuse "opened descriptor does not match device node $dev"
      dev_numbers="$(stat -L -c '%t:%T' /proc/self/fd/3)"
      actual_dev="$(printf '%d:%d' "0x''${dev_numbers%:*}" "0x''${dev_numbers#*:}")"
      [ "$actual_dev" = "$(cat "$sys_dev/dev")" ] \
        || refuse "$dev ($actual_dev) does not match $sys_dev/dev"
      [ "$(cat "$sys_dev/ro")" = 1 ] || refuse "$name is no longer read-only"
      [ "$(cat "$sys_dev_block/$actual_dev/ro")" = 1 ] \
        || refuse "device $actual_dev is not read-only"
    }

    magic_hex() {
      od -An -tx1 | tr -d ' \n'
    }

    found=""
    for sys_dev in "$sys_block"/vd*; do
      [ -e "$sys_dev" ] || continue
      name="$(basename "$sys_dev")"
      [ "$name" != vda ] || continue
      read_only="$(cat "$sys_dev/ro")"
      [ "$read_only" = 1 ] || continue

      dev="$dev_root/$name"
      [ ! -L "$dev" ] || refuse "device node $dev is a symlink"
      if [ "$allow_regular" != 1 ]; then
        [ -b "$dev" ] || refuse "$dev is not a block device"
      fi
      exec 3< "$dev"
      verify_fd

      # Probe only the magic so other disks are never copied anywhere.
      magic="$(dd bs=1 count=8 <&3 2>/dev/null | magic_hex)"
      if [ "$magic" != 4d41525353454544 ]; then
        exec 3<&-
        continue
      fi
      if [ -n "$found" ]; then
        echo "mars-guest-seed: multiple seed disks ($found, $name); refusing" >&2
        exit 1
      fi

      # fd 3 is now past the verified magic. At most 8 + 1044473 = 1044481
      # bytes are read: one past the cap, enough to detect an oversized disk.
      partial="$(mktemp "$run_dir/seed.img.partial.XXXXXX")"
      printf 'MARSSEED' > "$partial"
      head -c 1044473 <&3 >> "$partial"
      exec 3<&-
      bytes="$(wc -c < "$partial")"
      if [ "$bytes" -gt 1044480 ]; then
        echo "mars-guest-seed: seed disk $name exceeds 1020 KiB; refusing" >&2
        exit 1
      fi
      chmod 0400 "$partial"
      found="$name"
      staged="$partial"
      partial=""
    done

    if [ -z "$found" ]; then
      echo "mars-guest-seed: no seed disk attached; guest agent stays inactive"
      exit 0
    fi

    mv -f "$staged" "$run_dir/seed.img"
    EOF
    ${pkgs.coreutils}/bin/chmod 0555 "$rootfs_dir/usr/libexec/mars/stage-seed-disk"

    ${pkgs.coreutils}/bin/cat > "$rootfs_dir/etc/systemd/system/mars-guest-seed.service" <<'EOF'
    [Unit]
    Description=MARS Embedded Linux Guest Seed Disk Discovery
    After=mars-guest-firewall.service
    Requires=mars-guest-firewall.service

    [Service]
    Type=oneshot
    RemainAfterExit=yes
    RuntimeDirectory=mars
    RuntimeDirectoryMode=0700
    CapabilityBoundingSet=
    AmbientCapabilities=
    NoNewPrivileges=yes
    PrivateTmp=yes
    PrivateNetwork=yes
    DevicePolicy=closed
    DeviceAllow=block-virtblk r
    ProtectSystem=strict
    ProtectHome=yes
    ProtectKernelTunables=yes
    ProtectKernelModules=yes
    ProtectControlGroups=yes
    RestrictAddressFamilies=AF_UNIX
    ExecStart=/usr/libexec/mars/stage-seed-disk

    [Install]
    WantedBy=multi-user.target
    EOF
    ${pkgs.coreutils}/bin/chmod 0444 "$rootfs_dir/etc/systemd/system/mars-guest-seed.service"

    # Phase 5v-e guest agent unit, installed DISABLED and NOT live-qualified:
    # the `darwin-vm-guest` entrypoint (and its `--seed-disk` flag) does not
    # exist yet, and `mars` treats an unknown first word as a literal goal
    # prompt. Do not link this unit into multi-user.target.wants (or pull it in
    # from another unit) until an explicit `darwin-vm-guest` subcommand is
    # registered in src/cli.rs. The seed reaches the unprivileged agent only as
    # a systemd credential.
    ${pkgs.coreutils}/bin/cat > "$rootfs_dir/etc/systemd/system/mars-guest-agent.service" <<'EOF'
    [Unit]
    Description=MARS Embedded Linux Guest Agent
    After=mars-guest-firewall.service mars-guest-preflight.service user@1000.service mars-guest-seed.service
    Requires=mars-guest-firewall.service mars-guest-preflight.service mars-guest-seed.service
    Wants=user@1000.service
    ConditionPathExists=/run/mars/seed.img
    RefuseManualStart=yes
    AssertPathExists=/etc/mars/darwin-vm-guest-entrypoint-enabled

    [Service]
    Type=exec
    User=mars
    Group=mars
    Environment=XDG_RUNTIME_DIR=/run/user/1000
    LoadCredential=mars-seed:/run/mars/seed.img
    CapabilityBoundingSet=
    AmbientCapabilities=
    NoNewPrivileges=yes
    PrivateTmp=yes
    PrivateDevices=yes
    ProtectSystem=strict
    ProtectHome=read-only
    ProtectKernelTunables=yes
    ProtectKernelModules=yes
    ProtectControlGroups=yes
    RestrictAddressFamilies=AF_UNIX AF_VSOCK
    SystemCallFilter=@system-service
    ExecStart=/usr/bin/mars darwin-vm-guest --seed-disk %d/mars-seed

    [Install]
    WantedBy=multi-user.target
    EOF
    ${pkgs.coreutils}/bin/chmod 0444 "$rootfs_dir/etc/systemd/system/mars-guest-agent.service"

    ${pkgs.coreutils}/bin/ln -s /etc/systemd/system/mars-guest-firewall.service \
      "$rootfs_dir/etc/systemd/system/multi-user.target.wants/mars-guest-firewall.service"
    ${pkgs.coreutils}/bin/ln -s /etc/systemd/system/mars-guest-preflight.service \
      "$rootfs_dir/etc/systemd/system/multi-user.target.wants/mars-guest-preflight.service"
    # mars-guest-agent.service is deliberately not enabled; see its comment above.
    ${pkgs.coreutils}/bin/ln -s /etc/systemd/system/mars-guest-seed.service \
      "$rootfs_dir/etc/systemd/system/multi-user.target.wants/mars-guest-seed.service"

    ${pkgs.coreutils}/bin/cp "$rootfs_dir/etc/mars/firewall.nft" "$out/firewall.nft"
    ${pkgs.coreutils}/bin/chmod 0444 "$out/firewall.nft"
    ${pkgs.coreutils}/bin/cp "$rootfs_dir/etc/mars/firewall-policy.json" "$out/firewall-policy.json"
    ${pkgs.coreutils}/bin/chmod 0444 "$out/firewall-policy.json"

    # Verify required guest prerequisites and concrete systemd target exist inside rootfs
    # before formatting rootfs.ext4.
    test -x "$rootfs_dir${pkgs.systemd}/lib/systemd/systemd"
    for req in \
      "$rootfs_dir/sbin/init" \
      "$rootfs_dir/usr/bin/mars" \
      "$rootfs_dir/usr/sbin/nft" \
      "$rootfs_dir/usr/bin/systemd-run" \
      "$rootfs_dir/usr/bin/systemctl" \
      "$rootfs_dir/usr/bin/dbus-daemon" \
      "$rootfs_dir/etc/mars/firewall.nft" \
      "$rootfs_dir/etc/mars/firewall-policy.json" \
      "$rootfs_dir/etc/systemd/system/mars-guest-firewall.service" \
      "$rootfs_dir/etc/systemd/system/mars-guest-preflight.service" \
      "$rootfs_dir/etc/systemd/system/mars-guest-seed.service" \
      "$rootfs_dir/etc/systemd/system/mars-guest-agent.service" \
      "$rootfs_dir/usr/libexec/mars/stage-seed-disk" \
      "$rootfs_dir/etc/systemd/system.conf" \
      "$rootfs_dir/etc/systemd/system/user@.service.d/delegate.conf" \
      "$rootfs_dir/etc/systemd/user.conf" \
      "$rootfs_dir/etc/dbus-1/system.conf" \
      "$rootfs_dir/etc/dbus-1/session.conf" \
      "$rootfs_dir/etc/passwd" \
      "$rootfs_dir/etc/group" \
      "$rootfs_dir/etc/nsswitch.conf"; do
      test -e "$req" || test -L "$req"
    done

    image_mb="$(${pkgs.python3}/bin/python3 - "$rootfs_dir" <<'PY'
    import os
    import pathlib
    import sys

    root = pathlib.Path(sys.argv[1])
    total = 0
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        for name in filenames:
            p = pathlib.Path(dirpath) / name
            st = p.lstat()
            total += st.st_size
    payload_mb = (total + (1024 * 1024 - 1)) // (1024 * 1024)
    image_mb = (payload_mb * 135) // 100 + 64
    max_mb = 5 * 1024
    if image_mb >= max_mb:
        raise SystemExit(f"error: computed rootfs size {image_mb} MiB meets or exceeds 5 GiB ceiling")
    print(image_mb)
    PY
    )"

    # Normalize timestamps across the staged rootfs tree so ext4 inode mtimes
    # are deterministic regardless of wall-clock build time.
    ${pkgs.findutils}/bin/find "$rootfs_dir" -exec ${pkgs.coreutils}/bin/touch -h -d '@1' {} +

    # Derive deterministic RFC 9562 v8 custom UUIDs for the ext4 filesystem UUID
    # and directory hash_seed from the clean source revision + closure store paths.
    read -r rootfs_uuid rootfs_hash_seed < <(${pkgs.python3}/bin/python3 - \
      "${nixSystem}" \
      "${marsSourceIdentity.revision}" \
      "${closure}/store-paths" <<'PY'
    import hashlib
    import pathlib
    import sys

    nix_system, source_rev, closure_path = sys.argv[1:4]
    closure_bytes = pathlib.Path(closure_path).read_bytes()

    def derive_uuid(label: bytes) -> str:
        digest = bytearray(
            hashlib.sha256(
                b"mars.darwin_vm.rootfs.v1\x00"
                + label
                + b"\x00"
                + nix_system.encode("utf-8")
                + b"\x00"
                + source_rev.encode("ascii")
                + b"\x00"
                + closure_bytes
            ).digest()[:16]
        )
        # Set RFC 9562 version 8 (custom SHA-256 deterministic) and variant 1 bits.
        digest[6] = (digest[6] & 0x0F) | 0x80
        digest[8] = (digest[8] & 0x3F) | 0x80
        h = digest.hex()
        return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"

    print(derive_uuid(b"fs_uuid"), derive_uuid(b"hash_seed"))
    PY
    )

    # Populate the ext4 image deterministically, then normalize every inode's
    # 32-bit UID/GID to 0:0 via debugfs so builder UID/GID differences (such as
    # Nix auto-allocate-uids) cannot leak into the rootfs image.
    rootfs_img="$out/guest/rootfs.ext4"
    ${pkgs.coreutils}/bin/truncate -s "''${image_mb}M" "$rootfs_img"
    TZ=UTC SOURCE_DATE_EPOCH=1 E2FSPROGS_FAKE_TIME=1 \
      ${pkgs.e2fsprogs}/bin/mkfs.ext4 \
      -q -F \
      -d "$rootfs_dir" \
      -L mars-vm-root \
      -U "$rootfs_uuid" \
      -E "hash_seed=$rootfs_hash_seed,root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0" \
      -m 0 \
      -O ^has_journal \
      "$rootfs_img"

    debugfs_cmds="$TMPDIR/normalize-owners.debugfs"
    ${pkgs.python3}/bin/python3 - "$rootfs_dir" "$debugfs_cmds" <<'PY'
    import os
    import pathlib
    import sys

    stage = pathlib.Path(sys.argv[1])
    out_path = pathlib.Path(sys.argv[2])
    rel_paths = ["/", "/lost+found"]
    for cur_root, dirs, files in os.walk(stage, followlinks=False):
        dirs.sort()
        files.sort()
        base = pathlib.Path(cur_root)
        for name in dirs + files:
            rel = (base / name).relative_to(stage).as_posix()
            rel_paths.append(f"/{rel}")
    lines = []
    for rel in rel_paths:
        escaped = rel.replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'set_inode_field "{escaped}" uid 0')
        lines.append(f'set_inode_field "{escaped}" gid 0')
        lines.append(f'set_inode_field "{escaped}" osd2.linux2.l_i_uid_high 0')
        lines.append(f'set_inode_field "{escaped}" osd2.linux2.l_i_gid_high 0')
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    PY
    TZ=UTC SOURCE_DATE_EPOCH=1 E2FSPROGS_FAKE_TIME=1 \
      ${pkgs.e2fsprogs}/bin/debugfs -w -f "$debugfs_cmds" "$rootfs_img" >/dev/null
    rm -f "$debugfs_cmds"
    ${pkgs.e2fsprogs}/bin/e2fsck -fn "$rootfs_img"
    ${pkgs.coreutils}/bin/chmod 0444 "$rootfs_img"

    # 4. Provenance receipts and strict < 5 GiB verification.
    ${pkgs.coreutils}/bin/cp "${closure}/store-paths" "$out/closure-paths.txt"
    ${pkgs.coreutils}/bin/chmod 0444 "$out/closure-paths.txt"
    ${pkgs.coreutils}/bin/cp "${licensesJson}" "$out/licenses.json"
    ${pkgs.coreutils}/bin/chmod 0444 "$out/licenses.json"

    ${pkgs.python3}/bin/python3 - \
      "$out" \
      "${nixSystem}" \
      "${kernelFileName}" \
      "${marsPackage.version}" \
      "${marsSourceIdentity.revision}" \
      "${marsSourceIdentity.state}" \
      "${marsPackage}" \
      "${imageSrc}" \
      "${flakeLockPath}" \
      "${cargoLockPath}" \
      "${pkgs.git}/bin/git" \
      "${pkgs.ripgrep}/bin/rg" \
      "${pkgs.bubblewrap}/bin/bwrap" \
      "${pkgs.systemd}/bin/systemd-run" \
      "${pkgs.systemd}/bin/systemctl" \
      "${pkgs.dbus}/bin/dbus-daemon" \
      "${pkgs.nftables}/bin/nft" <<'PY'
    import hashlib
    import json
    import pathlib
    import re
    import sys

    MAX_ROOTFS_BYTES = 5 * 1024 * 1024 * 1024

    (
        out_s,
        nix_system,
        kernel_name,
        package_version,
        source_revision,
        source_state,
        mars_pkg_s,
        image_src_s,
        flake_lock_s,
        cargo_lock_s,
        git_bin_s,
        rg_bin_s,
        bwrap_bin_s,
        systemd_run_s,
        systemctl_s,
        dbus_daemon_s,
        nft_bin_s,
    ) = sys.argv[1:]

    if source_state != "clean" or not re.fullmatch(r"[0-9a-f]{40}", source_revision):
        raise SystemExit(
            f"error: refusing guest image receipt for non-clean source ({source_state}, {source_revision})"
        )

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
        raw = json.dumps(
            entries, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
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
    firewall_source_sha, _ = digest_and_size(out / "firewall.nft")
    firewall_policy_sha, _ = digest_and_size(out / "firewall-policy.json")
    flake_lock_sha, _ = digest_and_size(pathlib.Path(flake_lock_s))
    cargo_lock_sha, _ = digest_and_size(pathlib.Path(cargo_lock_s))

    inventory = [
        {"relative_path": "usr/bin/mars", "sha256": mars_sha, "size_bytes": mars_size},
    ]
    for rel, bin_path in [
        ("usr/bin/git", pathlib.Path(git_bin_s)),
        ("usr/bin/rg", pathlib.Path(rg_bin_s)),
        ("usr/bin/bwrap", pathlib.Path(bwrap_bin_s)),
        ("usr/bin/systemd-run", pathlib.Path(systemd_run_s)),
        ("usr/bin/systemctl", pathlib.Path(systemctl_s)),
        ("usr/bin/dbus-daemon", pathlib.Path(dbus_daemon_s)),
        ("usr/sbin/nft", pathlib.Path(nft_bin_s)),
    ]:
        sha, sz = digest_and_size(bin_path)
        inventory.append({"relative_path": rel, "sha256": sha, "size_bytes": sz})

    receipt = {
        "schema_version": 1,
        "builder_role": "guest_image_builder",
        "nix_system": nix_system,
        "package_version": package_version,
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
        "firewall_source_sha256": firewall_source_sha,
        "firewall_policy_sha256": firewall_policy_sha,
        "executable_inventory": inventory,
        "license_provenance_sha256": licenses_sha,
    }
    receipt_path = out / "image-receipt.json"
    receipt_path.write_text(
        json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    receipt_path.chmod(0o444)
    PY
  ''
