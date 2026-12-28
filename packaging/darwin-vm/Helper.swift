import Darwin
import Foundation
import Security
import Virtualization

// Dedicated macOS Virtualization.framework helper for MARS (Slice 5-VM Phase 5v-b..5v-e).
//
// Authority boundary:
// - Owns VZVirtualMachine configuration validation (5v-a), headless VM boot,
//   bounded graceful/destructive stop lifecycle, parent-loss supervision, and
//   ephemeral seed shredding (5v-b), read-only ephemeral seed disk attachment
//   and vsock port validation (5v-c), and six-class teardown tagging plus
//   bounded pause/resume (freeze/thaw) deadline enforcement (5v-d),
//   and a host-only Unix socket bridge to guest vsock (5v-e).
// - Holds zero repository, provider, credential, or publication authority.
// - Deployment floor: macOS 12.0 (VZGenericPlatformConfiguration + destructive stop).
// - Strictly excludes VirtioFS/directory sharing, shared clipboard, USB, consoles,
//   forwarded agents, host socket mounts, and com.apple.vm.networking.
//
// Attachment binding note:
// - Apple's VZDiskImageStorageDeviceAttachment and VZLinuxBootLoader APIs accept
//   file URLs rather than open file descriptors. To bind attached artifacts tightly
//   against symlink redirection and substitution, the helper enforces full protected
//   root-to-parent directory traversal (O_DIRECTORY | O_NOFOLLOW + F_GETPATH +
//   ownership/mode checks), mandatory (size, dev, ino) incarnation pinning on EVERY
//   artifact (kernel, initrd, rootfs, scratch, credential disk, seed disk), retained
//   parent and file descriptors across attachment/validation, and post-attach
//   fstatat/F_GETPATH revalidation under root-owned or owner-private directories.

private let helperVersion = "0.4.0"
private let minMacOsVersion = "12.0"
private let maxRootfsBytes: UInt64 = 5 * 1024 * 1024 * 1024
private let maxSeedDiskBytes: UInt64 = 1024 * 1024
private let maxFreezeSecsLimit: UInt64 = 3600
private let maxConfigFileBytes: UInt64 = 256 * 1024
private let virtualizationEntitlement = "com.apple.security.virtualization"
private let forbiddenNetworkingEntitlement = "com.apple.vm.networking"

private struct PreflightReport: Codable {
    let schema_version: Int
    let helper_version: String
    let min_macos_version: String
    let arch: String
    let macos_version: String
    let macos_build: String?
    let rosetta_translated: String
    let hv_support: String
    let vz_supported: Bool
    let virtualization_entitlement: String
    let forbidden_networking_entitlement: String
    let boot_implemented: Bool
}

private struct PinnedFileInput: Codable {
    let path: String
    let expected_size_bytes: UInt64
    let expected_dev: UInt64
    let expected_ino: UInt64
}

private struct AttachmentInput: Codable {
    let path: String
    let read_only: Bool
    let expected_size_bytes: UInt64
    let expected_dev: UInt64
    let expected_ino: UInt64
}

private struct DeviceGraphConfigInput: Codable {
    let schema_version: Int
    let architecture: String
    let cpu_count: Int
    let memory_bytes: UInt64
    let kernel: PinnedFileInput
    let initrd: PinnedFileInput
    let kernel_cmdline: String
    let rootfs: AttachmentInput
    let scratch: AttachmentInput?
    let credential_disk: AttachmentInput?
    let seed_disk: AttachmentInput?
    let network_profile: String
    let require_root_owned_immutable: Bool?
    let directory_sharing_devices: Int?
    let console_devices: Int?
    let usb_devices: Int?
    let shared_clipboard: Bool?
    let vsock_port: UInt32?
    let vsock_bridge_socket_path: String?
    let graceful_shutdown_timeout_secs: UInt64?
    let max_runtime_secs: UInt64?
    let max_freeze_secs: UInt64?
    let serial_output_path: String?
    let ephemeral_shred_root: String?
    let ephemeral_files_to_shred: [String]?
}

private struct LifecycleEvent: Codable {
    let schema_version: Int
    let event: String
    let architecture: String
    let network_profile: String
    let reason: String?
    let shredded_files: Int?
    let teardown_class: String?
}

private struct ValidationReport: Codable {
    let schema_version: Int
    let valid: Bool
    let vz_validated: Bool
    let architecture: String
    let network_profile: String
    let directory_sharing_devices: Int
    let console_devices: Int
    let vsock_devices: Int
    let entropy_devices: Int
    let vsock_port: UInt32?
    let vsock_bridge_configured: Bool
    let seed_disk_attached: Bool
}

private enum HelperError: Error, CustomStringConvertible {
    case message(String)

    var description: String {
        switch self {
        case .message(let text):
            return text
        }
    }
}

private enum SysctlIntResult {
    case value(Int32)
    case failure(Int32)
}

private struct PinnedRegularFile {
    let url: URL
    let path: String
    let parentPath: String
    let leafName: String
    let parentFd: Int32
    let parentDev: UInt64
    let parentIno: UInt64
    let parentUid: uid_t
    let fd: Int32
    let dev: UInt64
    let ino: UInt64
    let size: UInt64
    let ownerUid: uid_t
    let requireRootOwned: Bool

    func closeHandle() {
        _ = Darwin.close(fd)
        _ = Darwin.close(parentFd)
    }

    func verifyUnchangedAtPath(label: String) throws {
        var parentSt = stat()
        guard fstat(parentFd, &parentSt) == 0 else {
            throw HelperError.message("\(label) post-attach parent fstat failed (errno=\(errno))")
        }
        guard (parentSt.st_mode & S_IFMT) == S_IFDIR,
              isTrustedOwner(parentSt.st_uid, requireRootOwned: requireRootOwned),
              parentSt.st_uid == parentUid,
              (parentSt.st_mode & 0o022) == 0,
              UInt64(bitPattern: Int64(parentSt.st_dev)) == parentDev,
              UInt64(parentSt.st_ino) == parentIno else {
            throw HelperError.message("\(label) retained parent directory identity or protection changed")
        }
        let resolvedParent = try resolveDescriptorPath(parentFd, label: "\(label) parent")
        guard resolvedParent == parentPath else {
            throw HelperError.message("\(label) parent directory path drifted ('\(resolvedParent)' != '\(parentPath)')")
        }

        var leafSt = stat()
        let rc = leafName.withCString { fstatat(parentFd, $0, &leafSt, AT_SYMLINK_NOFOLLOW) }
        guard rc == 0 else {
            throw HelperError.message("\(label) post-attach fstatat failed (errno=\(errno))")
        }
        guard (leafSt.st_mode & S_IFMT) == S_IFREG else {
            throw HelperError.message("\(label) ceased to be a regular non-symlink file")
        }
        guard isTrustedOwner(leafSt.st_uid, requireRootOwned: requireRootOwned),
              leafSt.st_uid == ownerUid,
              (leafSt.st_mode & 0o022) == 0 else {
            throw HelperError.message("\(label) ownership or mode protection failed post-attach verification")
        }
        guard leafSt.st_nlink == 1 else {
            throw HelperError.message("\(label) hard-link count changed around VZ attachment")
        }
        guard UInt64(bitPattern: Int64(leafSt.st_dev)) == dev,
              UInt64(leafSt.st_ino) == ino,
              UInt64(max(0, leafSt.st_size)) == size else {
            throw HelperError.message("\(label) file incarnation changed around VZ attachment")
        }
        let resolvedLeaf = try resolveDescriptorPath(fd, label: label)
        guard resolvedLeaf == path else {
            throw HelperError.message("\(label) descriptor path drifted ('\(resolvedLeaf)' != '\(path)')")
        }
    }
}

private func isTrustedOwner(_ uid: uid_t, requireRootOwned: Bool) -> Bool {
    if requireRootOwned {
        return uid == 0
    }
    return uid == 0 || uid == geteuid()
}

private func currentArch() -> String {
    #if arch(arm64)
    return "arm64"
    #elseif arch(x86_64)
    return "x86_64"
    #else
    return "unsupported"
    #endif
}

private func readSysctlInt32(_ name: String) -> SysctlIntResult {
    var value: Int32 = 0
    var size = MemoryLayout<Int32>.size
    let rc = name.withCString { cName in
        sysctlbyname(cName, &value, &size, nil, 0)
    }
    if rc == 0 {
        return .value(value)
    }
    return .failure(errno)
}

private func readSysctlString(_ name: String) -> String? {
    var size: Int = 0
    let first = name.withCString { cName in
        sysctlbyname(cName, nil, &size, nil, 0)
    }
    guard first == 0, size > 0, size <= 256 else {
        return nil
    }
    var buffer = [CChar](repeating: 0, count: size)
    let second = name.withCString { cName in
        sysctlbyname(cName, &buffer, &size, nil, 0)
    }
    guard second == 0 else {
        return nil
    }
    let utf8Bytes = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
    return String(decoding: utf8Bytes, as: UTF8.self)
}

private func resolveDescriptorPath(_ fd: Int32, label: String) throws -> String {
    var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN))
    let rc: Int32 = buffer.withUnsafeMutableBytes { rawBuf in
        guard let base = rawBuf.baseAddress else {
            return -1
        }
        return fcntl(fd, F_GETPATH, base)
    }
    guard rc != -1 else {
        throw HelperError.message("\(label) fcntl(F_GETPATH) failed (errno=\(errno))")
    }
    let utf8Bytes = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
    return String(decoding: utf8Bytes, as: UTF8.self)
}

private func probeRosettaTranslation() -> String {
    switch readSysctlInt32("sysctl.proc_translated") {
    case .value(0):
        return "native"
    case .value(1):
        return "rosetta_translated"
    case .failure(ENOENT):
        return "native"
    case .value, .failure:
        return "unknown"
    }
}

private func probeHvSupport() -> String {
    switch readSysctlInt32("kern.hv_support") {
    case .value(1):
        return "supported"
    case .value(0):
        return "unsupported"
    case .value, .failure:
        return "unknown"
    }
}

private func probeEntitlementStatus(_ key: String) -> String {
    guard let task = SecTaskCreateFromSelf(nil) else {
        return "error"
    }
    var cfError: Unmanaged<CFError>?
    let rawValue = SecTaskCopyValueForEntitlement(task, key as CFString, &cfError)
    if let err = cfError {
        _ = err.takeRetainedValue()
        return "error"
    }
    guard let value = rawValue else {
        return "absent"
    }
    if CFGetTypeID(value) == CFBooleanGetTypeID() {
        let flag = CFBooleanGetValue((value as! CFBoolean))
        return flag ? "true" : "false"
    }
    return "other"
}

private struct VerifiedParentDir {
    let path: String
    let leafName: String
    let fd: Int32
    let dev: UInt64
    let ino: UInt64
    let uid: uid_t
}

/// Walks every directory component from `/` down to the parent of `path` using
/// `open(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` + `fstat` +
/// `fcntl(F_GETPATH)` to ensure zero symlink ancestors, trusted ownership
/// (`uid == 0` when `requireRootOwned`, else `uid == 0 || uid == geteuid()`),
/// and protected modes, returning a retained file descriptor for the parent.
private func openProtectedParentDirectory(
    _ path: String,
    label: String,
    requireRootOwned: Bool
) throws -> VerifiedParentDir {
    guard path.hasPrefix("/") else {
        throw HelperError.message("\(label) must be an absolute path")
    }
    let parts = path.split(separator: "/", omittingEmptySubsequences: false)
    guard parts.count >= 2 else {
        throw HelperError.message("\(label) must name a file below /")
    }
    let leaf = String(parts[parts.count - 1])
    guard !leaf.isEmpty, leaf != ".", leaf != ".." else {
        throw HelperError.message("\(label) has invalid leaf filename")
    }

    var cursor = "/"
    var parentFd: Int32 = -1
    var parentDev: UInt64 = 0
    var parentIno: UInt64 = 0
    var parentUid: uid_t = 0

    let dirComponents: [String]
    if parts.count == 2 {
        dirComponents = ["/"]
    } else {
        var list = ["/"]
        var built = ""
        for index in 1..<(parts.count - 1) {
            let component = parts[index]
            guard !component.isEmpty, component != ".", component != ".." else {
                throw HelperError.message("\(label) contains non-canonical component '\(component)'")
            }
            built += "/\(component)"
            list.append(built)
        }
        dirComponents = list
    }

    for (idx, dirPath) in dirComponents.enumerated() {
        let isParentDir = idx == dirComponents.count - 1
        let fd = dirPath.withCString { open($0, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) }
        guard fd >= 0 else {
            if parentFd >= 0 { _ = Darwin.close(parentFd) }
            throw HelperError.message("\(label) ancestor '\(dirPath)' open(O_DIRECTORY|O_NOFOLLOW) failed (errno=\(errno))")
        }
        var st = stat()
        guard fstat(fd, &st) == 0 else {
            let saved = errno
            _ = Darwin.close(fd)
            if parentFd >= 0 { _ = Darwin.close(parentFd) }
            throw HelperError.message("\(label) ancestor '\(dirPath)' fstat failed (errno=\(saved))")
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR else {
            _ = Darwin.close(fd)
            if parentFd >= 0 { _ = Darwin.close(parentFd) }
            throw HelperError.message("\(label) ancestor '\(dirPath)' is not a real directory")
        }
        guard isTrustedOwner(st.st_uid, requireRootOwned: requireRootOwned) else {
            _ = Darwin.close(fd)
            if parentFd >= 0 { _ = Darwin.close(parentFd) }
            throw HelperError.message("\(label) ancestor '\(dirPath)' has untrusted owner uid=\(st.st_uid)")
        }
        let resolved: String
        do {
            resolved = try resolveDescriptorPath(fd, label: "\(label) ancestor '\(dirPath)'")
        } catch {
            _ = Darwin.close(fd)
            if parentFd >= 0 { _ = Darwin.close(parentFd) }
            throw error
        }
        guard resolved == dirPath else {
            _ = Darwin.close(fd)
            if parentFd >= 0 { _ = Darwin.close(parentFd) }
            throw HelperError.message("\(label) ancestor '\(dirPath)' resolved through symlink/alias to '\(resolved)'")
        }
        let groupOrWorldWritable = (st.st_mode & 0o022) != 0
        let rootSticky = st.st_uid == 0 && (st.st_mode & 0o1000) != 0
        if isParentDir {
            if groupOrWorldWritable {
                _ = Darwin.close(fd)
                if parentFd >= 0 { _ = Darwin.close(parentFd) }
                throw HelperError.message("\(label) parent directory '\(dirPath)' must not be group/world-writable")
            }
            if parentFd >= 0 { _ = Darwin.close(parentFd) }
            parentFd = fd
            parentDev = UInt64(bitPattern: Int64(st.st_dev))
            parentIno = UInt64(st.st_ino)
            parentUid = st.st_uid
            cursor = dirPath
        } else {
            if groupOrWorldWritable && !rootSticky {
                _ = Darwin.close(fd)
                if parentFd >= 0 { _ = Darwin.close(parentFd) }
                throw HelperError.message("\(label) ancestor '\(dirPath)' is group/world-writable without root-owned sticky bit")
            }
            _ = Darwin.close(fd)
        }
    }

    return VerifiedParentDir(
        path: cursor,
        leafName: leaf,
        fd: parentFd,
        dev: parentDev,
        ino: parentIno,
        uid: parentUid
    )
}

private func pinRegularNonSymlinkFile(
    _ path: String,
    label: String,
    requireRootOwned: Bool,
    expectedSize: UInt64?,
    expectedDev: UInt64?,
    expectedIno: UInt64?,
    strictUpperBoundBytes: UInt64? = nil
) throws -> PinnedRegularFile {
    let parent = try openProtectedParentDirectory(path, label: label, requireRootOwned: requireRootOwned)
    let fd = path.withCString { open($0, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK) }
    guard fd >= 0 else {
        _ = Darwin.close(parent.fd)
        throw HelperError.message("\(label) open(O_NOFOLLOW) failed (errno=\(errno))")
    }
    var st = stat()
    guard fstat(fd, &st) == 0 else {
        let saved = errno
        _ = Darwin.close(fd)
        _ = Darwin.close(parent.fd)
        throw HelperError.message("\(label) fstat failed (errno=\(saved))")
    }
    guard (st.st_mode & S_IFMT) == S_IFREG else {
        _ = Darwin.close(fd)
        _ = Darwin.close(parent.fd)
        throw HelperError.message("\(label) must be a regular non-symlink file")
    }
    guard isTrustedOwner(st.st_uid, requireRootOwned: requireRootOwned) else {
        _ = Darwin.close(fd)
        _ = Darwin.close(parent.fd)
        throw HelperError.message("\(label) has untrusted owner uid=\(st.st_uid)")
    }
    guard (st.st_mode & 0o022) == 0 else {
        _ = Darwin.close(fd)
        _ = Darwin.close(parent.fd)
        throw HelperError.message("\(label) must not be group/world-writable")
    }
    guard st.st_nlink == 1 else {
        _ = Darwin.close(fd)
        _ = Darwin.close(parent.fd)
        throw HelperError.message("\(label) must have a single hard link")
    }

    let actualDev = UInt64(bitPattern: Int64(st.st_dev))
    let actualIno = UInt64(st.st_ino)
    let actualSize = UInt64(max(0, st.st_size))

    // Bind leaf descriptor to the retained verified parent directory via fstatat + F_GETPATH.
    var atSt = stat()
    let atRc = parent.leafName.withCString { fstatat(parent.fd, $0, &atSt, AT_SYMLINK_NOFOLLOW) }
    guard atRc == 0,
          (atSt.st_mode & S_IFMT) == S_IFREG,
          atSt.st_uid == st.st_uid,
          UInt64(bitPattern: Int64(atSt.st_dev)) == actualDev,
          UInt64(atSt.st_ino) == actualIno else {
        _ = Darwin.close(fd)
        _ = Darwin.close(parent.fd)
        throw HelperError.message("\(label) failed parent-relative fstatat binding")
    }
    do {
        let resolved = try resolveDescriptorPath(fd, label: label)
        guard resolved == path else {
            _ = Darwin.close(fd)
            _ = Darwin.close(parent.fd)
            throw HelperError.message("\(label) canonical descriptor path '\(resolved)' does not match '\(path)'")
        }
    } catch {
        _ = Darwin.close(fd)
        _ = Darwin.close(parent.fd)
        throw error
    }

    guard actualSize > 0 else {
        _ = Darwin.close(fd)
        _ = Darwin.close(parent.fd)
        throw HelperError.message("\(label) must be non-empty")
    }
    if let limit = strictUpperBoundBytes, actualSize >= limit {
        _ = Darwin.close(fd)
        _ = Darwin.close(parent.fd)
        throw HelperError.message("\(label) size \(actualSize) meets or exceeds ceiling \(limit)")
    }
    if let expected = expectedSize, actualSize != expected {
        _ = Darwin.close(fd)
        _ = Darwin.close(parent.fd)
        throw HelperError.message("\(label) size \(actualSize) does not match expected \(expected)")
    }
    if let dev = expectedDev, actualDev != dev {
        _ = Darwin.close(fd)
        _ = Darwin.close(parent.fd)
        throw HelperError.message("\(label) device identity mismatch")
    }
    if let ino = expectedIno, actualIno != ino {
        _ = Darwin.close(fd)
        _ = Darwin.close(parent.fd)
        throw HelperError.message("\(label) inode identity mismatch")
    }
    return PinnedRegularFile(
        url: URL(fileURLWithPath: path, isDirectory: false),
        path: path,
        parentPath: parent.path,
        leafName: parent.leafName,
        parentFd: parent.fd,
        parentDev: parent.dev,
        parentIno: parent.ino,
        parentUid: parent.uid,
        fd: fd,
        dev: actualDev,
        ino: actualIno,
        size: actualSize,
        ownerUid: st.st_uid,
        requireRootOwned: requireRootOwned
    )
}

private func pinRequiredArtifact(
    path: String,
    label: String,
    requireRootOwned: Bool,
    expectedSize: UInt64,
    expectedDev: UInt64,
    expectedIno: UInt64,
    strictUpperBoundBytes: UInt64? = nil
) throws -> PinnedRegularFile {
    try pinRegularNonSymlinkFile(
        path,
        label: label,
        requireRootOwned: requireRootOwned,
        expectedSize: expectedSize,
        expectedDev: expectedDev,
        expectedIno: expectedIno,
        strictUpperBoundBytes: strictUpperBoundBytes
    )
}

private struct PreparedVmConfiguration {
    let input: DeviceGraphConfigInput
    let hostArch: String
    let vzConfig: VZVirtualMachineConfiguration
    let pinnedFiles: [PinnedRegularFile]
    let serialOutputHandle: FileHandle?
    let consoleCount: Int

    func releaseResources() {
        if let handle = serialOutputHandle {
            try? handle.close()
        }
        for pinned in pinnedFiles {
            pinned.closeHandle()
        }
    }
}

private func buildAndValidateConfiguration(
    at configPath: String,
    attachSerialOutput: Bool
) throws -> PreparedVmConfiguration {
    let pinnedConfig = try pinRegularNonSymlinkFile(
        configPath,
        label: "config_file",
        requireRootOwned: false,
        expectedSize: nil,
        expectedDev: nil,
        expectedIno: nil,
        strictUpperBoundBytes: maxConfigFileBytes
    )
    defer { pinnedConfig.closeHandle() }
    let configHandle = FileHandle(fileDescriptor: pinnedConfig.fd, closeOnDealloc: false)
    let rawData = try configHandle.readToEnd() ?? Data()
    let input = try JSONDecoder().decode(DeviceGraphConfigInput.self, from: rawData)

    guard input.schema_version == 1 else {
        throw HelperError.message("unsupported config schema_version \(input.schema_version)")
    }
    let hostArch = currentArch()
    guard input.architecture == hostArch || (hostArch == "arm64" && input.architecture == "aarch64") else {
        throw HelperError.message("config architecture '\(input.architecture)' does not match native '\(hostArch)'")
    }
    guard probeRosettaTranslation() == "native" else {
        throw HelperError.message("Rosetta translation is refused; native execution is required")
    }
    guard probeEntitlementStatus(virtualizationEntitlement) == "true" else {
        throw HelperError.message("effective entitlement \(virtualizationEntitlement)=true is required")
    }
    guard probeEntitlementStatus(forbiddenNetworkingEntitlement) == "absent" else {
        throw HelperError.message("forbidden entitlement \(forbiddenNetworkingEntitlement) must be absent")
    }
    guard VZVirtualMachine.isSupported else {
        throw HelperError.message("VZVirtualMachine.isSupported is false on this host; configuration cannot be validated")
    }
    guard (input.directory_sharing_devices ?? 0) == 0 else {
        throw HelperError.message("VirtioFS and directory sharing devices are forbidden")
    }
    guard (input.console_devices ?? 0) == 0 else {
        throw HelperError.message("interactive consoles are forbidden")
    }
    guard (input.usb_devices ?? 0) == 0 else {
        throw HelperError.message("USB passthrough is forbidden")
    }
    guard (input.shared_clipboard ?? false) == false else {
        throw HelperError.message("shared clipboard is forbidden")
    }
    guard input.rootfs.read_only else {
        throw HelperError.message("rootfs attachment must be read_only=true")
    }
    guard input.network_profile == "none" || input.network_profile == "apple_nat" else {
        throw HelperError.message("unsupported network_profile '\(input.network_profile)'")
    }
    if input.network_profile == "none", input.credential_disk != nil {
        throw HelperError.message("offline network_profile='none' must attach zero credential disks")
    }
    if let port = input.vsock_port, port == 0 {
        throw HelperError.message("vsock_port must be positive when configured")
    }
    let rawGrace = input.graceful_shutdown_timeout_secs ?? 10
    guard rawGrace >= 1 && rawGrace <= 30 else {
        throw HelperError.message("graceful_shutdown_timeout_secs must be 1..=30")
    }
    if let maxRt = input.max_runtime_secs, maxRt < 1 || maxRt > 86_400 {
        throw HelperError.message("max_runtime_secs must be 1..=86400")
    }
    if let maxFreeze = input.max_freeze_secs, maxFreeze < 1 || maxFreeze > maxFreezeSecsLimit {
        throw HelperError.message("max_freeze_secs must be 1..=\(maxFreezeSecsLimit)")
    }
    var attachedPaths: Set<String> = [
        input.kernel.path,
        input.initrd.path,
        input.rootfs.path,
    ]
    if let scratchPath = input.scratch?.path {
        guard attachedPaths.insert(scratchPath).inserted else {
            throw HelperError.message("scratch path collides with another VM attachment")
        }
    }
    if let credPath = input.credential_disk?.path {
        guard attachedPaths.insert(credPath).inserted else {
            throw HelperError.message("credential_disk path collides with another VM attachment")
        }
    }
    if let seed = input.seed_disk {
        guard seed.read_only else {
            throw HelperError.message("seed_disk attachment must be read_only=true")
        }
        guard seed.expected_size_bytes > 0 && seed.expected_size_bytes <= maxSeedDiskBytes else {
            throw HelperError.message("seed_disk expected_size_bytes must be 1..=\(maxSeedDiskBytes)")
        }
        guard attachedPaths.insert(seed.path).inserted else {
            throw HelperError.message("seed_disk path collides with another VM attachment")
        }
        let configuredShred = input.ephemeral_files_to_shred ?? []
        guard configuredShred.contains(seed.path) else {
            throw HelperError.message("seed_disk '\(seed.path)' must be registered in ephemeral_files_to_shred")
        }
    }
    if let serialPath = input.serial_output_path {
        guard serialPath.hasPrefix("/"),
              !serialPath.split(separator: "/").contains(where: { $0 == "." || $0 == ".." }) else {
            throw HelperError.message("serial_output_path must be a canonical absolute path")
        }
        guard !attachedPaths.contains(serialPath) else {
            throw HelperError.message("serial_output_path must not alias any VM artifact attachment")
        }
    }
    let immutablePaths: Set<String> = [
        input.kernel.path,
        input.initrd.path,
        input.rootfs.path,
    ]
    let shredPaths = input.ephemeral_files_to_shred ?? []
    guard shredPaths.count <= 32 else {
        throw HelperError.message("ephemeral_files_to_shred exceeds 32 entries")
    }
    let normalizedShredRoot: String?
    if let rawRoot = input.ephemeral_shred_root {
        let trimmedRoot = rawRoot.hasSuffix("/") && rawRoot.count > 1 ? String(rawRoot.dropLast()) : rawRoot
        let rootParts = trimmedRoot.split(separator: "/", omittingEmptySubsequences: false)
        guard trimmedRoot.hasPrefix("/"),
              rootParts.count >= 3,
              !rootParts.dropFirst().contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }) else {
            throw HelperError.message("ephemeral_shred_root '\(rawRoot)' must be a canonical non-top-level directory path")
        }
        let forbiddenPrefixes = [
            "/etc", "/private/etc", "/System", "/Library", "/usr", "/bin", "/sbin",
        ]
        for forbidden in forbiddenPrefixes {
            if trimmedRoot == forbidden || trimmedRoot.hasPrefix(forbidden + "/") {
                throw HelperError.message("ephemeral_shred_root '\(trimmedRoot)' is inside a forbidden system prefix")
            }
        }
        for imm in immutablePaths {
            if imm == trimmedRoot || imm.hasPrefix(trimmedRoot + "/") {
                throw HelperError.message("ephemeral_shred_root must not enclose immutable VM artifact '\(imm)'")
            }
        }
        if let selfExecPath = Bundle.main.executablePath,
           selfExecPath == trimmedRoot || selfExecPath.hasPrefix(trimmedRoot + "/") {
            throw HelperError.message("ephemeral_shred_root must not enclose helper executable")
        }
        normalizedShredRoot = trimmedRoot
    } else {
        normalizedShredRoot = nil
    }
    if let path = input.vsock_bridge_socket_path {
        guard let port = input.vsock_port, port > 0 else {
            throw HelperError.message("vsock bridge requires a positive vsock_port")
        }
        guard let root = normalizedShredRoot, path.utf8.starts(with: (root + "/").utf8),
              path.utf8.count <= 100,
              !path.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }),
              !path.components(separatedBy: "/").dropFirst().contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }) else {
            throw HelperError.message("vsock bridge requires a canonical path inside ephemeral_shred_root of at most 100 UTF-8 bytes")
        }
        guard !attachedPaths.contains(path), path != input.serial_output_path else {
            throw HelperError.message("vsock bridge must not alias a VM attachment or serial output")
        }
        let parent = try openBridgeParent(path)
        Darwin.close(parent.fd)
    }
    if !shredPaths.isEmpty, normalizedShredRoot == nil {
        throw HelperError.message("ephemeral_shred_root is required whenever ephemeral_files_to_shred is non-empty")
    }
    var seenShredPaths: Set<String> = []
    for sp in shredPaths {
        let spParts = sp.split(separator: "/", omittingEmptySubsequences: false)
        guard sp.hasPrefix("/"),
              spParts.count >= 3,
              !spParts.dropFirst().contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }) else {
            throw HelperError.message("invalid ephemeral_files_to_shred path '\(sp)'")
        }
        if let shredRoot = normalizedShredRoot {
            guard sp.hasPrefix(shredRoot + "/") else {
                throw HelperError.message("ephemeral_files_to_shred path '\(sp)' escapes ephemeral_shred_root '\(shredRoot)'")
            }
        }
        guard !immutablePaths.contains(sp) else {
            throw HelperError.message("ephemeral_files_to_shred must never target immutable artifact '\(sp)'")
        }
        guard seenShredPaths.insert(sp).inserted else {
            throw HelperError.message("duplicate path '\(sp)' in ephemeral_files_to_shred")
        }
    }

    var pinnedFiles: [PinnedRegularFile] = []
    var serialHandle: FileHandle? = nil
    var createdSerialTarget: (parentFd: Int32, leafName: String)? = nil
    do {
        let requireRootImmutable = input.require_root_owned_immutable ?? true
        let pinnedKernel = try pinRequiredArtifact(
            path: input.kernel.path,
            label: "kernel",
            requireRootOwned: requireRootImmutable,
            expectedSize: input.kernel.expected_size_bytes,
            expectedDev: input.kernel.expected_dev,
            expectedIno: input.kernel.expected_ino
        )
        pinnedFiles.append(pinnedKernel)
        let pinnedInitrd = try pinRequiredArtifact(
            path: input.initrd.path,
            label: "initrd",
            requireRootOwned: requireRootImmutable,
            expectedSize: input.initrd.expected_size_bytes,
            expectedDev: input.initrd.expected_dev,
            expectedIno: input.initrd.expected_ino
        )
        pinnedFiles.append(pinnedInitrd)
        let pinnedRootfs = try pinRequiredArtifact(
            path: input.rootfs.path,
            label: "rootfs",
            requireRootOwned: requireRootImmutable,
            expectedSize: input.rootfs.expected_size_bytes,
            expectedDev: input.rootfs.expected_dev,
            expectedIno: input.rootfs.expected_ino,
            strictUpperBoundBytes: maxRootfsBytes
        )
        pinnedFiles.append(pinnedRootfs)

        let config = VZVirtualMachineConfiguration()
        config.platform = VZGenericPlatformConfiguration()
        config.cpuCount = input.cpu_count
        config.memorySize = input.memory_bytes

        let bootLoader = VZLinuxBootLoader(kernelURL: pinnedKernel.url)
        bootLoader.initialRamdiskURL = pinnedInitrd.url
        bootLoader.commandLine = input.kernel_cmdline
        config.bootLoader = bootLoader

        var storageDevices: [VZStorageDeviceConfiguration] = []
        let rootAttachment = try VZDiskImageStorageDeviceAttachment(url: pinnedRootfs.url, readOnly: true)
        try pinnedRootfs.verifyUnchangedAtPath(label: "rootfs")
        storageDevices.append(VZVirtioBlockDeviceConfiguration(attachment: rootAttachment))

        if let scratch = input.scratch {
            let pinnedScratch = try pinRequiredArtifact(
                path: scratch.path,
                label: "scratch",
                requireRootOwned: false,
                expectedSize: scratch.expected_size_bytes,
                expectedDev: scratch.expected_dev,
                expectedIno: scratch.expected_ino
            )
            pinnedFiles.append(pinnedScratch)
            let scratchAttachment = try VZDiskImageStorageDeviceAttachment(
                url: pinnedScratch.url,
                readOnly: scratch.read_only
            )
            try pinnedScratch.verifyUnchangedAtPath(label: "scratch")
            storageDevices.append(VZVirtioBlockDeviceConfiguration(attachment: scratchAttachment))
        }

        if let cred = input.credential_disk {
            let pinnedCred = try pinRequiredArtifact(
                path: cred.path,
                label: "credential_disk",
                requireRootOwned: false,
                expectedSize: cred.expected_size_bytes,
                expectedDev: cred.expected_dev,
                expectedIno: cred.expected_ino
            )
            pinnedFiles.append(pinnedCred)
            let credAttachment = try VZDiskImageStorageDeviceAttachment(
                url: pinnedCred.url,
                readOnly: cred.read_only
            )
            try pinnedCred.verifyUnchangedAtPath(label: "credential_disk")
            storageDevices.append(VZVirtioBlockDeviceConfiguration(attachment: credAttachment))
        }

        if let seed = input.seed_disk {
            let pinnedSeed = try pinRequiredArtifact(
                path: seed.path,
                label: "seed_disk",
                requireRootOwned: false,
                expectedSize: seed.expected_size_bytes,
                expectedDev: seed.expected_dev,
                expectedIno: seed.expected_ino,
                strictUpperBoundBytes: maxSeedDiskBytes + 1
            )
            pinnedFiles.append(pinnedSeed)
            let seedAttachment = try VZDiskImageStorageDeviceAttachment(
                url: pinnedSeed.url,
                readOnly: true
            )
            try pinnedSeed.verifyUnchangedAtPath(label: "seed_disk")
            storageDevices.append(VZVirtioBlockDeviceConfiguration(attachment: seedAttachment))
        }

        config.storageDevices = storageDevices
        config.socketDevices = [VZVirtioSocketDeviceConfiguration()]
        config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        config.directorySharingDevices = []
        config.audioDevices = []
        config.serialPorts = []
        var consoleCount = 0
        if #available(macOS 13.0, *) {
            config.consoleDevices = []
            consoleCount = config.consoleDevices.count
        }

        if attachSerialOutput, let serialPath = input.serial_output_path {
            let parent = try openProtectedParentDirectory(
                serialPath,
                label: "serial_output_path",
                requireRootOwned: false
            )
            let outFd = parent.leafName.withCString {
                openat(parent.fd, $0, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
            }
            guard outFd >= 0 else {
                let saved = errno
                _ = Darwin.close(parent.fd)
                throw HelperError.message("serial_output_path openat(O_CREAT|O_EXCL|O_NOFOLLOW) failed (errno=\(saved))")
            }
            var outSt = stat()
            guard fstat(outFd, &outSt) == 0,
                  (outSt.st_mode & S_IFMT) == S_IFREG,
                  outSt.st_uid == geteuid(),
                  outSt.st_nlink == 1,
                  (outSt.st_mode & 0o077) == 0 else {
                _ = Darwin.close(outFd)
                _ = parent.leafName.withCString { unlinkat(parent.fd, $0, 0) }
                _ = Darwin.close(parent.fd)
                throw HelperError.message("serial_output_path must be an owner-private regular file")
            }
            createdSerialTarget = (parentFd: parent.fd, leafName: parent.leafName)
            let writeHandle = FileHandle(fileDescriptor: outFd, closeOnDealloc: true)
            serialHandle = writeHandle
            let serialConfig = VZVirtioConsoleDeviceSerialPortConfiguration()
            // Strictly write-only guest serial capture: nil reading handle prevents interactive stdin.
            serialConfig.attachment = VZFileHandleSerialPortAttachment(
                fileHandleForReading: nil,
                fileHandleForWriting: writeHandle
            )
            config.serialPorts = [serialConfig]
        }

        if input.network_profile == "apple_nat" {
            let nic = VZVirtioNetworkDeviceConfiguration()
            nic.attachment = VZNATNetworkDeviceAttachment()
            config.networkDevices = [nic]
        } else {
            config.networkDevices = []
        }

        guard config.directorySharingDevices.isEmpty, consoleCount == 0 else {
            throw HelperError.message("forbidden device attachment present after construction")
        }

        try config.validate()
        try pinnedKernel.verifyUnchangedAtPath(label: "kernel")
        try pinnedInitrd.verifyUnchangedAtPath(label: "initrd")
        try pinnedRootfs.verifyUnchangedAtPath(label: "rootfs")

        if let created = createdSerialTarget {
            _ = Darwin.close(created.parentFd)
            createdSerialTarget = nil
        }

        return PreparedVmConfiguration(
            input: input,
            hostArch: hostArch,
            vzConfig: config,
            pinnedFiles: pinnedFiles,
            serialOutputHandle: serialHandle,
            consoleCount: consoleCount
        )
    } catch {
        if let handle = serialHandle {
            try? handle.close()
        }
        if let created = createdSerialTarget {
            _ = created.leafName.withCString { unlinkat(created.parentFd, $0, 0) }
            _ = Darwin.close(created.parentFd)
        }
        for pinned in pinnedFiles {
            pinned.closeHandle()
        }
        throw error
    }
}

private func validateConfigurationFixture(at configPath: String) throws -> ValidationReport {
    let prepared = try buildAndValidateConfiguration(at: configPath, attachSerialOutput: false)
    defer { prepared.releaseResources() }
    return ValidationReport(
        schema_version: 1,
        valid: true,
        vz_validated: true,
        architecture: prepared.hostArch,
        network_profile: prepared.input.network_profile,
        directory_sharing_devices: prepared.vzConfig.directorySharingDevices.count,
        console_devices: prepared.consoleCount,
        vsock_devices: prepared.vzConfig.socketDevices.count,
        entropy_devices: prepared.vzConfig.entropyDevices.count,
        vsock_port: prepared.input.vsock_port,
        vsock_bridge_configured: prepared.input.vsock_bridge_socket_path != nil,
        seed_disk_attached: prepared.input.seed_disk != nil
    )
}

/// Best-effort zero-overwrites and unlinks owner-private ephemeral files
/// strictly scoped under `shredRoot` on helper exit, refusing immutable
/// kernel/initrd/rootfs/helper artifacts and symlinks.
///
/// Note: on APFS copy-on-write volumes, in-place zero overwrite is best-effort
/// hygiene rather than physical media erasure; callers must keep sensitive
/// material ephemeral and owner-private inside the dedicated per-run root.
private func shredEphemeralFiles(
    _ paths: [String],
    shredRoot: String?,
    protectedImmutableIdentities: [(UInt64, UInt64)],
    protectedImmutablePaths: Set<String>
) -> Int {
    guard !paths.isEmpty, let rawRoot = shredRoot else { return 0 }
    let normalizedRoot = rawRoot.hasSuffix("/") && rawRoot.count > 1
        ? String(rawRoot.dropLast())
        : rawRoot
    // Verify the dedicated per-run shred root itself is real, non-symlink, and protected.
    let rootProbeFd = normalizedRoot.withCString {
        open($0, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    }
    guard rootProbeFd >= 0 else { return 0 }
    var rootSt = stat()
    let rootValid = fstat(rootProbeFd, &rootSt) == 0
        && (rootSt.st_mode & S_IFMT) == S_IFDIR
        && rootSt.st_uid == geteuid()
        && (rootSt.st_mode & 0o022) == 0
        && ((try? resolveDescriptorPath(rootProbeFd, label: "ephemeral_shred_root")) == normalizedRoot)
    _ = Darwin.close(rootProbeFd)
    guard rootValid else { return 0 }

    let zeroChunk = [UInt8](repeating: 0, count: 65536)
    var shredded = 0
    for path in paths {
        guard path.hasPrefix(normalizedRoot + "/") else { continue }
        guard !protectedImmutablePaths.contains(path) else { continue }
        guard let parent = try? openProtectedParentDirectory(
            path,
            label: "ephemeral_shred",
            requireRootOwned: false
        ) else {
            continue
        }
        defer { _ = Darwin.close(parent.fd) }
        guard parent.path == normalizedRoot || parent.path.hasPrefix(normalizedRoot + "/") else {
            continue
        }
        let fd = parent.leafName.withCString {
            openat(parent.fd, $0, O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        }
        if fd < 0 { continue }
        var st = stat()
        let ok = fstat(fd, &st) == 0
            && (st.st_mode & S_IFMT) == S_IFREG
            && st.st_uid == geteuid()
            && st.st_nlink == 1
            && (st.st_mode & 0o022) == 0
        if ok {
            let dev = UInt64(bitPattern: Int64(st.st_dev))
            let ino = UInt64(st.st_ino)
            let isImmutable = protectedImmutableIdentities.contains { $0.0 == dev && $0.1 == ino }
            if !isImmutable {
                var remaining = Int64(max(0, st.st_size))
                let seekOk = lseek(fd, 0, SEEK_SET) == 0
                var writeFailed = !seekOk
                if seekOk {
                    zeroChunk.withUnsafeBytes { rawBuf in
                        guard let base = rawBuf.baseAddress else {
                            writeFailed = true
                            return
                        }
                        while remaining > 0 {
                            let toWrite = Int(min(Int64(zeroChunk.count), remaining))
                            let written = Darwin.write(fd, base, toWrite)
                            if written < 0 {
                                if errno == EINTR { continue }
                                writeFailed = true
                                break
                            }
                            if written == 0 {
                                writeFailed = true
                                break
                            }
                            remaining -= Int64(written)
                        }
                    }
                }
                let fullyOverwritten = !writeFailed && remaining == 0
                if fullyOverwritten {
                    _ = fsync(fd)
                }
                var preUnlinkSt = stat()
                let sameTarget = parent.leafName.withCString {
                    fstatat(parent.fd, $0, &preUnlinkSt, AT_SYMLINK_NOFOLLOW)
                } == 0
                    && UInt64(bitPattern: Int64(preUnlinkSt.st_dev)) == dev
                    && UInt64(preUnlinkSt.st_ino) == ino
                _ = Darwin.close(fd)
                if sameTarget, parent.leafName.withCString({ unlinkat(parent.fd, $0, 0) }) == 0 {
                    if fullyOverwritten {
                        shredded += 1
                    }
                }
                continue
            }
        }
        _ = Darwin.close(fd)
    }
    return shredded
}

private final class HelperVmDelegate: NSObject, VZVirtualMachineDelegate {
    private let onStopped: (Error?) -> Void

    init(onStopped: @escaping (Error?) -> Void) {
        self.onStopped = onStopped
    }

    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        onStopped(nil)
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        onStopped(error)
    }
}

/// Both validation and bind require a fresh leaf in a private, pinned directory.
private func openBridgeParent(_ path: String) throws -> VerifiedParentDir {
    let parent = try openProtectedParentDirectory(
        path, label: "vsock_bridge_socket_path", requireRootOwned: false
    )
    var st = stat()
    // Darwin interprets slash as a byte even when Swift groups it with a combining mark.
    guard !parent.leafName.utf8.contains(0x2f),
          fstat(parent.fd, &st) == 0, st.st_uid == geteuid(), st.st_mode & 0o7777 == 0o700,
          lstat(path, &st) == -1, errno == ENOENT,
          fstatat(parent.fd, parent.leafName, &st, AT_SYMLINK_NOFOLLOW) == -1, errno == ENOENT else {
        Darwin.close(parent.fd)
        throw HelperError.message("vsock bridge requires an absent socket in an owner-private 0700 directory")
    }
    return parent
}

/// All mutable bridge state belongs to vzLifecycleQueue. Only the two blocking
/// byte pumps run elsewhere. shutdown wakes both before their descriptors close.
private final class VsockUnixBridge {
    private let parent: VerifiedParentDir
    private let device: VZVirtioSocketDevice
    private let port: UInt32
    private let failed: () -> Void
    private var listener: DispatchSourceRead?
    private var bound: stat?
    private var active: Session?

    private final class Session {
        let host: Int32
        var guest: VZVirtioSocketConnection?

        init(_ host: Int32) { self.host = host }

        func interrupt() {
            Darwin.shutdown(host, SHUT_RDWR)
            if let guest { Darwin.shutdown(guest.fileDescriptor, SHUT_RDWR) }
        }

        deinit {
            Darwin.close(host)
            guest?.close()
        }
    }

    init(path: String, device: VZVirtioSocketDevice, port: UInt32, failed: @escaping () -> Void) throws {
        self.device = device
        self.port = port
        self.failed = failed
        parent = try openBridgeParent(path)
        do {
            try start(path)
        } catch {
            stop()
            throw error
        }
    }

    deinit {
        stop()
        Darwin.close(parent.fd)
    }

    private static func configure(_ fd: Int32, nonblocking: Bool = false) -> Bool {
        var on: Int32 = 1
        let flags = fcntl(fd, F_GETFL)
        return flags >= 0 && fcntl(fd, F_SETFD, FD_CLOEXEC) == 0
            && fcntl(fd, F_SETFL, nonblocking ? flags | O_NONBLOCK : flags & ~O_NONBLOCK) == 0
            && setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout.size(ofValue: on))) == 0
    }

    private func start(_ path: String) throws {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw HelperError.message("vsock bridge socket creation failed") }
        defer { if listener == nil { Darwin.close(fd) } }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bytes = Array(path.utf8) + [0]
        guard bytes.count <= MemoryLayout.size(ofValue: address.sun_path),
              Self.configure(fd, nonblocking: true) else {
            throw HelperError.message("vsock bridge socket configuration failed")
        }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard result == 0 else { throw HelperError.message("vsock bridge bind failed (errno=\(errno))") }
        var st = stat()
        guard fstatat(parent.fd, parent.leafName, &st, AT_SYMLINK_NOFOLLOW) == 0,
              st.st_mode & S_IFMT == S_IFSOCK, st.st_uid == geteuid() else {
            throw HelperError.message("vsock bridge socket identity check failed")
        }
        bound = st
        var current = stat()
        guard fchmodat(parent.fd, parent.leafName, 0o600, AT_SYMLINK_NOFOLLOW) == 0,
              lstat(path, &current) == 0, current.st_dev == st.st_dev, current.st_ino == st.st_ino,
              current.st_mode & 0o7777 == 0o600, current.st_uid == geteuid(),
              listen(fd, 1) == 0 else {
            throw HelperError.message("vsock bridge permissions or listen failed (errno=\(errno))")
        }
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: vzLifecycleQueue)
        source.setCancelHandler { Darwin.close(fd) }
        source.setEventHandler { [weak self] in self?.acceptClient(fd) }
        listener = source
        source.resume()
    }

    func stop() {
        listener?.cancel()
        if let active {
            active.interrupt()
            listener?.resume() // balance the suspension during connect/relay
            self.active = nil
        }
        listener = nil
        var st = stat()
        if let bound, fstatat(parent.fd, parent.leafName, &st, AT_SYMLINK_NOFOLLOW) == 0,
           st.st_dev == bound.st_dev, st.st_ino == bound.st_ino, st.st_mode & S_IFMT == S_IFSOCK {
            _ = unlinkat(parent.fd, parent.leafName, 0)
        }
        bound = nil
    }

    private func acceptClient(_ fd: Int32) {
        guard let listener, active == nil else { return }
        let host = Darwin.accept(fd, nil, nil)
        guard host >= 0 else {
            if errno != EAGAIN && errno != EINTR && errno != ECONNABORTED {
                stop()
                failed()
            }
            return
        }
        var uid = uid_t.max
        var gid = gid_t.max
        guard getpeereid(host, &uid, &gid) == 0, uid == geteuid(), Self.configure(host) else {
            Darwin.close(host)
            return
        }
        listener.suspend()
        let session = Session(host)
        active = session
        vzLifecycleQueue.asyncAfter(deadline: .now() + .seconds(10)) { [weak self, weak session] in
            if let session, session.guest == nil { self?.complete(session) }
        }
        device.connect(toPort: port) { [weak self, weak session] result in
            guard let self, let session, self.active === session else { return }
            guard case .success(let connection) = result, Self.configure(connection.fileDescriptor) else {
                self.complete(session)
                return
            }
            session.guest = connection
            let guest = connection.fileDescriptor
            let pumps = DispatchGroup()
            for (input, output) in [(host, guest), (guest, host)] {
                DispatchQueue.global().async(group: pumps) {
                    Self.relay(input, output)
                }
            }
            // Retain the VZ connection (which owns its FD) and host FD until
            // both pumps return, including when stop interrupts a blocked write.
            pumps.notify(queue: vzLifecycleQueue) { [weak self] in self?.complete(session) }
        }
    }

    private func complete(_ session: Session) {
        guard active === session else { return }
        active = nil
        listener?.resume()
    }

    private static func relay(_ input: Int32, _ output: Int32) {
        var buffer = [UInt8](repeating: 0, count: 32 * 1024)
        while true {
            let count = Darwin.read(input, &buffer, buffer.count)
            if count < 0 && errno == EINTR { continue }
            if count == 0 {
                Darwin.shutdown(output, SHUT_WR)
                return
            }
            guard count > 0 else { break }
            let sent = buffer.withUnsafeBytes { bytes -> Bool in
                var offset = 0
                while offset < count {
                    let n = Darwin.write(output, bytes.baseAddress?.advanced(by: offset), count - offset)
                    if n < 0 && errno == EINTR { continue }
                    guard n > 0 else { return false }
                    offset += n
                }
                return true
            }
            if !sent { break }
        }
        Darwin.shutdown(input, SHUT_RDWR)
        Darwin.shutdown(output, SHUT_RDWR)
    }
}

private func runBootLifecycle(at configPath: String) -> Int32 {
    let prepared: PreparedVmConfiguration
    do {
        prepared = try vzLifecycleQueue.sync {
            try buildAndValidateConfiguration(at: configPath, attachSerialOutput: true)
        }
    } catch {
        fputs("mars-darwin-vm boot validation failed: \(error)\n", stderr)
        return 2
    }

    var immutablePaths: Set<String> = [
        prepared.input.kernel.path,
        prepared.input.initrd.path,
        prepared.input.rootfs.path,
    ]
    var immutableIds: [(UInt64, UInt64)] = prepared.pinnedFiles.prefix(3).map { ($0.dev, $0.ino) }
    if let selfExecPath = Bundle.main.executablePath {
        immutablePaths.insert(selfExecPath)
        var selfSt = stat()
        if selfExecPath.withCString({ stat($0, &selfSt) }) == 0 {
            immutableIds.append((UInt64(bitPattern: Int64(selfSt.st_dev)), UInt64(selfSt.st_ino)))
        }
    }
    let shredPaths = prepared.input.ephemeral_files_to_shred ?? []
    let shredRoot = prepared.input.ephemeral_shred_root
    let rawGrace = prepared.input.graceful_shutdown_timeout_secs ?? 10
    let maxFreezeSecs = prepared.input.max_freeze_secs ?? 300
    let destructiveStopWatchdogMarginSecs: Int = 5

    let arch = prepared.hostArch
    let netProfile = prepared.input.network_profile
    let doneSem = DispatchSemaphore(value: 0)
    var exitCode: Int32 = 0
    var finished = false
    var stopRequested = false
    var vmStopIssued = false
    var pendingThawRequested = false
    var pendingStopCode: Int32? = nil
    var pendingStopReason: String? = nil
    var pendingTeardownClass: String? = nil
    var stopFallbackTimer: DispatchSourceTimer? = nil
    var stopRetryTimer: DispatchSourceTimer? = nil
    var runtimeDeadlineTimer: DispatchSourceTimer? = nil
    var freezeDeadlineTimer: DispatchSourceTimer? = nil
    var hardExitWatchdog: DispatchSourceTimer? = nil
    var hardExitWatchdogDeadline: DispatchTime? = nil
    let supervisionQueue = DispatchQueue(label: "dev.meta-develop.mars.darwin-vm.supervision")

    // Ignore SIGPIPE so a dead parent custodian's closed stdout pipe never kills
    // the helper before bounded stop and ephemeral shredding complete.
    signal(SIGPIPE, SIG_IGN)
    // Ignore default SIGTERM/SIGINT/SIGUSR1/SIGUSR2 so DispatchSource drives bounded lifecycle transitions.
    signal(SIGTERM, SIG_IGN)
    signal(SIGINT, SIG_IGN)
    signal(SIGUSR1, SIG_IGN)
    signal(SIGUSR2, SIG_IGN)

    var bridge: VsockUnixBridge?

    func closeBridge() {
        bridge?.stop()
        bridge = nil
    }

    func finishOnce(code: Int32, reason: String, teardownClass: String) {
        if finished { return }
        finished = true
        closeBridge()
        exitCode = code
        stopFallbackTimer?.cancel()
        stopFallbackTimer = nil
        stopRetryTimer?.cancel()
        stopRetryTimer = nil
        runtimeDeadlineTimer?.cancel()
        runtimeDeadlineTimer = nil
        freezeDeadlineTimer?.cancel()
        freezeDeadlineTimer = nil
        hardExitWatchdog?.cancel()
        hardExitWatchdog = nil
        hardExitWatchdogDeadline = nil
        prepared.releaseResources()
        // Always shred ephemeral files BEFORE writing any stdout event so EPIPE
        // or a stalled parent pipe can never prevent cleanup.
        let shreddedCount = shredEphemeralFiles(
            shredPaths,
            shredRoot: shredRoot,
            protectedImmutableIdentities: immutableIds,
            protectedImmutablePaths: immutablePaths
        )
        let ev = LifecycleEvent(
            schema_version: 1,
            event: "stopped",
            architecture: arch,
            network_profile: netProfile,
            reason: reason,
            shredded_files: shreddedCount,
            teardown_class: teardownClass
        )
        try? writeJSON(ev)
        doneSem.signal()
    }

    // Construct VZVirtualMachine and bind delegate strictly on vzLifecycleQueue.
    let delegate = HelperVmDelegate { err in
        if let err {
            finishOnce(
                code: 1,
                reason: "vm stopped with error: \(err)",
                teardownClass: pendingTeardownClass ?? "guest_crash"
            )
        } else if let stopReason = pendingStopReason {
            finishOnce(
                code: pendingStopCode ?? 0,
                reason: "\(stopReason); guest_stopped",
                teardownClass: pendingTeardownClass ?? "operator_cancellation"
            )
        } else {
            finishOnce(code: 0, reason: "guest_stopped", teardownClass: "normal_exit")
        }
    }
    let vm: VZVirtualMachine = vzLifecycleQueue.sync {
        let instance = VZVirtualMachine(configuration: prepared.vzConfig, queue: vzLifecycleQueue)
        instance.delegate = delegate
        return instance
    }

    func armHardExitWatchdog(code: Int32, delaySecs: Int) {
        let candidate = DispatchTime.now() + .seconds(delaySecs)
        if let existing = hardExitWatchdogDeadline, candidate >= existing {
            // Never postpone an already-armed watchdog deadline; repeated stop retries
            // must remain strictly bounded by the earliest deadline.
            return
        }
        hardExitWatchdog?.cancel()
        let wd = DispatchSource.makeTimerSource(queue: supervisionQueue)
        wd.schedule(deadline: candidate)
        wd.setEventHandler {
            // Destructive vm.stop hung past bounded deadline; shred ephemeral
            // files and exit unconditionally without blocking.
            _ = shredEphemeralFiles(
                shredPaths,
                shredRoot: shredRoot,
                protectedImmutableIdentities: immutableIds,
                protectedImmutablePaths: immutablePaths
            )
            _exit(code)
        }
        hardExitWatchdog = wd
        hardExitWatchdogDeadline = candidate
        wd.resume()
    }

    func scheduleStopRetryOnQueue() {
        if finished || stopRetryTimer != nil { return }
        let retry = DispatchSource.makeTimerSource(queue: vzLifecycleQueue)
        retry.schedule(deadline: .now() + .milliseconds(50))
        retry.setEventHandler {
            stopRetryTimer?.cancel()
            stopRetryTimer = nil
            advanceStopOnQueue()
        }
        stopRetryTimer = retry
        retry.resume()
    }

    func issueDestructiveStopOnQueue(reason: String, code: Int32, teardownClass: String) {
        if finished { return }
        if vm.state == .stopped || vm.state == .error {
            finishOnce(code: code, reason: reason, teardownClass: teardownClass)
            return
        }
        guard vm.canStop else {
            // VM is in a transitional state (.pausing/.resuming/.stopping); wait and re-check
            // rather than shredding ephemeral seed files while the VM is still alive.
            scheduleStopRetryOnQueue()
            return
        }
        if vmStopIssued { return }
        vmStopIssued = true
        vm.stop { stopErr in
            vmStopIssued = false
            if finished { return }
            if let stopErr {
                if vm.state == .stopped || vm.state == .error {
                    finishOnce(
                        code: 1,
                        reason: "\(reason); destructive stop error: \(stopErr)",
                        teardownClass: teardownClass
                    )
                } else {
                    // Never shred ephemeral files while VM has not actually stopped; retry until
                    // stopped or hardExitWatchdog expires.
                    scheduleStopRetryOnQueue()
                }
            } else {
                finishOnce(
                    code: code,
                    reason: "\(reason); destructive stop completed",
                    teardownClass: teardownClass
                )
            }
        }
    }

    func advanceStopOnQueue() {
        guard !finished, stopRequested else { return }
        let reason = pendingStopReason ?? "stop"
        let code = pendingStopCode ?? 1
        let teardownClass = pendingTeardownClass ?? "operator_cancellation"

        switch vm.state {
        case .stopped, .error:
            finishOnce(code: code, reason: reason, teardownClass: teardownClass)
        case .pausing, .resuming, .stopping, .starting:
            // Transitional VZ state: never shred seed files early; poll until state settles.
            scheduleStopRetryOnQueue()
        case .paused:
            // Paused VMs cannot process ACPI power requests; invoke destructive stop directly.
            stopFallbackTimer?.cancel()
            stopFallbackTimer = nil
            issueDestructiveStopOnQueue(reason: reason, code: code, teardownClass: teardownClass)
        case .running:
            if stopFallbackTimer == nil {
                let timer = DispatchSource.makeTimerSource(queue: vzLifecycleQueue)
                timer.schedule(deadline: .now() + .seconds(Int(rawGrace)))
                timer.setEventHandler {
                    stopFallbackTimer?.cancel()
                    stopFallbackTimer = nil
                    issueDestructiveStopOnQueue(reason: reason, code: code, teardownClass: teardownClass)
                }
                stopFallbackTimer = timer
                timer.resume()

                if vm.canRequestStop {
                    do {
                        try vm.requestStop()
                    } catch {
                        timer.cancel()
                        stopFallbackTimer = nil
                        armHardExitWatchdog(code: code, delaySecs: destructiveStopWatchdogMarginSecs)
                        issueDestructiveStopOnQueue(reason: reason, code: code, teardownClass: teardownClass)
                    }
                } else {
                    timer.cancel()
                    stopFallbackTimer = nil
                    armHardExitWatchdog(code: code, delaySecs: destructiveStopWatchdogMarginSecs)
                    issueDestructiveStopOnQueue(reason: reason, code: code, teardownClass: teardownClass)
                }
            }
        default:
            // Covers newer transitional states (e.g. .saving/.restoring on macOS 14+) without
            // assuming the VM has stopped or shredding ephemeral seed files early.
            scheduleStopRetryOnQueue()
        }
    }

    func initiateStop(reason: String, code: Int32, teardownClass: String) {
        vzLifecycleQueue.async {
            if finished || stopRequested { return }
            stopRequested = true
            closeBridge()
            pendingThawRequested = false
            pendingStopCode = code
            pendingStopReason = reason
            pendingTeardownClass = teardownClass
            freezeDeadlineTimer?.cancel()
            freezeDeadlineTimer = nil
            let ev = LifecycleEvent(
                schema_version: 1,
                event: "stopping",
                architecture: arch,
                network_profile: netProfile,
                reason: reason,
                shredded_files: nil,
                teardown_class: teardownClass
            )
            try? writeJSON(ev)

            armHardExitWatchdog(
                code: code,
                delaySecs: Int(rawGrace) + destructiveStopWatchdogMarginSecs
            )
            advanceStopOnQueue()
        }
    }

    func openBridge() -> Bool {
        guard let path = prepared.input.vsock_bridge_socket_path,
              let port = prepared.input.vsock_port else { return true }
        do {
            guard let device = vm.socketDevices.first as? VZVirtioSocketDevice else {
                throw HelperError.message("missing VZVirtioSocketDevice")
            }
            bridge = try VsockUnixBridge(path: path, device: device, port: port) {
                initiateStop(reason: "vsock_bridge_accept_failed", code: 1, teardownClass: "helper_lost")
            }
            return true
        } catch {
            initiateStop(reason: "vsock_bridge_failed: \(error)", code: 1, teardownClass: "helper_lost")
            return false
        }
    }

    func initiateThawOnQueue() {
        if finished || stopRequested { return }
        if vm.state == .pausing {
            // Remember thaw request arriving mid-pause rather than dropping it silently.
            pendingThawRequested = true
            return
        }
        guard vm.state == .paused, vm.canResume else { return }
        pendingThawRequested = false
        // Keep freezeDeadlineTimer armed until vm.resume succeeds so a hung resume
        // still escalates cleanly to freeze_abandoned.
        vm.resume { result in
            if finished { return }
            if stopRequested {
                advanceStopOnQueue()
                return
            }
            switch result {
            case .success:
                freezeDeadlineTimer?.cancel()
                freezeDeadlineTimer = nil
                guard openBridge() else { return }
                let ev = LifecycleEvent(
                    schema_version: 1,
                    event: "thawed",
                    architecture: arch,
                    network_profile: netProfile,
                    reason: "sigusr2_thaw",
                    shredded_files: nil,
                    teardown_class: nil
                )
                try? writeJSON(ev)
            case .failure(let resumeErr):
                fputs("mars-darwin-vm failed to resume VM: \(resumeErr)\n", stderr)
                initiateStop(
                    reason: "thaw_failed: \(resumeErr)",
                    code: 1,
                    teardownClass: "freeze_abandoned"
                )
            }
        }
    }

    func initiateFreeze() {
        vzLifecycleQueue.async {
            if finished || stopRequested { return }
            guard vm.state == .running, vm.canPause else {
                let ev = LifecycleEvent(
                    schema_version: 1,
                    event: "freeze_failed",
                    architecture: arch,
                    network_profile: netProfile,
                    reason: "vm_not_pausable_state",
                    shredded_files: nil,
                    teardown_class: nil
                )
                try? writeJSON(ev)
                return
            }
            pendingThawRequested = false
            closeBridge()
            vm.pause { result in
                if finished { return }
                if stopRequested {
                    advanceStopOnQueue()
                    return
                }
                switch result {
                case .success:
                    let fTimer = DispatchSource.makeTimerSource(queue: vzLifecycleQueue)
                    fTimer.schedule(deadline: .now() + .seconds(Int(maxFreezeSecs)))
                    fTimer.setEventHandler {
                        initiateStop(
                            reason: "freeze_deadline_exceeded",
                            code: 125,
                            teardownClass: "freeze_abandoned"
                        )
                    }
                    freezeDeadlineTimer?.cancel()
                    freezeDeadlineTimer = fTimer
                    fTimer.resume()
                    let ev = LifecycleEvent(
                        schema_version: 1,
                        event: "frozen",
                        architecture: arch,
                        network_profile: netProfile,
                        reason: "sigusr1_freeze",
                        shredded_files: nil,
                        teardown_class: nil
                    )
                    try? writeJSON(ev)
                    if pendingThawRequested {
                        initiateThawOnQueue()
                    }
                case .failure(let pauseErr):
                    guard openBridge() else { return }
                    fputs("mars-darwin-vm failed to pause VM: \(pauseErr)\n", stderr)
                    let ev = LifecycleEvent(
                        schema_version: 1,
                        event: "freeze_failed",
                        architecture: arch,
                        network_profile: netProfile,
                        reason: "pause_failed: \(pauseErr)",
                        shredded_files: nil,
                        teardown_class: nil
                    )
                    try? writeJSON(ev)
                }
            }
        }
    }

    func initiateThaw() {
        vzLifecycleQueue.async {
            initiateThawOnQueue()
        }
    }

    let sigTermSrc = DispatchSource.makeSignalSource(signal: SIGTERM, queue: supervisionQueue)
    sigTermSrc.setEventHandler {
        initiateStop(reason: "sigterm", code: 143, teardownClass: "operator_cancellation")
    }
    sigTermSrc.resume()

    let sigIntSrc = DispatchSource.makeSignalSource(signal: SIGINT, queue: supervisionQueue)
    sigIntSrc.setEventHandler {
        initiateStop(reason: "sigint", code: 130, teardownClass: "operator_cancellation")
    }
    sigIntSrc.resume()

    let sigUsr1Src = DispatchSource.makeSignalSource(signal: SIGUSR1, queue: supervisionQueue)
    sigUsr1Src.setEventHandler { initiateFreeze() }
    sigUsr1Src.resume()

    let sigUsr2Src = DispatchSource.makeSignalSource(signal: SIGUSR2, queue: supervisionQueue)
    sigUsr2Src.setEventHandler { initiateThaw() }
    sigUsr2Src.resume()

    let parentPid = getppid()
    var parentWatchSrc: DispatchSourceProcess? = nil
    if parentPid <= 1 {
        initiateStop(reason: "parent_already_exited", code: 1, teardownClass: "helper_lost")
    } else {
        let pSrc = DispatchSource.makeProcessSource(
            identifier: parentPid,
            eventMask: .exit,
            queue: supervisionQueue
        )
        pSrc.setEventHandler {
            initiateStop(reason: "parent_exited", code: 1, teardownClass: "helper_lost")
        }
        parentWatchSrc = pSrc
        pSrc.resume()
        if getppid() != parentPid {
            initiateStop(reason: "parent_exited", code: 1, teardownClass: "helper_lost")
        }
    }

    // Schedule optional runtime deadline and start VM strictly on vzLifecycleQueue
    // so runtimeDeadlineTimer has single-queue ownership (zero data race).
    vzLifecycleQueue.async {
        if finished || stopRequested { return }
        if let maxRt = prepared.input.max_runtime_secs {
            let rtTimer = DispatchSource.makeTimerSource(queue: vzLifecycleQueue)
            rtTimer.schedule(deadline: .now() + .seconds(Int(maxRt)))
            rtTimer.setEventHandler {
                initiateStop(
                    reason: "max_runtime_exceeded",
                    code: 124,
                    teardownClass: "runtime_timeout"
                )
            }
            runtimeDeadlineTimer = rtTimer
            rtTimer.resume()
        }
        vm.start { result in
            if finished { return }
            switch result {
            case .success:
                if !stopRequested && !openBridge() { return }
                let ev = LifecycleEvent(
                    schema_version: 1,
                    event: "started",
                    architecture: arch,
                    network_profile: netProfile,
                    reason: bridge == nil ? nil : "vsock_bridge_ready",
                    shredded_files: nil,
                    teardown_class: nil
                )
                try? writeJSON(ev)
                if stopRequested {
                    advanceStopOnQueue()
                }
            case .failure(let startErr):
                fputs("mars-darwin-vm failed to start VM: \(startErr)\n", stderr)
                finishOnce(
                    code: 1,
                    reason: "start_failed: \(startErr)",
                    teardownClass: "guest_crash"
                )
            }
        }
    }

    withExtendedLifetime(delegate) {
        doneSem.wait()
    }
    sigTermSrc.cancel()
    sigIntSrc.cancel()
    sigUsr1Src.cancel()
    sigUsr2Src.cancel()
    parentWatchSrc?.cancel()
    return exitCode
}

// Single-queue VZ lifecycle ownership boundary reserved for Phase 5v-b.
// Parent-loss and absolute-deadline supervision remain outside this queue.
private let vzLifecycleQueue = DispatchQueue(
    label: "dev.meta-develop.mars.darwin-vm.vz",
    qos: .userInitiated
)

private func writeJSON<T: Encodable>(_ value: T) throws {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    let data = try encoder.encode(value)
    try FileHandle.standardOutput.write(contentsOf: data)
    try FileHandle.standardOutput.write(contentsOf: Data([0x0A]))
}

private func runMain() -> Int32 {
    signal(SIGPIPE, SIG_IGN)
    let args = Array(CommandLine.arguments.dropFirst())
    if args == ["--version"] {
        print("mars-darwin-vm \(helperVersion)")
        print("min_macos=\(minMacOsVersion)")
        print("arch=\(currentArch())")
        return 0
    }
    if args == ["--preflight-json"] {
        let report = PreflightReport(
            schema_version: 1,
            helper_version: helperVersion,
            min_macos_version: minMacOsVersion,
            arch: currentArch(),
            macos_version: ProcessInfo.processInfo.operatingSystemVersionString,
            macos_build: readSysctlString("kern.osversion"),
            rosetta_translated: probeRosettaTranslation(),
            hv_support: probeHvSupport(),
            vz_supported: VZVirtualMachine.isSupported,
            virtualization_entitlement: probeEntitlementStatus(virtualizationEntitlement),
            forbidden_networking_entitlement: probeEntitlementStatus(forbiddenNetworkingEntitlement),
            boot_implemented: true
        )
        do {
            try writeJSON(report)
            return 0
        } catch {
            fputs("mars-darwin-vm error: \(error)\n", stderr)
            return 1
        }
    }
    if args.count == 2 && args[0] == "--validate-config" {
        do {
            let report = try vzLifecycleQueue.sync {
                try validateConfigurationFixture(at: args[1])
            }
            try writeJSON(report)
            return 0
        } catch {
            fputs("mars-darwin-vm validation failed: \(error)\n", stderr)
            return 2
        }
    }
    if args.count == 2 && args[0] == "--boot-config" {
        return runBootLifecycle(at: args[1])
    }
    fputs(
        "Usage: mars-darwin-vm (--version | --preflight-json | --validate-config PATH | --boot-config PATH)\n",
        stderr
    )
    return 64
}

exit(runMain())
