import Darwin
import Foundation
import Security
import Virtualization

// Dedicated macOS Virtualization.framework helper for MARS (Slice 5-VM Phase 5v-a).
//
// Authority boundary:
// - Owns VZVirtualMachine configuration validation (5v-a) and lifecycle execution (5v-b+).
// - Holds zero repository, provider, credential, or publication authority.
// - Deployment floor: macOS 12.0 (VZGenericPlatformConfiguration + destructive stop).
// - Strictly excludes VirtioFS/directory sharing, shared clipboard, USB, consoles,
//   forwarded agents, host socket mounts, and com.apple.vm.networking.

private let helperVersion = "0.3.0"
private let minMacOsVersion = "12.0"
private let maxRootfsBytes: UInt64 = 5 * 1024 * 1024 * 1024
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

private struct AttachmentInput: Codable {
    let path: String
    let read_only: Bool
    let expected_size_bytes: UInt64?
    let expected_dev: UInt64?
    let expected_ino: UInt64?
}

private struct DeviceGraphConfigInput: Codable {
    let schema_version: Int
    let architecture: String
    let cpu_count: Int
    let memory_bytes: UInt64
    let kernel_path: String
    let initrd_path: String
    let kernel_cmdline: String
    let rootfs: AttachmentInput
    let scratch: AttachmentInput?
    let credential_disk: AttachmentInput?
    let network_profile: String
    let directory_sharing_devices: Int?
    let console_devices: Int?
    let usb_devices: Int?
    let shared_clipboard: Bool?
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
    let fd: Int32
    let dev: UInt64
    let ino: UInt64
    let size: UInt64

    func closeHandle() {
        _ = Darwin.close(fd)
    }

    func verifyUnchangedAtPath(label: String) throws {
        var st = stat()
        let rc = path.withCString { lstat($0, &st) }
        guard rc == 0 else {
            throw HelperError.message("\(label) post-attach lstat failed (errno=\(errno))")
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw HelperError.message("\(label) ceased to be a regular non-symlink file")
        }
        guard UInt64(bitPattern: Int64(st.st_dev)) == dev, UInt64(st.st_ino) == ino, UInt64(max(0, st.st_size)) == size else {
            throw HelperError.message("\(label) file incarnation changed around VZ attachment")
        }
    }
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

private func verifyNoSymlinkAncestors(_ path: String, label: String) throws {
    guard path.hasPrefix("/") else {
        throw HelperError.message("\(label) must be an absolute path")
    }
    let parts = path.split(separator: "/", omittingEmptySubsequences: false)
    guard parts.count >= 2 else {
        throw HelperError.message("\(label) must name a file below /")
    }
    var cursor = ""
    // Check every directory component from root up to the parent directory.
    for index in 1..<(parts.count - 1) {
        let component = parts[index]
        guard !component.isEmpty, component != ".", component != ".." else {
            throw HelperError.message("\(label) contains non-canonical component '\(component)'")
        }
        cursor += "/\(component)"
        var st = stat()
        let rc = cursor.withCString { lstat($0, &st) }
        guard rc == 0 else {
            throw HelperError.message("\(label) ancestor '\(cursor)' lstat failed (errno=\(errno))")
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR else {
            throw HelperError.message("\(label) ancestor '\(cursor)' is not a real non-symlink directory")
        }
    }
    let leaf = parts[parts.count - 1]
    guard !leaf.isEmpty, leaf != ".", leaf != ".." else {
        throw HelperError.message("\(label) has invalid leaf filename")
    }
}

private func pinRegularNonSymlinkFile(
    _ path: String,
    label: String,
    expectedSize: UInt64? = nil,
    expectedDev: UInt64? = nil,
    expectedIno: UInt64? = nil,
    strictUpperBoundBytes: UInt64? = nil
) throws -> PinnedRegularFile {
    try verifyNoSymlinkAncestors(path, label: label)
    let fd = path.withCString { open($0, O_RDONLY | O_NOFOLLOW | O_CLOEXEC) }
    guard fd >= 0 else {
        throw HelperError.message("\(label) open(O_NOFOLLOW) failed (errno=\(errno))")
    }
    var st = stat()
    guard fstat(fd, &st) == 0 else {
        let saved = errno
        _ = Darwin.close(fd)
        throw HelperError.message("\(label) fstat failed (errno=\(saved))")
    }
    guard (st.st_mode & S_IFMT) == S_IFREG else {
        _ = Darwin.close(fd)
        throw HelperError.message("\(label) must be a regular non-symlink file")
    }
    guard st.st_nlink == 1 else {
        _ = Darwin.close(fd)
        throw HelperError.message("\(label) must have a single hard link")
    }
    let actualSize = UInt64(max(0, st.st_size))
    guard actualSize > 0 else {
        _ = Darwin.close(fd)
        throw HelperError.message("\(label) must be non-empty")
    }
    if let limit = strictUpperBoundBytes, actualSize >= limit {
        _ = Darwin.close(fd)
        throw HelperError.message("\(label) size \(actualSize) meets or exceeds ceiling \(limit)")
    }
    if let expected = expectedSize, actualSize != expected {
        _ = Darwin.close(fd)
        throw HelperError.message("\(label) size \(actualSize) does not match expected \(expected)")
    }
    let actualDev = UInt64(bitPattern: Int64(st.st_dev))
    if let dev = expectedDev, actualDev != dev {
        _ = Darwin.close(fd)
        throw HelperError.message("\(label) device identity mismatch")
    }
    if let ino = expectedIno, UInt64(st.st_ino) != ino {
        _ = Darwin.close(fd)
        throw HelperError.message("\(label) inode identity mismatch")
    }
    return PinnedRegularFile(
        url: URL(fileURLWithPath: path, isDirectory: false),
        path: path,
        fd: fd,
        dev: actualDev,
        ino: UInt64(st.st_ino),
        size: actualSize
    )
}

private func validateConfigurationFixture(at configPath: String) throws -> ValidationReport {
    let pinnedConfig = try pinRegularNonSymlinkFile(
        configPath,
        label: "config_file",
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

    var pinnedFiles: [PinnedRegularFile] = []
    defer {
        for pinned in pinnedFiles {
            pinned.closeHandle()
        }
    }

    let pinnedKernel = try pinRegularNonSymlinkFile(input.kernel_path, label: "kernel")
    pinnedFiles.append(pinnedKernel)
    let pinnedInitrd = try pinRegularNonSymlinkFile(input.initrd_path, label: "initrd")
    pinnedFiles.append(pinnedInitrd)
    let pinnedRootfs = try pinRegularNonSymlinkFile(
        input.rootfs.path,
        label: "rootfs",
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
        let pinnedScratch = try pinRegularNonSymlinkFile(
            scratch.path,
            label: "scratch",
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
        let pinnedCred = try pinRegularNonSymlinkFile(
            cred.path,
            label: "credential_disk",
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

    config.storageDevices = storageDevices
    config.socketDevices = [VZVirtioSocketDeviceConfiguration()]
    config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
    config.directorySharingDevices = []
    config.audioDevices = []
    var consoleCount = 0
    if #available(macOS 13.0, *) {
        config.consoleDevices = []
        consoleCount = config.consoleDevices.count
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

    return ValidationReport(
        schema_version: 1,
        valid: true,
        vz_validated: true,
        architecture: hostArch,
        network_profile: input.network_profile,
        directory_sharing_devices: config.directorySharingDevices.count,
        console_devices: consoleCount,
        vsock_devices: config.socketDevices.count,
        entropy_devices: config.entropyDevices.count
    )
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
            boot_implemented: false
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
    fputs(
        "Usage: mars-darwin-vm (--version | --preflight-json | --validate-config PATH)\n",
        stderr
    )
    return 64
}

exit(runMain())
