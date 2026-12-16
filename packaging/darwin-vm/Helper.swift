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
    let virtualization_entitlement: Bool
    let forbidden_networking_entitlement: Bool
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

private func currentArch() -> String {
    #if arch(arm64)
    return "arm64"
    #elseif arch(x86_64)
    return "x86_64"
    #else
    return "unsupported"
    #endif
}

private func readSysctlInt32(_ name: String) -> Result<Int32, Int32> {
    var value: Int32 = 0
    var size = MemoryLayout<Int32>.size
    let rc = name.withCString { cName in
        sysctlbyname(cName, &value, &size, nil, 0)
    }
    if rc == 0 {
        return .success(value)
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
    return String(cString: buffer)
}

private func probeRosettaTranslation() -> String {
    switch readSysctlInt32("sysctl.proc_translated") {
    case .success(0):
        return "native"
    case .success(1):
        return "rosetta_translated"
    case .failure(ENOENT):
        return "native"
    case .success, .failure:
        return "unknown"
    }
}

private func probeHvSupport() -> String {
    switch readSysctlInt32("kern.hv_support") {
    case .success(1):
        return "supported"
    case .success(0):
        return "unsupported"
    case .success, .failure:
        return "unknown"
    }
}

private func hasBooleanEntitlement(_ key: String) -> Bool {
    guard let task = SecTaskCreateFromSelf(nil) else {
        return false
    }
    guard let rawValue = SecTaskCopyValueForEntitlement(task, key as CFString, nil) else {
        return false
    }
    if CFGetTypeID(rawValue) == CFBooleanGetTypeID() {
        return CFBooleanGetValue((rawValue as! CFBoolean))
    }
    return false
}

private func verifyRegularNonSymlinkFile(
    _ path: String,
    label: String,
    expectedSize: UInt64? = nil,
    expectedDev: UInt64? = nil,
    expectedIno: UInt64? = nil,
    strictUpperBoundBytes: UInt64? = nil
) throws -> URL {
    guard path.hasPrefix("/") else {
        throw HelperError.message("\(label) must be an absolute path")
    }
    var st = stat()
    let rc = path.withCString { lstat($0, &st) }
    guard rc == 0 else {
        throw HelperError.message("\(label) lstat failed (errno=\(errno))")
    }
    let fileType = st.st_mode & S_IFMT
    guard fileType == S_IFREG else {
        throw HelperError.message("\(label) must be a regular non-symlink file")
    }
    let actualSize = UInt64(max(0, st.st_size))
    guard actualSize > 0 else {
        throw HelperError.message("\(label) must be non-empty")
    }
    if let limit = strictUpperBoundBytes, actualSize >= limit {
        throw HelperError.message("\(label) size \(actualSize) meets or exceeds ceiling \(limit)")
    }
    if let expected = expectedSize, actualSize != expected {
        throw HelperError.message("\(label) size \(actualSize) does not match expected \(expected)")
    }
    if let dev = expectedDev, UInt64(st.st_dev) != dev {
        throw HelperError.message("\(label) device identity mismatch")
    }
    if let ino = expectedIno, UInt64(st.st_ino) != ino {
        throw HelperError.message("\(label) inode identity mismatch")
    }
    return URL(fileURLWithPath: path, isDirectory: false)
}

@available(macOS 12.0, *)
private func validateConfigurationFixture(at configPath: String) throws -> ValidationReport {
    let configURL = try verifyRegularNonSymlinkFile(
        configPath,
        label: "config_file",
        strictUpperBoundBytes: maxConfigFileBytes
    )
    let rawData = try Data(contentsOf: configURL)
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

    let kernelURL = try verifyRegularNonSymlinkFile(input.kernel_path, label: "kernel")
    let initrdURL = try verifyRegularNonSymlinkFile(input.initrd_path, label: "initrd")
    let rootfsURL = try verifyRegularNonSymlinkFile(
        input.rootfs.path,
        label: "rootfs",
        expectedSize: input.rootfs.expected_size_bytes,
        expectedDev: input.rootfs.expected_dev,
        expectedIno: input.rootfs.expected_ino,
        strictUpperBoundBytes: maxRootfsBytes
    )

    let config = VZVirtualMachineConfiguration()
    config.platform = VZGenericPlatformConfiguration()
    config.cpuCount = input.cpu_count
    config.memorySize = input.memory_bytes

    let bootLoader = VZLinuxBootLoader(kernelURL: kernelURL)
    bootLoader.initialRamdiskURL = initrdURL
    bootLoader.commandLine = input.kernel_cmdline
    config.bootLoader = bootLoader

    var storageDevices: [VZStorageDeviceConfiguration] = []
    let rootAttachment = try VZDiskImageStorageDeviceAttachment(url: rootfsURL, readOnly: true)
    storageDevices.append(VZVirtioBlockDeviceConfiguration(attachment: rootAttachment))

    if let scratch = input.scratch {
        let scratchURL = try verifyRegularNonSymlinkFile(
            scratch.path,
            label: "scratch",
            expectedSize: scratch.expected_size_bytes,
            expectedDev: scratch.expected_dev,
            expectedIno: scratch.expected_ino
        )
        let scratchAttachment = try VZDiskImageStorageDeviceAttachment(
            url: scratchURL,
            readOnly: scratch.read_only
        )
        storageDevices.append(VZVirtioBlockDeviceConfiguration(attachment: scratchAttachment))
    }

    if let cred = input.credential_disk {
        let credURL = try verifyRegularNonSymlinkFile(
            cred.path,
            label: "credential_disk",
            expectedSize: cred.expected_size_bytes,
            expectedDev: cred.expected_dev,
            expectedIno: cred.expected_ino
        )
        let credAttachment = try VZDiskImageStorageDeviceAttachment(
            url: credURL,
            readOnly: cred.read_only
        )
        storageDevices.append(VZVirtioBlockDeviceConfiguration(attachment: credAttachment))
    }

    config.storageDevices = storageDevices
    config.socketDevices = [VZVirtioSocketDeviceConfiguration()]
    config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
    config.directorySharingDevices = []
    config.consoleDevices = []
    config.audioDevices = []

    if input.network_profile == "apple_nat" {
        let nic = VZVirtioNetworkDeviceConfiguration()
        nic.attachment = VZNATNetworkDeviceAttachment()
        config.networkDevices = [nic]
    } else {
        config.networkDevices = []
    }

    guard config.directorySharingDevices.isEmpty, config.consoleDevices.isEmpty else {
        throw HelperError.message("forbidden device attachment present after construction")
    }

    var vzValidated = false
    if VZVirtualMachine.isSupported {
        try config.validate()
        vzValidated = true
    }

    return ValidationReport(
        schema_version: 1,
        valid: true,
        vz_validated: vzValidated,
        architecture: hostArch,
        network_profile: input.network_profile,
        directory_sharing_devices: config.directorySharingDevices.count,
        console_devices: config.consoleDevices.count,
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
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data([0x0A]))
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
            virtualization_entitlement: hasBooleanEntitlement(virtualizationEntitlement),
            forbidden_networking_entitlement: hasBooleanEntitlement(forbiddenNetworkingEntitlement),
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
        if #available(macOS 12.0, *) {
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
        } else {
            fputs("mars-darwin-vm requires macOS \(minMacOsVersion) or newer\n", stderr)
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
