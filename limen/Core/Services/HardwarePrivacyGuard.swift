//
//  HardwarePrivacyGuard.swift
//  limen
//
//  Native macOS CoreAudio microphone, CoreMediaIO camera, and external network
//  interface / VPN tunnel activity monitor with transition alerts.
//

import Foundation
#if os(macOS)
import CoreAudio
import CoreMediaIO
#endif

// MARK: - Models

public struct HardwarePrivacyState: Sendable, Codable, Equatable {
    public let microphoneActive: Bool
    public let activeMicrophones: [String]
    public let cameraActive: Bool
    public let activeCameras: [String]
    public let externalNetworkInterfaces: [String]
    public let activeTunnelInterfaces: [String]
    public let checkedAt: Date

    nonisolated public init(
        microphoneActive: Bool,
        activeMicrophones: [String],
        cameraActive: Bool,
        activeCameras: [String],
        externalNetworkInterfaces: [String],
        activeTunnelInterfaces: [String],
        checkedAt: Date = Date()
    ) {
        self.microphoneActive = microphoneActive
        self.activeMicrophones = activeMicrophones
        self.cameraActive = cameraActive
        self.activeCameras = activeCameras
        self.externalNetworkInterfaces = externalNetworkInterfaces
        self.activeTunnelInterfaces = activeTunnelInterfaces
        self.checkedAt = checkedAt
    }
}

public struct HardwarePrivacyAlert: Identifiable, Sendable, Codable, Equatable {
    public let id: String
    public let severity: AnomalySeverity
    public let title: String
    public let detail: String
    public let detectedAt: Date

    nonisolated public init(
        id: String = UUID().uuidString,
        severity: AnomalySeverity,
        title: String,
        detail: String,
        detectedAt: Date = Date()
    ) {
        self.id = id
        self.severity = severity
        self.title = title
        self.detail = detail
        self.detectedAt = detectedAt
    }
}

// MARK: - Hardware Queries

public enum HardwarePrivacyGuard {
    nonisolated public static func sampleState(interfaces: [NetworkInterface]) -> HardwarePrivacyState {
        let now = Date()
        let activeMics = queryActiveMicrophones()
        let activeCams = queryActiveCameras()

        var tunnels: [String] = []
        var externalNICs: [String] = []
        for iface in interfaces where iface.isUp && !iface.isLoopback {
            if iface.name.hasPrefix("utun") || iface.name.hasPrefix("ipsec") || iface.name.hasPrefix("ppp") {
                tunnels.append(iface.name)
            } else if iface.name.hasPrefix("en") && iface.name != "en0" {
                if let mac = iface.macAddress, !mac.isEmpty, mac != "00:00:00:00:00:00" {
                    externalNICs.append(iface.name)
                }
            }
        }

        return HardwarePrivacyState(
            microphoneActive: !activeMics.isEmpty,
            activeMicrophones: activeMics.sorted(),
            cameraActive: !activeCams.isEmpty,
            activeCameras: activeCams.sorted(),
            externalNetworkInterfaces: externalNICs.sorted(),
            activeTunnelInterfaces: tunnels.sorted(),
            checkedAt: now
        )
    }

    #if os(macOS)
    nonisolated private static func queryActiveMicrophones() -> [String] {
        var propAddr = AudioObjectPropertyAddress(
            mSelector: kAudioHardwarePropertyDevices,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var dataSize: UInt32 = 0
        guard AudioObjectGetPropertyDataSize(AudioObjectID(kAudioObjectSystemObject), &propAddr, 0, nil, &dataSize) == noErr,
              dataSize >= MemoryLayout<AudioDeviceID>.size else {
            return []
        }
        let count = Int(dataSize) / MemoryLayout<AudioDeviceID>.size
        var devices = [AudioDeviceID](repeating: 0, count: count)
        guard AudioObjectGetPropertyData(AudioObjectID(kAudioObjectSystemObject), &propAddr, 0, nil, &dataSize, &devices) == noErr else {
            return []
        }

        var activeNames: [String] = []
        for dev in devices {
            // Confirm device has at least one input stream (microphone).
            var streamAddr = AudioObjectPropertyAddress(
                mSelector: kAudioDevicePropertyStreams,
                mScope: kAudioDevicePropertyScopeInput,
                mElement: kAudioObjectPropertyElementMain
            )
            var streamSize: UInt32 = 0
            guard AudioObjectGetPropertyDataSize(dev, &streamAddr, 0, nil, &streamSize) == noErr,
                  streamSize > 0 else {
                continue
            }

            var runningAddr = AudioObjectPropertyAddress(
                mSelector: kAudioDevicePropertyDeviceIsRunningSomewhere,
                mScope: kAudioObjectPropertyScopeGlobal,
                mElement: kAudioObjectPropertyElementMain
            )
            var isRunning: UInt32 = 0
            var runSize = UInt32(MemoryLayout<UInt32>.size)
            guard AudioObjectGetPropertyData(dev, &runningAddr, 0, nil, &runSize, &isRunning) == noErr,
                  isRunning != 0 else {
                continue
            }

            let name = audioDeviceName(dev) ?? "Microphone #\(dev)"
            activeNames.append(name)
        }
        return activeNames
    }

    nonisolated private static func audioDeviceName(_ dev: AudioDeviceID) -> String? {
        var nameAddr = AudioObjectPropertyAddress(
            mSelector: kAudioObjectPropertyName,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var cfName: CFString? = nil
        var size = UInt32(MemoryLayout<CFString?>.size)
        let status = withUnsafeMutablePointer(to: &cfName) { ptr in
            AudioObjectGetPropertyData(dev, &nameAddr, 0, nil, &size, ptr)
        }
        guard status == noErr, let cfName else { return nil }
        return cfName as String
    }

    nonisolated private static func queryActiveCameras() -> [String] {
        var propAddr = CMIOObjectPropertyAddress(
            mSelector: CMIOObjectPropertySelector(kCMIOHardwarePropertyDevices),
            mScope: CMIOObjectPropertyScope(kCMIOObjectPropertyScopeGlobal),
            mElement: CMIOObjectPropertyElement(kCMIOObjectPropertyElementMain)
        )
        var dataSize: UInt32 = 0
        guard CMIOObjectGetPropertyDataSize(CMIOObjectID(kCMIOObjectSystemObject), &propAddr, 0, nil, &dataSize) == noErr,
              dataSize >= MemoryLayout<CMIODeviceID>.size else {
            return []
        }
        let count = Int(dataSize) / MemoryLayout<CMIODeviceID>.size
        var devices = [CMIODeviceID](repeating: 0, count: count)
        var dataUsed: UInt32 = 0
        guard CMIOObjectGetPropertyData(CMIOObjectID(kCMIOObjectSystemObject), &propAddr, 0, nil, dataSize, &dataUsed, &devices) == noErr else {
            return []
        }

        var activeNames: [String] = []
        for dev in devices {
            var runningAddr = CMIOObjectPropertyAddress(
                mSelector: CMIOObjectPropertySelector(kCMIODevicePropertyDeviceIsRunningSomewhere),
                mScope: CMIOObjectPropertyScope(kCMIOObjectPropertyScopeGlobal),
                mElement: CMIOObjectPropertyElement(kCMIOObjectPropertyElementMain)
            )
            var isRunning: UInt32 = 0
            var runUsed: UInt32 = 0
            guard CMIOObjectGetPropertyData(dev, &runningAddr, 0, nil, UInt32(MemoryLayout<UInt32>.size), &runUsed, &isRunning) == noErr,
                  isRunning != 0 else {
                continue
            }

            let name = cameraDeviceName(dev) ?? "Camera #\(dev)"
            activeNames.append(name)
        }
        return activeNames
    }

    nonisolated private static func cameraDeviceName(_ dev: CMIODeviceID) -> String? {
        var nameAddr = CMIOObjectPropertyAddress(
            mSelector: CMIOObjectPropertySelector(kCMIOObjectPropertyName),
            mScope: CMIOObjectPropertyScope(kCMIOObjectPropertyScopeGlobal),
            mElement: CMIOObjectPropertyElement(kCMIOObjectPropertyElementMain)
        )
        var cfName: CFString? = nil
        var used: UInt32 = 0
        let status = withUnsafeMutablePointer(to: &cfName) { ptr in
            CMIOObjectGetPropertyData(dev, &nameAddr, 0, nil, UInt32(MemoryLayout<CFString?>.size), &used, ptr)
        }
        guard status == noErr, let cfName else { return nil }
        return cfName as String
    }
    #else
    nonisolated private static func queryActiveMicrophones() -> [String] { [] }
    nonisolated private static func queryActiveCameras() -> [String] { [] }
    #endif
}

// MARK: - Stateful Transition Tracker

public final class HardwarePrivacyTracker: @unchecked Sendable {
    private let lock = NSLock()
    private var lastState: HardwarePrivacyState?
    private var baselineExternalNICs: Set<String>?

    public init() {}

    public func evaluate(state: HardwarePrivacyState) -> [HardwarePrivacyAlert] {
        lock.lock()
        defer { lock.unlock() }

        var alerts: [HardwarePrivacyAlert] = []
        let now = state.checkedAt
        let epoch = Int64(now.timeIntervalSince1970)

        if let prev = lastState {
            if !prev.microphoneActive && state.microphoneActive {
                let mics = state.activeMicrophones.joined(separator: ", ")
                alerts.append(HardwarePrivacyAlert(
                    id: "mic-on|\(epoch)",
                    severity: .medium,
                    title: "Microphone Activated",
                    detail: "Active audio input device(s): \(mics).",
                    detectedAt: now
                ))
            }
            if !prev.cameraActive && state.cameraActive {
                let cams = state.activeCameras.joined(separator: ", ")
                alerts.append(HardwarePrivacyAlert(
                    id: "cam-on|\(epoch)",
                    severity: .high,
                    title: "Camera Activated",
                    detail: "Active video capture device(s): \(cams).",
                    detectedAt: now
                ))
            }
        }

        let currentNICs = Set(state.externalNetworkInterfaces)
        if let baseline = baselineExternalNICs {
            for nic in currentNICs.subtracting(baseline).sorted() {
                alerts.append(HardwarePrivacyAlert(
                    id: "nic-new|\(nic)|\(epoch)",
                    severity: .high,
                    title: "New Network Adapter Attached: \(nic)",
                    detail: "Non-built-in interface '\(nic)' came online (possible USB Ethernet / tether).",
                    detectedAt: now
                ))
            }
        } else {
            baselineExternalNICs = currentNICs
        }

        lastState = state
        return alerts
    }
}
