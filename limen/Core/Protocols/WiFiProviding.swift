//
//  WiFiProviding.swift
//  limen
//
//  Protocol defining cross-platform Wi-Fi inspection, scanning, and RF analysis capabilities.
//

import Foundation

public protocol WiFiProviding: Sendable {
    /// Returns true if the host has at least one wireless interface.
    func isWiFiAvailable() async -> Bool

    /// Get the current Wi-Fi link snapshot for a specific or default wireless interface.
    func currentLink(interfaceName: String?) async -> WiFiInterfaceSnapshot?

    /// List all wireless interfaces and their current link telemetry.
    func listWiFiInterfaces() async -> [WiFiInterfaceSnapshot]

    /// Scan for nearby Wi-Fi networks (BSSs).
    func scanNearbyNetworks(interfaceName: String?) async -> [WiFiNetworkRecord]

    /// Produce a complete Wi-Fi RF analysis report including channel congestion and recommendations.
    func analyzeWiFi(interfaceName: String?, performScan: Bool) async -> WiFiAnalysisReport
}
