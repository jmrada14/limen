//
//  DesktopComponents.swift
//  limen
//
//  Minimalistic, native macOS SwiftUI building blocks for Limen Desktop.
//

import SwiftUI

struct MetricCard: View {
    let title: String
    let value: String
    let subtitle: String
    let systemImage: String
    let tint: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Image(systemName: systemImage)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(tint)
                Text(title)
                    .font(.caption)
                    .fontWeight(.medium)
                    .foregroundStyle(.secondary)
                Spacer()
            }
            Text(value)
                .font(.system(size: 24, weight: .semibold, design: .rounded))
                .monospacedDigit()
                .lineLimit(1)
                .minimumScaleFactor(0.8)
            Text(subtitle)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.06), lineWidth: 1)
        )
    }
}

struct StatusPill: View {
    let text: String
    let color: Color

    var body: some View {
        Text(text)
            .font(.system(size: 10, weight: .semibold))
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(color.opacity(0.14), in: Capsule())
            .foregroundStyle(color)
    }
}

struct SectionCard<Content: View>: View {
    let title: String
    let subtitle: String?
    @ViewBuilder let content: () -> Content

    init(title: String, subtitle: String? = nil, @ViewBuilder content: @escaping () -> Content) {
        self.title = title
        self.subtitle = subtitle
        self.content = content
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                Text(title)
                    .font(.headline)
                    .fontWeight(.semibold)
                if let subtitle {
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }
            content()
        }
        .padding(16)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.06), lineWidth: 1)
        )
    }
}

struct TrafficSparklineView: View {
    let samples: [TrafficSample]

    var body: some View {
        Canvas { ctx, size in
            guard samples.count >= 2 else { return }
            let peak = max(1024.0, samples.map { max($0.rxBytesPerSec, $0.txBytesPerSec) }.max() ?? 1024.0)
            let stepX = size.width / CGFloat(max(1, samples.count - 1))

            func makePath(_ values: [Double]) -> Path {
                var p = Path()
                for (i, v) in values.enumerated() {
                    let x = CGFloat(i) * stepX
                    let ratio = min(1.0, max(0.0, v / peak))
                    let y = size.height - CGFloat(ratio) * (size.height - 8) - 4
                    if i == 0 {
                        p.move(to: CGPoint(x: x, y: y))
                    } else {
                        p.addLine(to: CGPoint(x: x, y: y))
                    }
                }
                return p
            }

            // Subtle horizontal guide lines
            for frac in [0.25, 0.5, 0.75] {
                let y = size.height * CGFloat(frac)
                var grid = Path()
                grid.move(to: CGPoint(x: 0, y: y))
                grid.addLine(to: CGPoint(x: size.width, y: y))
                ctx.stroke(grid, with: .color(.primary.opacity(0.06)), lineWidth: 1)
            }

            let rxPath = makePath(samples.map(\.rxBytesPerSec))
            let txPath = makePath(samples.map(\.txBytesPerSec))

            ctx.stroke(rxPath, with: .color(.cyan), style: StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
            ctx.stroke(txPath, with: .color(.indigo), style: StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
        }
        .frame(height: 110)
    }
}

extension AnomalySeverity {
    var swiftUIColor: Color {
        switch self {
        case .critical: return .red
        case .high: return .orange
        case .medium: return .yellow
        case .low: return .blue
        }
    }
}

extension PortSafetyLevel {
    var swiftUIColor: Color {
        switch self {
        case .critical: return .red
        case .system: return .orange
        case .important: return .yellow
        case .normal: return .green
        case .ephemeral: return .secondary
        }
    }

    var label: String {
        switch self {
        case .critical: return "CRITICAL"
        case .system: return "SYSTEM"
        case .important: return "IMPORTANT"
        case .normal: return "NORMAL"
        case .ephemeral: return "EPHEMERAL"
        }
    }
}

extension ProcessSafetyLevel {
    var swiftUIColor: Color {
        switch self {
        case .critical: return .red
        case .system: return .orange
        case .important: return .yellow
        case .background: return .blue
        case .normal: return .green
        }
    }

    var label: String {
        switch self {
        case .critical: return "CRITICAL"
        case .system: return "SYSTEM"
        case .important: return "IMPORTANT"
        case .background: return "BG"
        case .normal: return "NORMAL"
        }
    }
}

extension ExpertSeverity {
    var swiftUIColor: Color {
        switch self {
        case .error: return .red
        case .warn: return .orange
        case .note: return .blue
        case .chat: return .secondary
        }
    }
}
