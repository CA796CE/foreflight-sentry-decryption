import SwiftUI

struct ArtificialHorizonView: View {
    let rollDegrees: Double
    let pitchDegrees: Double
    let isActive: Bool

    var body: some View {
        GeometryReader { geo in
            let size = min(geo.size.width, geo.size.height)
            ZStack {
                Canvas { context, canvasSize in
                    let center = CGPoint(x: canvasSize.width / 2, y: canvasSize.height / 2)
                    let radius = min(canvasSize.width, canvasSize.height) / 2 - 4
                    let pxPerDeg = radius / 35.0

                    // Clip to circular bezel
                    let clipRect = CGRect(x: center.x - radius, y: center.y - radius, width: radius * 2, height: radius * 2)
                    context.clip(to: Path(ellipseIn: clipRect))

                    // Rotate & translate for roll and pitch
                    var horizonCtx = context
                    horizonCtx.translateBy(x: center.x, y: center.y)
                    horizonCtx.rotate(by: .degrees(-rollDegrees))
                    horizonCtx.translateBy(x: 0, y: CGFloat(pitchDegrees) * pxPerDeg)

                    let big = radius * 3.0
                    // Sky
                    horizonCtx.fill(
                        Path(CGRect(x: -big, y: -big, width: big * 2, height: big)),
                        with: .linearGradient(
                            Gradient(colors: [Color(red: 0.08, green: 0.34, blue: 0.68), Color(red: 0.25, green: 0.58, blue: 0.88)]),
                            startPoint: CGPoint(x: 0, y: -radius),
                            endPoint: CGPoint(x: 0, y: 0)
                        )
                    )
                    // Ground
                    horizonCtx.fill(
                        Path(CGRect(x: -big, y: 0, width: big * 2, height: big)),
                        with: .linearGradient(
                            Gradient(colors: [Color(red: 0.55, green: 0.34, blue: 0.16), Color(red: 0.32, green: 0.18, blue: 0.08)]),
                            startPoint: CGPoint(x: 0, y: 0),
                            endPoint: CGPoint(x: 0, y: radius)
                        )
                    )

                    // Horizon line
                    var hLine = Path()
                    hLine.move(to: CGPoint(x: -big, y: 0))
                    hLine.addLine(to: CGPoint(x: big, y: 0))
                    horizonCtx.stroke(hLine, with: .color(.white), lineWidth: 2.0)

                    // Pitch ladder (-20, -10, +10, +20)
                    for deg in stride(from: -20, through: 20, by: 5) where deg != 0 {
                        let y = -CGFloat(deg) * pxPerDeg
                        let halfW: CGFloat = (deg % 10 == 0) ? radius * 0.26 : radius * 0.12
                        var rung = Path()
                        rung.move(to: CGPoint(x: -halfW, y: y))
                        rung.addLine(to: CGPoint(x: halfW, y: y))
                        horizonCtx.stroke(rung, with: .color(.white.opacity(0.85)), lineWidth: deg % 10 == 0 ? 1.6 : 1.0)
                    }

                    // Bank angle scale ticks at top
                    for bank in [-60, -45, -30, -20, -10, 0, 10, 20, 30, 45, 60] {
                        var tickCtx = context
                        tickCtx.translateBy(x: center.x, y: center.y)
                        tickCtx.rotate(by: .degrees(Double(bank)))
                        var tick = Path()
                        let len: CGFloat = (bank % 30 == 0) ? 10 : 6
                        tick.move(to: CGPoint(x: 0, y: -radius + 2))
                        tick.addLine(to: CGPoint(x: 0, y: -radius + 2 + len))
                        tickCtx.stroke(tick, with: .color(.white.opacity(0.9)), lineWidth: bank == 0 ? 2.2 : 1.2)
                    }

                    // Fixed aircraft reference reticle (yellow/amber)
                    var wings = Path()
                    wings.move(to: CGPoint(x: center.x - radius * 0.36, y: center.y))
                    wings.addLine(to: CGPoint(x: center.x - radius * 0.10, y: center.y))
                    wings.addLine(to: CGPoint(x: center.x - radius * 0.10, y: center.y + 7))
                    wings.move(to: CGPoint(x: center.x + radius * 0.10, y: center.y + 7))
                    wings.addLine(to: CGPoint(x: center.x + radius * 0.10, y: center.y))
                    wings.addLine(to: CGPoint(x: center.x + radius * 0.36, y: center.y))
                    context.stroke(wings, with: .color(.yellow), lineWidth: 3.0)

                    let dotRect = CGRect(x: center.x - 3, y: center.y - 3, width: 6, height: 6)
                    context.fill(Path(ellipseIn: dotRect), with: .color(.yellow))

                    // Outer bezel
                    context.stroke(Path(ellipseIn: clipRect), with: .color(.gray.opacity(0.8)), lineWidth: 3.0)
                }

                if !isActive {
                    Text("NO AHRS")
                        .font(.caption.bold())
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(.black.opacity(0.65))
                        .foregroundColor(.orange)
                        .cornerRadius(6)
                }
            }
            .frame(width: size, height: size)
            .position(x: geo.size.width / 2, y: geo.size.height / 2)
        }
        .frame(minHeight: 190, maxHeight: 220)
    }
}
