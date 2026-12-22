import Cocoa
import ServiceManagement

// MARK: - Data Model

struct UsageData {
    let fiveHourPct: Double
    let sevenDayPct: Double
    let resetsAt: Date?
    let sevenDayResetsAt: Date?
    let extraUsageCents: Double
}

// MARK: - Utilities

func elapsedPct(resetsAt: Date?, windowHours: Double) -> Double? {
    guard let resetTime = resetsAt else { return nil }
    let windowSec = windowHours * 3600
    let startTime = resetTime.addingTimeInterval(-windowSec)
    let now = Date()
    guard now >= startTime, now <= resetTime else { return nil }
    return ((now.timeIntervalSince(startTime)) / windowSec) * 100
}

func driftPct(usage: Double, resetsAt: Date?, windowHours: Double) -> Double? {
    guard let elapsed = elapsedPct(resetsAt: resetsAt, windowHours: windowHours) else { return nil }
    return (usage - elapsed).rounded()
}

func driftNSColor(_ drift: Double) -> NSColor {
    if drift > 30 { return .systemRed }
    if drift > 10 { return .systemOrange }
    if drift < -10 { return .systemGreen }
    return NSColor.secondaryLabelColor
}

func labelColor(pct: Double, drift: Double?, full: Bool) -> NSColor {
    if full { return .systemRed }
    if let d = drift {
        if d > 30 { return .systemRed }
        if d > 10 { return .systemOrange }
    }
    return .labelColor
}

func formatRelativeTime(_ date: Date) -> String {
    let diffMs = date.timeIntervalSinceNow * 1000
    if diffMs <= 0 { return "now" }
    let diffMin = Int(diffMs / 60000)
    if diffMin < 60 { return "\(diffMin)min" }
    let totalH = diffMin / 60
    if totalH >= 24 {
        let d = totalH / 24
        let rh = totalH % 24
        return rh > 0 ? "\(d)d\(rh)h" : "\(d)d"
    }
    let m = diffMin % 60
    return m > 0 ? "\(totalH)h\(String(format: "%02d", m))" : "\(totalH)h"
}

func formatAge(_ date: Date) -> String {
    let minutes = Int(-date.timeIntervalSinceNow / 60)
    if minutes < 1 { return "just now" }
    return minutes < 60 ? "\(minutes)min ago" : "\(minutes / 60)h ago"
}

func formatPace(_ drift: Double) -> String {
    let points = Int(abs(drift))
    if points == 0 { return "On pace" }
    return drift > 0 ? "\(points)% over pace" : "\(points)% under pace"
}

// MARK: - Keychain (/usr/bin/security CLI)

let keychainService = "Claude Code-credentials"

/// `security -i` splits input lines at 4096 bytes, which would store truncated credentials.
let maxSecurityLineBytes = 4000

struct Credentials {
    /// The whole keychain item. It is shared with Claude Code and can hold keys this app does not know.
    var root: [String: Any]
    /// Account of the item, nil when it is not the current user's: such an item is never written.
    let account: String?

    var oauth: [String: Any] { root["claudeAiOauth"] as? [String: Any] ?? [:] }
    var accessToken: String? { oauth["accessToken"] as? String }
    var refreshToken: String? { oauth["refreshToken"] as? String }
    var isExpired: Bool {
        guard let expiresAt = (oauth["expiresAt"] as? NSNumber)?.doubleValue else { return false }
        return Date().timeIntervalSince1970 * 1000 >= expiresAt
    }
}

/// Runs /usr/bin/security and returns its output, or nil when it fails.
func runSecurity(_ arguments: [String], input: String? = nil) -> Data? {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/usr/bin/security")
    proc.arguments = arguments
    let output = Pipe()
    let stdin = Pipe()
    proc.standardInput = stdin
    proc.standardOutput = output
    proc.standardError = FileHandle.nullDevice
    guard (try? proc.run()) != nil else { return nil }
    if let input = input { try? stdin.fileHandleForWriting.write(contentsOf: Data(input.utf8)) }
    try? stdin.fileHandleForWriting.close()
    // Read before waiting: a full pipe would block the child forever
    let data = output.fileHandleForReading.readDataToEndOfFile()
    proc.waitUntilExit()
    return proc.terminationStatus == 0 ? data : nil
}

func readCredentials() -> Credentials? {
    func read(account: String?) -> Credentials? {
        let accountArguments = account.map { ["-a", $0] } ?? []
        guard let data = runSecurity(["find-generic-password", "-s", keychainService] + accountArguments + ["-w"]),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              root["claudeAiOauth"] is [String: Any] else { return nil }
        return Credentials(root: root, account: account)
    }
    return read(account: NSUserName()) ?? read(account: nil)
}

/// The `security -i` command that stores the credentials, or nil when they cannot be passed safely.
func keychainWriteCommand(_ credentials: Credentials) -> String? {
    guard let account = credentials.account,
          let data = try? JSONSerialization.data(withJSONObject: credentials.root, options: .withoutEscapingSlashes),
          let json = String(data: data, encoding: .utf8) else { return nil }
    // Backslash escapes also apply inside single quotes. Serialized JSON has no raw newline.
    func quote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "'", with: "\\'") + "'"
    }
    let command = "add-generic-password -U -s \(quote(keychainService)) -a \(quote(account)) -w \(quote(json))\n"
    return command.utf8.count <= maxSecurityLineBytes ? command : nil
}

/// Goes through stdin: process arguments are visible to other users with `ps`.
func writeCredentials(_ credentials: Credentials) -> Bool {
    guard let command = keychainWriteCommand(credentials) else { return false }
    for _ in 0..<2 {
        _ = runSecurity(["-i"], input: command)
        if readCredentials()?.accessToken == credentials.accessToken { return true }
    }
    return false
}

// MARK: - API

/// No disk cache or cookies: responses can hold tokens.
let apiSession: URLSession = {
    let config = URLSessionConfiguration.ephemeral
    config.timeoutIntervalForRequest = 20
    return URLSession(configuration: config)
}()

enum UsageError: String, Error {
    case noCredentials = "Not signed in. Log in with Claude Code."
    case tokenExpired = "Token expired. Open Claude Code."
    case renewalPending = "Token expired. Renewing in a few minutes."
    case tokenNotSaved = "Token not saved. Log in again."
    case rateLimited = "Rate limited. Will retry."
    case unavailable = "Usage unavailable. Will retry."
}

func formEncode(_ value: String) -> String {
    let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
    return value.addingPercentEncoding(withAllowedCharacters: unreserved) ?? ""
}

/// Lets Claude Code renew the shared token first. Refresh tokens are single use, so two apps
/// renewing at the same moment can sign the user out.
actor RenewalGate {
    /// Just under two and six 5 minute refresh cycles
    static let unusableDelay: TimeInterval = 9 * 60
    /// The API can also answer 429 for a stale token, but it mostly means a real rate limit
    static let rateLimitDelay: TimeInterval = 29 * 60

    private var token: String?
    private var since: TimeInterval = 0

    /// True once the same token has been unusable for the delay. `now` does not advance during sleep,
    /// so Claude Code also gets its chance after a wake up.
    func mayRenew(_ token: String, after delay: TimeInterval, now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Bool {
        if self.token != token {
            self.token = token
            since = now
        }
        return now - since >= delay
    }

    func reset() { token = nil }
}

/// Replaces an access token that expired or that the API rejected.
func refreshOAuthToken(rejected: String) async -> Result<String, UsageError> {
    // Claude Code may have renewed it already
    guard let current = readCredentials(), let currentToken = current.accessToken else { return .failure(.noCredentials) }
    if currentToken != rejected, !current.isExpired { return .success(currentToken) }

    // The refresh token is single use: do not spend it when the new one could not be stored.
    // The padding leaves room for longer tokens.
    var probe = current
    probe.root["padding"] = String(repeating: "x", count: 200)
    guard let refreshToken = current.refreshToken, keychainWriteCommand(probe) != nil else {
        return .failure(.tokenExpired)
    }

    let clientId = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
    var request = URLRequest(url: URL(string: "https://platform.claude.com/v1/oauth/token")!)
    request.httpMethod = "POST"
    request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
    request.httpBody = Data(
        "grant_type=refresh_token&refresh_token=\(formEncode(refreshToken))&client_id=\(clientId)".utf8)

    guard let (data, response) = try? await apiSession.data(for: request),
          let http = response as? HTTPURLResponse else { return .failure(.unavailable) }
    guard http.statusCode == 200,
          let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let newAccessToken = json["access_token"] as? String else {
        return .failure(http.statusCode == 429 ? .rateLimited : .tokenExpired)
    }

    // Start from the item as it is now, so nothing Claude Code wrote meanwhile is lost
    var updated = readCredentials() ?? current
    if updated.refreshToken != refreshToken, let token = updated.accessToken { return .success(token) }
    var oauth = updated.oauth
    oauth["accessToken"] = newAccessToken
    if let newRefreshToken = json["refresh_token"] as? String { oauth["refreshToken"] = newRefreshToken }
    if let expiresIn = json["expires_in"] as? Double {
        oauth["expiresAt"] = Int64((Date().timeIntervalSince1970 + expiresIn) * 1000)
    }
    updated.root["claudeAiOauth"] = oauth
    guard writeCredentials(updated) else {
        NSLog("[ClaudeBar] Could not save the refreshed token to the keychain")
        return .failure(.tokenNotSaved)
    }
    return .success(newAccessToken)
}

enum FetchResult {
    case success(UsageData)
    case unauthorized
    case failure(UsageError)
}

func fetchUsageData(token: String) async -> FetchResult {
    var request = URLRequest(url: URL(string: "https://api.anthropic.com/api/oauth/usage")!)
    request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
    request.setValue("oauth-2025-04-20", forHTTPHeaderField: "anthropic-beta")
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.setValue("claude-code/2.1.66", forHTTPHeaderField: "User-Agent")

    guard let (data, response) = try? await apiSession.data(for: request),
          let http = response as? HTTPURLResponse else { return .failure(.unavailable) }

    if http.statusCode == 401 { return .unauthorized }
    if http.statusCode == 429 { return .failure(.rateLimited) }

    guard http.statusCode == 200,
          let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          json["five_hour"] != nil else {
        return .failure(.unavailable)
    }

    let fiveHour = json["five_hour"] as? [String: Any]
    let sevenDay = json["seven_day"] as? [String: Any]
    let extra = json["extra_usage"] as? [String: Any]

    let fmt = ISO8601DateFormatter()
    fmt.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    let fmt2 = ISO8601DateFormatter()
    fmt2.formatOptions = [.withInternetDateTime]

    func parseDate(_ str: String?) -> Date? {
        guard let s = str else { return nil }
        return fmt.date(from: s) ?? fmt2.date(from: s)
    }

    return .success(UsageData(
        fiveHourPct: ((fiveHour?["utilization"] as? Double) ?? 0).rounded(),
        sevenDayPct: ((sevenDay?["utilization"] as? Double) ?? 0).rounded(),
        resetsAt: parseDate(fiveHour?["resets_at"] as? String),
        sevenDayResetsAt: parseDate(sevenDay?["resets_at"] as? String),
        extraUsageCents: (extra?["used_credits"] as? Double) ?? 0
    ))
}

/// Not isolated to the main actor: the keychain reads block their thread.
func loadUsage(gate: RenewalGate) async -> Result<UsageData, UsageError> {
    guard let credentials = readCredentials(), let token = credentials.accessToken else {
        return .failure(.noCredentials)
    }
    var delay = RenewalGate.unusableDelay
    var pendingError = UsageError.renewalPending
    if !credentials.isExpired {
        switch await fetchUsageData(token: token) {
        case .success(let data):
            await gate.reset()
            return .success(data)
        case .unauthorized:
            break
        case .failure(.rateLimited):
            delay = RenewalGate.rateLimitDelay
            pendingError = .rateLimited
        case .failure(let error):
            return .failure(error)
        }
    }
    guard await gate.mayRenew(token, after: delay) else { return .failure(pendingError) }

    switch await refreshOAuthToken(rejected: token) {
    case .failure(let error):
        return .failure(error)
    case .success(let newToken):
        switch await fetchUsageData(token: newToken) {
        case .success(let data):
            await gate.reset()
            return .success(data)
        case .unauthorized: return .failure(.tokenExpired)
        case .failure(let error): return .failure(error)
        }
    }
}

// MARK: - Drawing Helpers

func drawTrackInCtx(_ ctx: CGContext, cx: CGFloat, cy: CGFloat, r: CGFloat, sw: CGFloat, full: Bool) {
    let color: NSColor = full ? .systemRed : .gray.withAlphaComponent(0.2)
    ctx.setLineWidth(sw)
    ctx.setLineCap(.round)
    ctx.setStrokeColor(color.cgColor)
    ctx.addArc(center: CGPoint(x: cx, y: cy), radius: r, startAngle: 0, endAngle: .pi * 2, clockwise: false)
    ctx.strokePath()
}

func drawRingInCtx(_ ctx: CGContext, cx: CGFloat, cy: CGFloat, r: CGFloat, sw: CGFloat,
                    pct: Double, elapsed: Double?, drift: Double?) {
    let startAngle = -CGFloat.pi / 2
    let usagePct = min(pct, 100)
    ctx.setLineWidth(sw)
    ctx.setLineCap(.round)

    if let elapsed = elapsed, let drift = drift {
        let underPace = usagePct < elapsed
        let basePct = underPace ? usagePct : min(usagePct, elapsed)
        let overPct = underPace ? 0 : max(0, usagePct - elapsed)

        if basePct > 0 {
            let baseColor: NSColor = underPace ? .systemGreen : .secondaryLabelColor.withAlphaComponent(0.5)
            let sweep = CGFloat(basePct / 100) * 2 * .pi
            ctx.setStrokeColor(baseColor.cgColor)
            ctx.addArc(center: CGPoint(x: cx, y: cy), radius: r,
                       startAngle: startAngle, endAngle: startAngle + sweep, clockwise: false)
            ctx.strokePath()
        }
        if overPct > 0 {
            let baseSweep = CGFloat(basePct / 100) * 2 * .pi
            let overSweep = CGFloat(overPct / 100) * 2 * .pi
            ctx.setStrokeColor(driftNSColor(drift).cgColor)
            ctx.addArc(center: CGPoint(x: cx, y: cy), radius: r,
                       startAngle: startAngle + baseSweep,
                       endAngle: startAngle + baseSweep + overSweep, clockwise: false)
            ctx.strokePath()
        }
        // Tick mark
        let tickAngle = startAngle + CGFloat(elapsed / 100) * 2 * .pi
        let tickLen = sw * 0.7
        let t1 = CGPoint(x: cx + cos(tickAngle) * (r - tickLen), y: cy + sin(tickAngle) * (r - tickLen))
        let t2 = CGPoint(x: cx + cos(tickAngle) * (r + tickLen), y: cy + sin(tickAngle) * (r + tickLen))
        ctx.setStrokeColor(NSColor.labelColor.withAlphaComponent(0.7).cgColor)
        ctx.setLineWidth(max(sw * 0.4, 1.2))
        ctx.move(to: t1)
        ctx.addLine(to: t2)
        ctx.strokePath()
    } else if usagePct > 0 {
        let sweep = CGFloat(usagePct / 100) * 2 * .pi
        ctx.setStrokeColor(NSColor.secondaryLabelColor.withAlphaComponent(0.5).cgColor)
        ctx.addArc(center: CGPoint(x: cx, y: cy), radius: r,
                   startAngle: startAngle, endAngle: startAngle + sweep, clockwise: false)
        ctx.strokePath()
    }
}

func drawCenterLabel(cx: CGFloat, cy: CGFloat, text: String, fontSize: CGFloat, color: NSColor) {
    let font = NSFont.systemFont(ofSize: fontSize, weight: .semibold)
    let attrs: [NSAttributedString.Key: Any] = [.font: font, .foregroundColor: color]
    let textSize = (text as NSString).size(withAttributes: attrs)
    let textRect = NSRect(x: cx - textSize.width / 2, y: cy - textSize.height / 2,
                          width: textSize.width, height: textSize.height)
    (text as NSString).draw(in: textRect, withAttributes: attrs)
}

// MARK: - Menu Bar Icon

func renderMenuBarIcon(usage: UsageData?, extraDelta: Double = 0) -> NSImage {
    let h: CGFloat = 24
    let r: CGFloat = 10.0
    let sw: CGFloat = 3.5
    let gap: CGFloat = 4
    let circleW = (r + sw / 2) * 2

    let full5h = (usage?.fiveHourPct ?? 0) >= 100
    let full7d = (usage?.sevenDayPct ?? 0) >= 100
    let anyFull = full5h || full7d

    var extraLabelW: CGFloat = 0
    var extraText = ""
    if anyFull {
        extraText = "+$\(String(format: "%.2f", extraDelta / 100))"
        let font = NSFont.monospacedDigitSystemFont(ofSize: 9, weight: .semibold)
        let attrs: [NSAttributedString.Key: Any] = [.font: font]
        extraLabelW = (extraText as NSString).size(withAttributes: attrs).width + 4
    }

    let w = circleW * 2 + gap + extraLabelW
    let cx1 = r + sw / 2
    let cx2 = circleW + gap + r + sw / 2
    let cy = h / 2

    let image = NSImage(size: NSSize(width: w, height: h), flipped: true) { _ in
        guard let ctx = NSGraphicsContext.current?.cgContext else { return false }

        drawTrackInCtx(ctx, cx: cx1, cy: cy, r: r, sw: sw, full: full5h)
        drawTrackInCtx(ctx, cx: cx2, cy: cy, r: r, sw: sw, full: full7d)

        guard let u = usage else { return true }

        let e5h = elapsedPct(resetsAt: u.resetsAt, windowHours: 5)
        let e7d = elapsedPct(resetsAt: u.sevenDayResetsAt, windowHours: 168)
        let d5h = driftPct(usage: u.fiveHourPct, resetsAt: u.resetsAt, windowHours: 5)
        let d7d = driftPct(usage: u.sevenDayPct, resetsAt: u.sevenDayResetsAt, windowHours: 168)

        if !full5h {
            drawRingInCtx(ctx, cx: cx1, cy: cy, r: r, sw: sw, pct: u.fiveHourPct, elapsed: e5h, drift: d5h)
            let lbl5h = "\(Int(u.fiveHourPct.rounded()))"
            drawCenterLabel(cx: cx1, cy: cy, text: lbl5h, fontSize: 8.5, color: labelColor(pct: u.fiveHourPct, drift: d5h, full: false))
        }
        if !full7d {
            drawRingInCtx(ctx, cx: cx2, cy: cy, r: r, sw: sw, pct: u.sevenDayPct, elapsed: e7d, drift: d7d)
            let lbl7d = "\(Int(u.sevenDayPct.rounded()))"
            drawCenterLabel(cx: cx2, cy: cy, text: lbl7d, fontSize: 8.5, color: labelColor(pct: u.sevenDayPct, drift: d7d, full: false))
        }

        if anyFull {
            let font = NSFont.monospacedDigitSystemFont(ofSize: 9, weight: .semibold)
            let attrs: [NSAttributedString.Key: Any] = [.font: font, .foregroundColor: NSColor.systemRed]
            let textSize = (extraText as NSString).size(withAttributes: attrs)
            let x = circleW * 2 + gap + 2
            let textRect = NSRect(x: x, y: cy - textSize.height / 2, width: textSize.width, height: textSize.height)
            (extraText as NSString).draw(in: textRect, withAttributes: attrs)
        }

        return true
    }
    image.isTemplate = false
    return image
}

func renderErrorIcon() -> NSImage {
    let h: CGFloat = 24
    let w: CGFloat = 24
    let image = NSImage(size: NSSize(width: w, height: h), flipped: true) { _ in
        guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
        let cx = w / 2
        let cy = h / 2
        let r: CGFloat = 10
        ctx.setFillColor(NSColor.systemRed.withAlphaComponent(0.2).cgColor)
        ctx.addArc(center: CGPoint(x: cx, y: cy), radius: r, startAngle: 0, endAngle: .pi * 2, clockwise: false)
        ctx.fillPath()
        drawCenterLabel(cx: cx, cy: cy, text: "!", fontSize: 13, color: .systemRed)
        return true
    }
    image.isTemplate = false
    return image
}

// MARK: - Popover Gauge

let popoverGaugeSize: CGFloat = 80

func renderPopoverGauge(pct: Double?, elapsed: Double?, drift: Double?, full: Bool) -> NSImage {
    let size = popoverGaugeSize
    let r: CGFloat = 33
    let sw: CGFloat = 6
    let cx = size / 2
    let cy = size / 2

    let image = NSImage(size: NSSize(width: size, height: size), flipped: true) { _ in
        guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
        drawTrackInCtx(ctx, cx: cx, cy: cy, r: r, sw: sw, full: full)
        if let pct = pct, !full {
            drawRingInCtx(ctx, cx: cx, cy: cy, r: r, sw: sw, pct: pct, elapsed: elapsed, drift: drift)
        }
        drawCenterLabel(cx: cx, cy: cy, text: pct.map { "\(Int($0.rounded()))%" } ?? "–", fontSize: 18,
                        color: pct.map { labelColor(pct: $0, drift: drift, full: full) } ?? .secondaryLabelColor)
        return true
    }
    image.isTemplate = false
    return image
}

// MARK: - Popover View Controller

/// Title, gauge, pace and reset time of one usage window.
class WindowColumn: NSStackView {
    private let name: String
    private let windowHours: Double
    private let gauge = NSImageView()
    private let paceLabel = NSTextField(labelWithString: "")
    private let resetLabel = NSTextField(labelWithString: "")

    init(name: String, windowHours: Double) {
        self.name = name
        self.windowHours = windowHours
        super.init(frame: .zero)

        let title = NSTextField(labelWithString: name)
        title.font = .systemFont(ofSize: 11, weight: .medium)
        title.textColor = .secondaryLabelColor
        paceLabel.font = .systemFont(ofSize: 12, weight: .medium)
        paceLabel.toolTip = "Usage compared with the time elapsed in this window (the tick on the ring)"
        resetLabel.font = .monospacedDigitSystemFont(ofSize: 11, weight: .regular)
        resetLabel.textColor = .secondaryLabelColor

        gauge.imageScaling = .scaleNone
        gauge.widthAnchor.constraint(equalToConstant: popoverGaugeSize).isActive = true
        gauge.heightAnchor.constraint(equalToConstant: popoverGaugeSize).isActive = true

        orientation = .vertical
        alignment = .centerX
        spacing = 2
        for view in [title, gauge, paceLabel, resetLabel] { addArrangedSubview(view) }
        setCustomSpacing(6, after: title)
        setCustomSpacing(6, after: gauge)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) is not used") }

    func update(pct: Double?, resetsAt: Date?) {
        let elapsed = elapsedPct(resetsAt: resetsAt, windowHours: windowHours)
        let drift = pct.flatMap { driftPct(usage: $0, resetsAt: resetsAt, windowHours: windowHours) }
        let full = (pct ?? 0) >= 100
        gauge.image = renderPopoverGauge(pct: pct, elapsed: elapsed, drift: drift, full: full)
        gauge.setAccessibilityLabel("\(name) usage: \(pct.map { "\(Int($0))%" } ?? "unknown")")

        // A space keeps the line height, so the popover does not jump
        paceLabel.stringValue = full ? "Limit reached" : drift.map { formatPace($0) } ?? " "
        paceLabel.textColor = labelColor(pct: pct ?? 0, drift: drift, full: full)
        if let resetsAt = resetsAt, resetsAt > Date() {
            resetLabel.stringValue = "Resets in \(formatRelativeTime(resetsAt))"
        } else {
            resetLabel.stringValue = pct == nil ? " " : "No active window"
        }
    }
}

class PopoverViewController: NSViewController {
    private let contentWidth: CGFloat = 248
    private let column5h = WindowColumn(name: "5 hours", windowHours: 5)
    private let column7d = WindowColumn(name: "7 days", windowHours: 168)
    private let extraLabel = NSTextField(labelWithString: "")
    private let extraRow = NSStackView()
    private let errorLabel = NSTextField(wrappingLabelWithString: "")
    private let errorRow = NSStackView()
    private let statusLabel = NSTextField(labelWithString: "")
    private let spinner = NSProgressIndicator()
    private var refreshButton: NSButton?
    var onRefresh: (() -> Void)?
    var onQuit: (() -> Void)?

    private func iconButton(symbol: String, label: String, action: Selector) -> NSButton {
        let image = NSImage(systemSymbolName: symbol, accessibilityDescription: label) ?? NSImage()
        let button = NSButton(image: image, target: self, action: action)
        button.isBordered = false
        button.contentTintColor = .secondaryLabelColor
        button.toolTip = label
        button.widthAnchor.constraint(equalToConstant: 20).isActive = true
        button.heightAnchor.constraint(equalToConstant: 20).isActive = true
        return button
    }

    /// One view on the left edge, one on the right edge.
    private func edgeRow(_ left: NSView, _ right: [NSView]) -> NSStackView {
        let row = NSStackView()
        row.addView(left, in: .leading)
        for view in right { row.addView(view, in: .trailing) }
        return row
    }

    override func loadView() {
        let title = NSTextField(labelWithString: "Claude usage")
        title.font = .systemFont(ofSize: 13, weight: .semibold)
        let refresh = iconButton(symbol: "arrow.clockwise", label: "Refresh", action: #selector(refreshTapped))
        refreshButton = refresh
        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false
        let header = edgeRow(title, [spinner, refresh])
        // Same height with the button or the spinner, so refreshing does not move the content
        header.heightAnchor.constraint(equalToConstant: 20).isActive = true

        let gauges = NSStackView(views: [column5h, column7d])
        gauges.distribution = .fillEqually
        gauges.alignment = .top
        gauges.spacing = 8

        let extraTitle = NSTextField(labelWithString: "Extra usage")
        extraTitle.font = .systemFont(ofSize: 12)
        extraTitle.textColor = .secondaryLabelColor
        extraLabel.font = .monospacedDigitSystemFont(ofSize: 12, weight: .medium)
        extraRow.addView(extraTitle, in: .leading)
        extraRow.addView(extraLabel, in: .trailing)

        let warning = NSImageView(image: NSImage(systemSymbolName: "exclamationmark.triangle.fill",
                                                 accessibilityDescription: "Error") ?? NSImage())
        warning.contentTintColor = .systemOrange
        warning.setContentHuggingPriority(.required, for: .horizontal)
        errorLabel.font = .systemFont(ofSize: 12)
        errorLabel.isSelectable = false
        errorLabel.preferredMaxLayoutWidth = contentWidth - 28
        errorRow.addView(warning, in: .leading)
        errorRow.addView(errorLabel, in: .leading)
        errorRow.spacing = 6

        let separator = NSBox()
        separator.boxType = .separator

        statusLabel.font = .systemFont(ofSize: 11)
        statusLabel.textColor = .secondaryLabelColor
        let footer = edgeRow(statusLabel, [
            iconButton(symbol: "ellipsis.circle", label: "Options", action: #selector(showOptions(_:))),
        ])

        let rows = [header, gauges, errorRow, extraRow, separator, footer]
        let mainStack = NSStackView(views: rows)
        mainStack.orientation = .vertical
        mainStack.spacing = 12
        mainStack.setCustomSpacing(8, after: separator)
        mainStack.translatesAutoresizingMaskIntoConstraints = false

        let root = NSView()
        root.addSubview(mainStack)
        NSLayoutConstraint.activate(rows.map { $0.widthAnchor.constraint(equalToConstant: contentWidth) } + [
            mainStack.topAnchor.constraint(equalTo: root.topAnchor, constant: 12),
            mainStack.bottomAnchor.constraint(equalTo: root.bottomAnchor, constant: -10),
            mainStack.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 16),
            mainStack.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -16),
        ])
        view = root
    }

    func update(usage: UsageData?, extraRate: Double?, updatedAt: Date?, error: UsageError?, refreshing: Bool) {
        loadViewIfNeeded()
        column5h.update(pct: usage?.fiveHourPct, resetsAt: usage?.resetsAt)
        column7d.update(pct: usage?.sevenDayPct, resetsAt: usage?.sevenDayResetsAt)

        let extra = usage?.extraUsageCents ?? 0
        var extraText = String(format: "$%.2f", extra / 100)
        if let rate = extraRate, rate > 0 { extraText += String(format: "  ·  $%.2f/h", rate / 100) }
        extraLabel.stringValue = extraText
        extraRow.isHidden = extra <= 0

        errorLabel.stringValue = error?.rawValue ?? ""
        errorRow.isHidden = error == nil

        statusLabel.stringValue = updatedAt.map { "Updated \(formatAge($0))" } ?? (refreshing ? "Loading…" : "No data yet")
        refreshButton?.isHidden = refreshing
        if refreshing { spinner.startAnimation(nil) } else { spinner.stopAnimation(nil) }
        spinner.isHidden = !refreshing
    }

    @objc private func showOptions(_ sender: NSButton) {
        let menu = NSMenu()
        let login = menu.addItem(withTitle: "Launch at Login", action: #selector(toggleLogin), keyEquivalent: "")
        login.target = self
        login.state = SMAppService.mainApp.status == .enabled ? .on : .off
        menu.addItem(.separator())
        let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "dev"
        menu.addItem(withTitle: "Version \(version)", action: nil, keyEquivalent: "")
        menu.addItem(withTitle: "Quit Claude Usage Bar", action: #selector(quitTapped), keyEquivalent: "").target = self
        menu.popUp(positioning: nil, at: NSPoint(x: 0, y: sender.bounds.maxY + 4), in: sender)
    }

    @objc private func refreshTapped() { onRefresh?() }
    @objc private func quitTapped() { onQuit?() }

    @objc private func toggleLogin() {
        do {
            if SMAppService.mainApp.status == .enabled {
                try SMAppService.mainApp.unregister()
            } else {
                try SMAppService.mainApp.register()
            }
        } catch {
            NSLog("[ClaudeBar] Launch at Login failed: %@", error.localizedDescription)
        }
    }
}

// MARK: - App Delegate

class AppDelegate: NSObject, NSApplicationDelegate, NSPopoverDelegate {
    private var statusItem: NSStatusItem!
    private var timer: Timer?
    private var usage: UsageData?
    private var updatedAt: Date?
    private var lastError: UsageError?
    private var isRefreshing = false
    private let renewalGate = RenewalGate()
    private var eventMonitor: Any?
    private var extraTrackStart: (date: Date, cents: Double)?

    private var currentExtraRate: Double? {
        guard let u = usage, u.extraUsageCents > 0, let start = extraTrackStart else { return nil }
        let hours = Date().timeIntervalSince(start.date) / 3600
        guard hours > 0 else { return nil }
        return (u.extraUsageCents - start.cents) / hours
    }

    private lazy var popoverVC: PopoverViewController = {
        let vc = PopoverViewController()
        vc.onRefresh = { [weak self] in self?.refresh() }
        vc.onQuit = { NSApp.terminate(nil) }
        return vc
    }()
    private lazy var popover: NSPopover = {
        let p = NSPopover()
        p.contentViewController = popoverVC
        p.behavior = .transient
        p.delegate = self
        return p
    }()

    func applicationDidFinishLaunching(_ notification: Notification) {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = statusItem.button {
            button.image = renderMenuBarIcon(usage: nil)
            button.action = #selector(togglePopover(_:))
            button.target = self
        }
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 300, repeats: true) { [weak self] _ in
            self?.refresh()
        }
        timer?.tolerance = 30
    }

    @objc private func togglePopover(_ sender: NSStatusBarButton) {
        if popover.isShown {
            closePopover()
        } else {
            updatePopover()
            popover.show(relativeTo: sender.bounds, of: sender, preferredEdge: .minY)
            eventMonitor = NSEvent.addGlobalMonitorForEvents(
                matching: [.leftMouseDown, .rightMouseDown]
            ) { [weak self] _ in
                self?.closePopover()
            }
        }
    }

    private func closePopover() {
        popover.performClose(nil)
    }

    /// Also called when the popover closes by itself, for example with Escape.
    func popoverDidClose(_ notification: Notification) {
        if let monitor = eventMonitor {
            NSEvent.removeMonitor(monitor)
            eventMonitor = nil
        }
    }

    private func updatePopover() {
        popoverVC.update(usage: usage, extraRate: currentExtraRate, updatedAt: updatedAt,
                         error: lastError, refreshing: isRefreshing)
    }

    private func refresh() {
        guard !isRefreshing else { return }
        isRefreshing = true
        if popover.isShown { updatePopover() }
        Task { @MainActor in
            let result = await loadUsage(gate: renewalGate)
            isRefreshing = false
            switch result {
            case .success(let data):
                usage = data
                updatedAt = Date()
                lastError = nil
                trackExtraUsage(data)
            case .failure(let error):
                NSLog("[ClaudeBar] %@", error.rawValue)
                lastError = error
            }
            updateStatusItem()
            if popover.isShown { updatePopover() }
        }
    }

    private func trackExtraUsage(_ data: UsageData) {
        guard data.extraUsageCents > 0 else {
            extraTrackStart = nil
            return
        }
        let now = Date()
        if let start = extraTrackStart, Calendar.current.isDate(start.date, inSameDayAs: now),
           data.extraUsageCents >= start.cents { return }
        extraTrackStart = (date: now, cents: data.extraUsageCents)
    }

    private func updateStatusItem() {
        guard let button = statusItem.button else { return }
        var summary = "Claude usage"
        if let usage = usage {
            let extraDelta = extraTrackStart.map { max(0, usage.extraUsageCents - $0.cents) } ?? 0
            button.image = renderMenuBarIcon(usage: usage, extraDelta: extraDelta)
            summary = "Claude usage: 5h \(Int(usage.fiveHourPct))%, 7d \(Int(usage.sevenDayPct))%"
        } else {
            button.image = renderErrorIcon()
        }
        if let error = lastError { summary += ". \(error.rawValue)" }
        // Dimmed: the numbers are the last known ones
        button.alphaValue = usage != nil && lastError != nil ? 0.5 : 1
        button.toolTip = summary
        button.setAccessibilityLabel(summary)
    }
}

// MARK: - Entry Point

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
