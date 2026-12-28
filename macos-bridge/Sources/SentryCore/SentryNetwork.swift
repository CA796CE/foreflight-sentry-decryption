import Foundation
import Darwin

// MARK: - UDP Discovery Announcer (Port 63093)

public final class SentryDiscoveryAnnouncer {
    private var timer: DispatchSourceTimer?
    private let queue = DispatchQueue(label: "org.freeavionics.SentryBridge.discovery")
    private var sockFD: Int32 = -1
    private let listenPort: UInt16

    public init(listenPort: UInt16 = 4000) {
        self.listenPort = listenPort
    }

    public func start(intervalSeconds: TimeInterval = 5.0) {
        stop()
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return }
        var broadcast: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &broadcast, socklen_t(MemoryLayout<Int32>.size))
        sockFD = fd

        let payload = "{\"App\":\"SentryBridge\",\"GDL90\":{\"port\":\(listenPort)}}".data(using: .utf8)!
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now(), repeating: intervalSeconds)
        t.setEventHandler { [weak self] in
            self?.sendBroadcast(payload: payload)
        }
        timer = t
        t.resume()
    }

    public func stop() {
        timer?.cancel()
        timer = nil
        if sockFD >= 0 {
            close(sockFD)
            sockFD = -1
        }
    }

    private func sendBroadcast(payload: Data) {
        guard sockFD >= 0 else { return }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = CFSwapInt16HostToBig(63093)
        addr.sin_addr.s_addr = INADDR_BROADCAST

        payload.withUnsafeBytes { ptr in
            withUnsafePointer(to: &addr) { addrPtr in
                addrPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    _ = sendto(sockFD, ptr.baseAddress, payload.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
    }

    deinit { stop() }
}

// MARK: - UDP Listener (Default Port 4000)

public final class GDL90UDPListener {
    private var sockFD: Int32 = -1
    private var readSource: DispatchSourceRead?
    private let queue = DispatchQueue(label: "org.freeavionics.SentryBridge.udpListener")

    public init() {}

    public func start(port: UInt16 = 4000, onDatagram: @escaping @Sendable (Data) -> Void) throws {
        stop()
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "Failed to create UDP socket"])
        }
        var reuse: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &reuse, socklen_t(MemoryLayout<Int32>.size))

        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = CFSwapInt16HostToBig(port)
        addr.sin_addr.s_addr = INADDR_ANY

        let bindRes = withUnsafePointer(to: &addr) { addrPtr in
            addrPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0 else {
            let err = Int(errno)
            close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: err, userInfo: [NSLocalizedDescriptionKey: "Failed to bind UDP port \(port) (errno \(err))"])
        }

        sockFD = fd
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        src.setEventHandler {
            var buf = [UInt8](repeating: 0, count: 8192)
            while true {
                let n = recv(fd, &buf, buf.count, 0)
                if n > 0 {
                    onDatagram(Data(buf[0..<n]))
                } else {
                    break
                }
            }
        }
        src.setCancelHandler {
            close(fd)
        }
        readSource = src
        src.resume()
    }

    public func stop() {
        readSource?.cancel()
        readSource = nil
        sockFD = -1
    }

    deinit { stop() }
}

// MARK: - UDP Rebroadcaster

public final class GDL90UDPBroadcaster {
    private var sockFD: Int32 = -1

    public init() {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        if fd >= 0 {
            var broadcast: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &broadcast, socklen_t(MemoryLayout<Int32>.size))
            sockFD = fd
        }
    }

    @discardableResult
    public func send(_ data: Data, host: String, port: UInt16) -> Bool {
        guard sockFD >= 0, !data.isEmpty else { return false }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = CFSwapInt16HostToBig(port)

        guard inet_pton(AF_INET, host, &addr.sin_addr) == 1 else {
            return false
        }

        let sent = data.withUnsafeBytes { ptr in
            withUnsafePointer(to: &addr) { addrPtr in
                addrPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    sendto(sockFD, ptr.baseAddress, data.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        return sent == data.count
    }

    deinit {
        if sockFD >= 0 {
            close(sockFD)
        }
    }
}

// MARK: - Sentry HTTP Settings Client

public enum SentryHTTPClient {
    public static func fetchSettings(host: String) async throws -> String {
        guard let url = URL(string: "http://\(host)/settings/") else {
            throw URLError(.badURL)
        }
        var req = URLRequest(url: url, timeoutInterval: 4.0)
        req.httpMethod = "GET"
        let (data, resp) = try await URLSession.shared.data(for: req)
        if let http = resp as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
            throw NSError(domain: "SentryHTTP", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: "HTTP \(http.statusCode)"])
        }
        return String(data: data, encoding: .utf8) ?? ""
    }

    public static func setPublicGDL90(host: String, enabled: Bool) async throws -> String {
        guard let url = URL(string: "http://\(host)/settings/?action=set") else {
            throw URLError(.badURL)
        }
        var req = URLRequest(url: url, timeoutInterval: 4.0)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let bodyObj: [String: Bool] = ["publicGDL90": enabled]
        req.httpBody = try JSONSerialization.data(withJSONObject: bodyObj)
        let (data, resp) = try await URLSession.shared.data(for: req)
        if let http = resp as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
            throw NSError(domain: "SentryHTTP", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: "HTTP \(http.statusCode)"])
        }
        return String(data: data, encoding: .utf8) ?? "OK"
    }
}

// MARK: - Sentry /stats WebSocket Client

public final class SentryStatsWebSocketClient {
    private var task: URLSessionWebSocketTask?
    private var isRunning = false
    private var reconnectTask: Task<Void, Never>?

    public init() {}

    public func connect(
        host: String,
        onMessage: @escaping @Sendable (String) -> Void,
        onStateChange: @escaping @Sendable (Bool, String?) -> Void
    ) {
        disconnect()
        isRunning = true
        openSocket(host: host, onMessage: onMessage, onStateChange: onStateChange)
    }

    private func openSocket(
        host: String,
        onMessage: @escaping @Sendable (String) -> Void,
        onStateChange: @escaping @Sendable (Bool, String?) -> Void
    ) {
        guard isRunning, let url = URL(string: "ws://\(host)/stats") else { return }
        let ws = URLSession.shared.webSocketTask(with: url)
        task = ws
        ws.resume()
        onStateChange(true, nil)
        receiveLoop(ws: ws, host: host, onMessage: onMessage, onStateChange: onStateChange)
    }

    private func receiveLoop(
        ws: URLSessionWebSocketTask,
        host: String,
        onMessage: @escaping @Sendable (String) -> Void,
        onStateChange: @escaping @Sendable (Bool, String?) -> Void
    ) {
        ws.receive { [weak self] result in
            guard let self, self.isRunning else { return }
            switch result {
            case .success(let message):
                switch message {
                case .string(let text):
                    onMessage(text)
                case .data(let data):
                    if let text = String(data: data, encoding: .utf8) {
                        onMessage(text)
                    }
                @unknown default:
                    break
                }
                self.receiveLoop(ws: ws, host: host, onMessage: onMessage, onStateChange: onStateChange)
            case .failure(let error):
                onStateChange(false, error.localizedDescription)
                self.scheduleReconnect(host: host, onMessage: onMessage, onStateChange: onStateChange)
            }
        }
    }

    private func scheduleReconnect(
        host: String,
        onMessage: @escaping @Sendable (String) -> Void,
        onStateChange: @escaping @Sendable (Bool, String?) -> Void
    ) {
        reconnectTask?.cancel()
        reconnectTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 2_500_000_000)
            guard let self, self.isRunning, !Task.isCancelled else { return }
            self.openSocket(host: host, onMessage: onMessage, onStateChange: onStateChange)
        }
    }

    public func disconnect() {
        isRunning = false
        reconnectTask?.cancel()
        reconnectTask = nil
        task?.cancel(with: .normalClosure, reason: nil)
        task = nil
    }

    deinit { disconnect() }
}
