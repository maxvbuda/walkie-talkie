import AVFoundation
import CryptoKit
import DeviceCheck
import SwiftUI
import WatchKit

/// Talks to the relay: keeps the friend list in sync, records a clip while the
/// button is held, and plays clips that friends send.
@MainActor
final class Walkie: NSObject, ObservableObject, AVAudioPlayerDelegate {
    enum Activity: Equatable { case idle, talking(String), listening(String) }

    private static let host = "walkie-relay.maxvbuda.workers.dev"

    /// Both live in the Keychain so they stay out of backups and plain app storage.
    @Published var username: String { didSet { Keychain.set(username.isEmpty ? nil : username, for: "username") } }
    @Published private(set) var isRegistering = false
    @Published private(set) var blocked: [String] = []
    @Published private(set) var friends: [String] = []
    @Published private(set) var incoming: [String] = []
    @Published private(set) var outgoing: [String] = []
    @Published private(set) var activity: Activity = .idle
    @Published private(set) var isConnected = false
    @Published var message: String?

    // End-to-end encryption state.
    private var identity: Secure.Identity?
    private var friendKeys: [String: Secure.PublicIdentity] = [:]
    private var requestedKeys: Set<String> = []
    private var locked: [(String, Data)] = []   // clips waiting for their sender's key
    private var sentKey = false

    private var socket: URLSessionWebSocketTask?
    private var recorder: AVAudioRecorder?
    private var player: AVAudioPlayer?
    private var queue: [(String, Data)] = []
    private var reconnectTask: Task<Void, Never>?
    private var reconnectAttempts = 0
    private var target: String?
    private var holding = false

    private var clipURL: URL { FileManager.default.temporaryDirectory.appendingPathComponent("clip.m4a") }

    override init() {
        username = Keychain.get("username") ?? ""
        super.init()
    }

    // MARK: Keys

    /// This watch's long-term keys, created on first use and kept in the Keychain.
    private func loadIdentity() throws -> Secure.Identity {
        if let identity { return identity }
        if let stored = Keychain.get("identity"), let restored = try? Secure.Identity(stored: stored) {
            identity = restored
            return restored
        }
        let fresh = try Secure.Identity()
        Keychain.set(fresh.stored, for: "identity")
        identity = fresh
        return fresh
    }

    private func requestKeys(_ names: [String]) {
        let wanted = names.filter { !requestedKeys.contains($0) }
        guard !wanted.isEmpty else { return }
        requestedKeys.formUnion(wanted)
        send(["type": "getkeys", "names": wanted])
    }

    private func store(keys: [String: String]) {
        var pins = (try? JSONSerialization.jsonObject(with: Data((Keychain.get("pins") ?? "{}").utf8))) as? [String: String] ?? [:]
        for (name, b64) in keys {
            requestedKeys.remove(name)
            guard let bundle = Data(base64Encoded: b64), let key = try? Secure.PublicIdentity(bundle: bundle) else { continue }
            let print = Secure.fingerprint(bundle)
            if let pinned = pins[name], pinned != print {
                message = "\(name)'s security code changed. Compare codes with them if you didn't expect this."
            }
            pins[name] = print
            friendKeys[name] = key
        }
        if let data = try? JSONSerialization.data(withJSONObject: pins) { Keychain.set(String(decoding: data, as: UTF8.self), for: "pins") }
        processLocked()
    }

    /// The code two friends compare to confirm nobody swapped a key.
    func securityCode(for friend: String) -> String? {
        guard let mine = try? loadIdentity(), let theirs = friendKeys[friend] else { return nil }
        return Secure.safetyCode(mine.publicBundle, theirs.bundle)
    }

    private func processLocked() {
        guard let me = try? loadIdentity() else { return }
        var waiting: [(String, Data)] = []
        for (from, blob) in locked {
            guard let key = friendKeys[from] else { waiting.append((from, blob)); requestKeys([from]); continue }
            if let audio = try? Secure.open(blob, from: from, to: username, me: me, sender: key) {
                queue.append((from, audio))
            } // anything that fails to verify or decrypt is dropped
        }
        locked = waiting
        playNext()
    }

    // MARK: Account

    private struct RegistrationError: Error { let text: String }

    private static func clean(_ raw: String) -> String {
        raw.lowercased().filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_") }
    }

    private func post(_ path: String, _ body: [String: Any]) async throws -> (Int, [String: Any]) {
        var request = URLRequest(url: URL(string: "https://\(Self.host)\(path)")!)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, response) = try await URLSession.shared.data(for: request)
        let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        return ((response as? HTTPURLResponse)?.statusCode ?? 0, object)
    }

    /// Creates the account. The server only accepts this from a genuine copy of
    /// the app (Apple App Attest), and only one username per watch key.
    func register(_ raw: String) async {
        let name = Self.clean(raw)
        guard (3...20).contains(name.count) else {
            message = "Use 3–20 letters, numbers or _"
            return
        }
        isRegistering = true
        defer { isRegistering = false }
        do {
            let token = try await requestToken(for: name)
            Keychain.set(token, for: "token")
            username = name
            connect()
        } catch let error as RegistrationError {
            message = error.text
        } catch {
            message = "Couldn't verify this watch. Try again."
        }
    }

    private func requestToken(for name: String) async throws -> String {
        func fail(_ object: [String: Any]) -> RegistrationError {
            RegistrationError(text: object["error"] as? String ?? "Something went wrong. Try again.")
        }
        let publicKey = try loadIdentity().publicBundle.base64EncodedString()
        let service = DCAppAttestService.shared
        guard service.isSupported else {
            #if DEBUG
            // Simulators can't attest. Only works against a local relay started with ALLOW_DEV_REGISTER.
            let (code, object) = try await post("/register", ["dev": true, "keyId": UUID().uuidString, "username": name, "publicKey": publicKey])
            guard code == 200, let token = object["token"] as? String else { throw fail(object) }
            return token
            #else
            throw RegistrationError(text: "This watch can't verify the app.")
            #endif
        }
        // A fresh key per attempt: a key can only be attested once.
        let keyId = try await service.generateKey()
        let (code, object) = try await post("/challenge", ["keyId": keyId, "username": name])
        guard code == 200, let challenge = object["challenge"] as? String else { throw fail(object) }
        // The attestation covers the public key, so only the genuine app can vouch for it.
        let hash = Data(SHA256.hash(data: Data("\(challenge)|\(name)|\(publicKey)".utf8)))
        let attestation = try await service.attestKey(keyId, clientDataHash: hash)
        let (code2, object2) = try await post("/register", [
            "keyId": keyId, "attestation": attestation.base64EncodedString(),
            "challenge": challenge, "username": name, "publicKey": publicKey,
        ])
        guard code2 == 200, let token = object2["token"] as? String else { throw fail(object2) }
        return token
    }

    // MARK: Connection

    func connect() {
        reconnectTask?.cancel()
        socket?.cancel()
        isConnected = false
        sentKey = false
        requestedKeys = []
        guard !username.isEmpty, let token = Keychain.get("token"),
              let url = URL(string: "wss://\(Self.host)/?user=\(username)") else { return }
        var request = URLRequest(url: url)
        request.setValue(token, forHTTPHeaderField: "X-Token")
        let task = URLSession.shared.webSocketTask(with: request)
        task.maximumMessageSize = 4 * 1024 * 1024 // key bundles and clips are larger than the 1 MB default
        socket = task
        task.resume()
        receive(on: task)
    }

    private func receive(on task: URLSessionWebSocketTask) {
        task.receive { [weak self] result in
            Task { @MainActor in
                guard let self, task === self.socket else { return }
                switch result {
                case .success(let message):
                    if case .string(let text) = message { self.handle(text) }
                    self.receive(on: task)
                case .failure:
                    self.isConnected = false
                    let status = (task.response as? HTTPURLResponse)?.statusCode
                    if status == 401 || status == 403 {
                        // The server no longer recognises this account (e.g. it was banned).
                        Keychain.set(nil, for: "token")
                        self.username = ""
                        self.message = "This account isn't available anymore."
                    } else {
                        self.scheduleReconnect()
                    }
                }
            }
        }
    }

    private func scheduleReconnect() {
        reconnectTask?.cancel()
        reconnectTask = Task {
            // Back off (3s, 6s, 12s … 60s) so an outage doesn't turn every watch into a request flood.
            let delay = min(60, 3 * (1 << min(reconnectAttempts, 5)))
            reconnectAttempts += 1
            try? await Task.sleep(for: .seconds(delay))
            if !Task.isCancelled { connect() }
        }
    }

    private func handle(_ text: String) {
        guard let obj = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any],
              let type = obj["type"] as? String else { return }
        switch type {
        case "state":
            isConnected = true
            reconnectAttempts = 0
            friends = obj["friends"] as? [String] ?? []
            incoming = obj["incoming"] as? [String] ?? []
            outgoing = obj["outgoing"] as? [String] ?? []
            blocked = obj["blocked"] as? [String] ?? []
            if !sentKey, let identity = try? loadIdentity() {
                sentKey = true
                send(["type": "key", "key": identity.publicBundle.base64EncodedString()])
            }
            requestKeys(friends.filter { friendKeys[$0] == nil })
            friendKeys = friendKeys.filter { friends.contains($0.key) }
        case "keys":
            store(keys: obj["keys"] as? [String: String] ?? [:])
        case "keychanged":
            if let who = obj["who"] as? String {
                friendKeys[who] = nil
                requestKeys([who])
            }
        case "deleted":
            wipeAccount()
        case "error", "info":
            message = obj["message"] as? String
        case "clip":
            if let from = obj["from"] as? String, let b64 = obj["audio"] as? String,
               let blob = Data(base64Encoded: b64) {
                locked.append((from, blob))
                processLocked()
            }
        default: break
        }
    }

    private func send(_ object: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: object) else { return }
        socket?.send(.string(String(decoding: data, as: UTF8.self))) { _ in }
    }

    // MARK: Friends

    func addFriend(_ raw: String) {
        let name = raw.lowercased().trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else { return }
        send(["type": "request", "to": name])
    }
    func accept(_ name: String) { send(["type": "accept", "from": name]) }
    func decline(_ name: String) { send(["type": "decline", "from": name]) }
    func unfriend(_ name: String) { send(["type": "unfriend", "who": name]) }
    func block(_ name: String) { send(["type": "block", "who": name]) }
    func unblock(_ name: String) { send(["type": "unblock", "who": name]) }
    /// Reporting also blocks the person.
    func report(_ name: String, reason: String) { send(["type": "report", "who": name, "reason": reason]) }

    // MARK: Account deletion

    /// Asks the server to erase the account. The local wipe happens when it confirms.
    func deleteAccount() { send(["type": "delete"]) }

    private func wipeAccount() {
        reconnectTask?.cancel()
        socket?.cancel()
        socket = nil
        for key in ["token", "username", "identity", "pins"] { Keychain.set(nil, for: key) }
        identity = nil
        friendKeys = [:]; locked = []; queue = []
        friends = []; incoming = []; outgoing = []; blocked = []
        isConnected = false
        username = ""
        message = "Your account was deleted."
    }

    // MARK: Playback

    private func playNext() {
        guard player == nil, activity == .idle, !queue.isEmpty else { return }
        let (from, audio) = queue.removeFirst()
        do {
            try AVAudioSession.sharedInstance().setCategory(.playback)
            try AVAudioSession.sharedInstance().setActive(true)
            player = try AVAudioPlayer(data: audio)
            player?.delegate = self
            player?.play()
            activity = .listening(from)
            WKInterfaceDevice.current().play(.notification)
        } catch { player = nil }
    }

    nonisolated func audioPlayerDidFinishPlaying(_ p: AVAudioPlayer, successfully: Bool) {
        Task { @MainActor in
            player = nil
            if case .listening = activity { activity = .idle }
            playNext()
        }
    }

    // MARK: Talking

    func buttonDown(to friend: String) {
        holding = true
        target = friend
        player?.stop(); player = nil
        if case .listening = activity { activity = .idle }
        AVAudioApplication.requestRecordPermission { [weak self] granted in
            Task { @MainActor in
                guard let self, granted else { return }
                self.beginRecording()
            }
        }
    }

    func buttonUp() {
        holding = false
        stopTalking()
    }

    private func beginRecording() {
        guard holding, let target, activity == .idle else { return }
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.playAndRecord, mode: .default)
            try session.setActive(true)
            let settings: [String: Any] = [
                AVFormatIDKey: kAudioFormatMPEG4AAC,
                AVSampleRateKey: 16_000,
                AVNumberOfChannelsKey: 1,
                AVEncoderBitRateKey: 24_000,
            ]
            recorder = try AVAudioRecorder(url: clipURL, settings: settings)
            recorder?.record(forDuration: 60)
            activity = .talking(target)
            WKInterfaceDevice.current().play(.start)
        } catch { activity = .idle }
    }

    private func stopTalking() {
        guard case .talking(let friend) = activity, let recorder else { return }
        recorder.stop()
        self.recorder = nil
        WKInterfaceDevice.current().play(.stop)
        defer { activity = .idle; playNext() }
        guard let data = try? Data(contentsOf: clipURL), data.count > 1_000 else { return } // ignore taps
        guard let recipient = friendKeys[friend] else {
            message = "Still securing the connection with \(friend). Try again in a moment."
            requestKeys([friend])
            return
        }
        guard let me = try? loadIdentity(),
              let blob = try? Secure.seal(data, from: username, to: friend, me: me, recipient: recipient) else {
            message = "Couldn't encrypt that message."
            return
        }
        send(["type": "clip", "to": friend, "audio": blob.base64EncodedString()])
    }
}
