import SwiftUI

struct ContentView: View {
    @EnvironmentObject var walkie: Walkie
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        Group {
            if walkie.username.isEmpty {
                SetupView()
            } else {
                FriendsView()
            }
        }
        .onAppear { walkie.connect() }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active, !walkie.isConnected { walkie.connect() }
        }
        .alert(walkie.message ?? "", isPresented: Binding(
            get: { walkie.message != nil }, set: { if !$0 { walkie.message = nil } })) {
            Button("OK", role: .cancel) {}
        }
    }
}

struct SetupView: View {
    @EnvironmentObject var walkie: Walkie
    @State private var name = ""

    var body: some View {
        ScrollView {
            VStack(spacing: 8) {
                Text("Pick a username").font(.headline)
                TextField("username", text: $name)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Text("One per watch, and it can't be changed.")
                    .font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
                if walkie.isRegistering {
                    ProgressView()
                } else {
                    Button("Continue") { Task { await walkie.register(name) } }
                        .disabled(name.count < 3)
                }
            }
            .padding(.horizontal)
        }
    }
}

struct FriendsView: View {
    @EnvironmentObject var walkie: Walkie

    var body: some View {
        NavigationStack {
            List {
                if case .listening(let who) = walkie.activity {
                    Label("\(who) is talking", systemImage: "speaker.wave.3.fill")
                        .foregroundStyle(.green)
                }
                if !walkie.incoming.isEmpty {
                    NavigationLink { RequestsView() } label: {
                        Label("\(walkie.incoming.count) request\(walkie.incoming.count == 1 ? "" : "s")",
                              systemImage: "person.crop.circle.badge.exclamationmark")
                            .foregroundStyle(.yellow)
                    }
                }
                Section {
                    ForEach(walkie.friends, id: \.self) { friend in
                        NavigationLink(friend) { TalkView(friend: friend) }
                            .swipeActions { Button("Remove", role: .destructive) { walkie.unfriend(friend) } }
                    }
                    NavigationLink { AddFriendView() } label: {
                        Label("Add friend", systemImage: "person.badge.plus")
                    }
                } footer: {
                    Text(walkie.isConnected ? "@\(walkie.username)" : "Connecting…")
                }
                Section {
                    NavigationLink { AccountView() } label: { Label("Account", systemImage: "person.crop.circle") }
                }
                if !walkie.blocked.isEmpty {
                    Section("Blocked") {
                        ForEach(walkie.blocked, id: \.self) { name in
                            Button { walkie.unblock(name) } label: {
                                Label("Unblock \(name)", systemImage: "hand.raised.slash")
                            }
                        }
                    }
                }
            }
            .navigationTitle("Chirp")
        }
    }
}

/// Block / report options for one person. `isFriend` adds "Remove friend".
struct PersonActions: ViewModifier {
    @EnvironmentObject var walkie: Walkie
    @Binding var isPresented: Bool
    let name: String
    var isFriend = false
    var onDone: () -> Void = {}

    func body(content: Content) -> some View {
        content.confirmationDialog(name, isPresented: $isPresented) {
            if isFriend { Button("Remove friend") { walkie.unfriend(name); onDone() } }
            Button("Block") { walkie.block(name); onDone() }
            Button("Report spam", role: .destructive) { walkie.report(name, reason: "spam"); onDone() }
            Button("Report harassment", role: .destructive) { walkie.report(name, reason: "harassment"); onDone() }
            Button("Report other", role: .destructive) { walkie.report(name, reason: "other"); onDone() }
        } message: {
            Text("Reporting also blocks them.")
        }
    }
}

struct TalkView: View {
    @EnvironmentObject var walkie: Walkie
    @Environment(\.dismiss) private var dismiss
    @State private var showActions = false
    let friend: String

    private var talking: Bool { walkie.activity == .talking(friend) }
    private var hearing: Bool { walkie.activity == .listening(friend) }

    var body: some View {
        VStack(spacing: 8) {
            Text(hearing ? "\(friend) is talking" : talking ? "Talking…" : "Hold to talk to \(friend)")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Circle()
                .fill(talking ? .red : hearing ? .green : .yellow.opacity(0.9))
                .overlay(Image(systemName: hearing ? "speaker.wave.3.fill" : "mic.fill")
                    .font(.system(size: 40)).foregroundStyle(.white))
                .scaleEffect(talking ? 0.92 : 1)
                .animation(.spring(duration: 0.2), value: talking)
                .gesture(DragGesture(minimumDistance: 0)
                    .onChanged { _ in if !talking, walkie.activity != .talking(friend) { walkie.buttonDown(to: friend) } }
                    .onEnded { _ in walkie.buttonUp() })
                .disabled(!walkie.isConnected)
            NavigationLink { SecurityCodeView(friend: friend) } label: {
                Label("Encrypted", systemImage: "lock.fill").font(.footnote)
            }
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)
        }
        .padding(.horizontal)
        .navigationTitle(friend)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button { showActions = true } label: { Image(systemName: "ellipsis.circle") }
            }
        }
        .modifier(PersonActions(isPresented: $showActions, name: friend, isFriend: true) { dismiss() })
    }
}

struct AddFriendView: View {
    @EnvironmentObject var walkie: Walkie
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""

    var body: some View {
        VStack(spacing: 8) {
            TextField("Their username", text: $name)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            Button("Send request") { walkie.addFriend(name); dismiss() }
                .disabled(name.isEmpty)
            if !walkie.outgoing.isEmpty {
                Text("Waiting on: \(walkie.outgoing.joined(separator: ", "))")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }
        .navigationTitle("Add friend")
    }
}

struct RequestsView: View {
    @EnvironmentObject var walkie: Walkie
    @State private var target: String?

    var body: some View {
        List(walkie.incoming, id: \.self) { name in
            VStack(alignment: .leading) {
                Text(name).font(.headline)
                HStack {
                    Button { walkie.accept(name) } label: { Image(systemName: "checkmark") }.tint(.green)
                    Button { walkie.decline(name) } label: { Image(systemName: "xmark") }.tint(.red)
                    Button { target = name } label: { Image(systemName: "hand.raised") }
                }
            }
        }
        .navigationTitle("Requests")
        .modifier(PersonActions(isPresented: Binding(get: { target != nil }, set: { if !$0 { target = nil } }),
                                name: target ?? ""))
    }
}

struct SecurityCodeView: View {
    @EnvironmentObject var walkie: Walkie
    let friend: String

    var body: some View {
        ScrollView {
            VStack(spacing: 8) {
                Image(systemName: "lock.shield.fill").font(.title2).foregroundStyle(.green)
                if let code = walkie.securityCode(for: friend) {
                    Text(code).font(.system(.title3, design: .monospaced)).multilineTextAlignment(.center)
                    Text("Messages with \(friend) are end-to-end encrypted with post-quantum cryptography. If \(friend)'s watch shows this same code, nobody is listening in.")
                        .font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
                } else {
                    ProgressView()
                    Text("Getting \(friend)'s keys…").font(.footnote).foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal)
        }
        .navigationTitle("Security code")
    }
}

struct AccountView: View {
    @EnvironmentObject var walkie: Walkie
    @State private var confirming = false

    var body: some View {
        List {
            Section("Signed in as") { Text("@\(walkie.username)") }
            Section {
                Button("Delete account", role: .destructive) { confirming = true }
                    .disabled(!walkie.isConnected)
            } footer: {
                Text("Permanently removes your username, friends and requests from the server.")
            }
        }
        .navigationTitle("Account")
        .confirmationDialog("Delete @\(walkie.username)?", isPresented: $confirming, titleVisibility: .visible) {
            Button("Delete forever", role: .destructive) { walkie.deleteAccount() }
        } message: {
            Text("This can't be undone.")
        }
    }
}
