import SwiftUI

@main
struct WalkieTalkieApp: App {
    @StateObject private var walkie = Walkie()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(walkie)
        }
    }
}
