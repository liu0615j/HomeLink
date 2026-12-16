import SwiftUI

// 家链 HomeLink iOS 主 App 入口。
// 界面按 tai 定案：白底黑字、列表式结构，名字与图标为 HomeLink。
@main
struct HomeLinkApp: App {
    @StateObject private var manager = TunnelManager()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(manager)
        }
    }
}
