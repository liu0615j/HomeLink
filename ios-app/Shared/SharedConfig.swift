import Foundation

// 主 App 与 PacketTunnel 扩展共享的配置：App Group 容器、
// 数据目录、跨进程状态（扩展写、主 App 读）。
enum SharedConfig {
    static let appGroupID = "group.com.liu0615j.homelink"
    static let appBundleID = "com.liu0615j.homelink"
    static let tunnelBundleID = "com.liu0615j.homelink.PacketTunnel"

    // 与安卓版一致的隧道参数（LinkVpnService：MTU 1280、DNS 1.1.1.1/1.0.0.1、
    // 只走 IPv4 默认路由、地址用 WARP 账户分配的 IPv4）。
    static let tunnelMTU = 1280
    static let dnsServers = ["1.1.1.1", "1.0.0.1"]
    static let fallbackTunnelIP = "172.16.0.2"

    static let countries: [(cc: String, label: String)] = [
        ("JP", "日本"), ("US", "美国"), ("KR", "韩国"),
        ("GB", "英国"), ("DE", "德国"),
    ]

    /// App Group 共享容器下的 Go 数据目录（link/）。
    /// 登录会话、WARP 账户、代理共享开关都在这里，主 App 与扩展共用。
    static func dataDirPath() -> String {
        let fm = FileManager.default
        if let container = fm.containerURL(forSecurityApplicationGroupIdentifier: appGroupID) {
            return container.appendingPathComponent("link", isDirectory: true).path
        }
        // 拿不到 App Group（签名未配好时）退回本进程沙盒，连接功能不可用，
        // 但界面不崩；正式签名后 entitlements 里有 App Group，不会走这里。
        let docs = fm.urls(for: .documentDirectory, in: .userDomainMask).first
        return (docs ?? fm.temporaryDirectory)
            .appendingPathComponent("link", isDirectory: true).path
    }

    static var defaults: UserDefaults {
        UserDefaults(suiteName: appGroupID) ?? .standard
    }

    // 跨进程状态键：扩展进程写阶段/错误/出口，主 App 定时读来显示。
    enum Key {
        static let phase = "hl_phase"
        static let error = "hl_error"
        static let endpoint = "hl_endpoint"
        static let homeName = "hl_homeName"
        static let homeCC = "hl_homeCC"
        static let wantHome = "hl_wantHome"
    }

    static func writeStatus(phase: String, error: String) {
        defaults.set(phase, forKey: Key.phase)
        defaults.set(error, forKey: Key.error)
    }
}
