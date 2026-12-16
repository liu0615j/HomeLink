import Foundation
import Iosbridge

// Go 核心（gomobile XCFramework）的 Swift 封装。
// 所有 Iosbridge* 调用都集中在这里，命名已按 macOS CI 实际
// 生成结果核对（run #5）：gomobile 为每个 Go 接口同时生成同名
// ObjC 类与协议，Swift 导入时协议名自动加 Protocol 后缀
// （如 IosbridgePacketHandlerProtocol），适配器须遵守带后缀的协议。
// 约定与 Go 侧一致：返回 String 时空串 = 成功，非空 = 中文错误原因。
enum GoBridge {
    static func version() -> String { IosbridgeVersion() }

    @discardableResult
    static func configure(dataDir: String) -> String {
        IosbridgeConfigure(dataDir)
    }

    /// PacketTunnel 扩展用：会话文件只读，不做 OAuth。
    @discardableResult
    static func configureExtension(dataDir: String) -> String {
        IosbridgeConfigureExtension(dataDir)
    }

    static func isAllowed() -> Bool { IosbridgeIsAllowed() }

    /// auth.State JSON：loggedIn/allowed/status/email/reason/plan/到期时间。
    static func authStatus() -> [String: Any] {
        parseJSON(IosbridgeAuthStatusJSON())
    }

    /// {"ok":Bool,"authUrl":String,"redirectURI":String} 或 {"ok":false,"error":String}
    static func beginGoogleLogin() -> [String: Any] {
        parseJSON(IosbridgeBeginGoogleLogin())
    }

    /// 回调 URL 交 Go 校验 state 并换 token。阻塞调用，放后台队列。
    static func completeGoogleLogin(callbackURL: String) -> String {
        IosbridgeCompleteGoogleLogin(callbackURL)
    }

    /// 立即向后台复查状态。阻塞调用，放后台队列。
    static func checkAuth() -> [String: Any] {
        parseJSON(IosbridgeCheckAuth())
    }

    static func logoutAuth() -> String { IosbridgeLogoutAuth() }

    static func setLanShare(_ on: Bool) -> String { IosbridgeSetLanShare(on) }

    /// {"on":Bool,"active":Bool,"addr":String,"note":String}
    static func lanShareStatus() -> [String: Any] {
        parseJSON(IosbridgeLanShareStatusJSON())
    }

    static func hasAccount() -> Bool { IosbridgeHasAccount() }

    static func accountV4() -> String { IosbridgeAccountV4() }

    /// 阻塞调用（最长约 60 秒），必须放后台队列。
    static func registerAccount() -> String { IosbridgeRegisterAccount() }

    /// 阻塞调用（最长约 90 秒），必须放后台队列。
    /// homeCC 为空只连 WARP，非空连通后再链家宽。
    static func startConnection(homeCC: String) -> String {
        IosbridgeStartConnection(homeCC)
    }

    static func stopConnection() { IosbridgeStopConnection() }

    static func stopHome() { IosbridgeStopHome() }

    @discardableResult
    static func injectPacket(_ pkt: Data) -> Bool {
        IosbridgeInjectPacket(pkt)
    }

    static func status() -> [String: Any] {
        parseJSON(IosbridgeStatusJSON())
    }

    static func setPacketHandler(_ handler: PacketHandlerAdapter?) {
        IosbridgeSetPacketHandler(handler)
    }

    static func setEventHandler(_ handler: EventHandlerAdapter?) {
        IosbridgeSetEventHandler(handler)
    }

    private static func parseJSON(_ text: String) -> [String: Any] {
        guard let data = text.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data),
              let dict = obj as? [String: Any] else {
            return [:]
        }
        return dict
    }
}

/// 引擎写出包的回调适配器（Go → Swift → packetFlow.writePackets）。
final class PacketHandlerAdapter: NSObject, IosbridgePacketHandlerProtocol {
    private let onPacket: (Data) -> Void

    init(_ onPacket: @escaping (Data) -> Void) {
        self.onPacket = onPacket
    }

    func onPacket(_ pkt: Data?) {
        guard let pkt, !pkt.isEmpty else { return }
        onPacket(pkt)
    }
}

/// Go 日志/进度事件回调适配器（JSON 字符串）。
final class EventHandlerAdapter: NSObject, IosbridgeEventHandlerProtocol {
    private let onEvent: (String) -> Void

    init(_ onEvent: @escaping (String) -> Void) {
        self.onEvent = onEvent
    }

    func onEvent(_ eventJSON: String?) {
        guard let eventJSON else { return }
        onEvent(eventJSON)
    }
}
