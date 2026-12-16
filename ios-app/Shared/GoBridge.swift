import Foundation
import Iosbridge

// Go 核心（gomobile XCFramework）的 Swift 封装。
// 所有 Iosbridge* 调用都集中在这里：首次 macOS CI 编译若发现
// gomobile 生成的命名与此处不一致，只改这个文件。
// 约定与 Go 侧一致：返回 String 时空串 = 成功，非空 = 中文错误原因。
enum GoBridge {
    static func version() -> String { IosbridgeVersion() }

    @discardableResult
    static func configure(dataDir: String) -> String {
        IosbridgeConfigure(dataDir)
    }

    static func activate(code: String) -> String {
        IosbridgeActivate(code)
    }

    static func isActivated() -> Bool { IosbridgeIsActivated() }

    /// {"activated":Bool,"name":String,"reason":String}
    static func activationStatus() -> [String: Any] {
        parseJSON(IosbridgeActivationStatusJSON())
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
final class PacketHandlerAdapter: NSObject, IosbridgePacketHandler {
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
final class EventHandlerAdapter: NSObject, IosbridgeEventHandler {
    private let onEvent: (String) -> Void

    init(_ onEvent: @escaping (String) -> Void) {
        self.onEvent = onEvent
    }

    func onEvent(_ eventJSON: String?) {
        guard let eventJSON else { return }
        onEvent(eventJSON)
    }
}
