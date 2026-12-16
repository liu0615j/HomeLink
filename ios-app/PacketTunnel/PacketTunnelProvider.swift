import Foundation
import NetworkExtension

// 家链 PacketTunnel 扩展：Go 核心（WARP MASQUE + 家宽链 + 谷歌登录门禁）
// 经 gomobile XCFramework 链接进本扩展进程内运行。
// 时序与安卓一致：先连通隧道、再接管流量，避免「已接管但隧道没通」
// 的流量黑洞。扩展自己的连接默认不进隧道，无需防回环处理。
// 签名需要付费 Apple Developer 账号的 NetworkExtension 权限。
class PacketTunnelProvider: NEPacketTunnelProvider {

    private var packetHandler: PacketHandlerAdapter?
    private var eventHandler: EventHandlerAdapter?
    private let stateLock = NSLock()
    private var running = false
    private var settingsApplied = false

    private static let errorDomain = "com.liu0615j.homelink"

    private func makeError(_ message: String) -> NSError {
        NSError(domain: Self.errorDomain, code: 1,
                userInfo: [NSLocalizedDescriptionKey: message])
    }

    // MARK: - 启动

    override func startTunnel(options: [String: NSObject]?,
                              completionHandler: @escaping (Error?) -> Void) {
        let homeCC = (options?["homeCC"] as? String)
            ?? ((protocolConfiguration as? NETunnelProviderProtocol)?
                .providerConfiguration?["homeCC"] as? String)
            ?? ""

        // Go 核心初始化：数据目录在 App Group 共享容器，
        // 登录会话/账户与主 App 共用同一份文件；扩展只读会话，不做 OAuth。
        let configError = GoBridge.configureExtension(dataDir: SharedConfig.dataDirPath())
        if !configError.isEmpty {
            SharedConfig.writeStatus(phase: "连接失败", error: configError)
            completionHandler(makeError(configError))
            return
        }
        // 谷歌登录门禁（扩展进程独立判定，只读共享会话文件）：
        // 未登录/待同意/被停用/到期直接拒绝，不建隧道。
        if !GoBridge.isAllowed() {
            let reason = GoBridge.authStatus()["reason"] as? String
                ?? "还没登录谷歌账号，请先登录"
            SharedConfig.writeStatus(phase: "未登录", error: reason)
            completionHandler(makeError(reason))
            return
        }
        if !GoBridge.hasAccount() {
            let reason = "还没有 WARP 账户，请先在「账号」页点「注册新账户」"
            SharedConfig.writeStatus(phase: "连接失败", error: reason)
            completionHandler(makeError(reason))
            return
        }

        installHandlers()
        SharedConfig.writeStatus(phase: "正在连接…", error: "")

        // StartConnection 阻塞到连通/失败（最长约 90 秒），放后台队列；
        // 连通后再设隧道网络参数并开始泵包，最后回调系统。
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else {
                completionHandler(NSError(
                    domain: PacketTunnelProvider.errorDomain, code: 1,
                    userInfo: [NSLocalizedDescriptionKey: "扩展已退出"]))
                return
            }
            let err = GoBridge.startConnection(homeCC: homeCC)
            let status = GoBridge.status()
            let warpOn = status["warpOn"] as? Bool ?? false
            if !warpOn {
                let message = err.isEmpty ? "连接失败" : err
                SharedConfig.writeStatus(phase: "连接失败", error: message)
                self.teardownCore()
                completionHandler(self.makeError(message))
                return
            }
            // WARP 已通（家宽失败时 err 非空但隧道可用，与安卓一致：
            // 只摘家宽、保持 WARP，错误写给主 App 显示）。
            SharedConfig.defaults.set(status["endpoint"] as? String ?? "",
                                      forKey: SharedConfig.Key.endpoint)
            SharedConfig.defaults.set(status["homeName"] as? String ?? "",
                                      forKey: SharedConfig.Key.homeName)
            SharedConfig.writeStatus(
                phase: status["phase"] as? String ?? "已连接",
                error: err)

            self.applyTunnelSettings { [weak self] settingsError in
                guard let self else {
                    completionHandler(nil)
                    return
                }
                if let settingsError {
                    let message = "设置隧道网络失败：\(settingsError.localizedDescription)"
                    SharedConfig.writeStatus(phase: "连接失败", error: message)
                    GoBridge.stopConnection()
                    self.teardownCore()
                    completionHandler(self.makeError(message))
                    return
                }
                self.stateLock.lock()
                self.running = true
                self.settingsApplied = true
                self.stateLock.unlock()
                self.startPacketLoop()
                completionHandler(nil)
            }
        }
    }

    /// 隧道网络参数与安卓版一致：账户分配的 IPv4/32、IPv4 默认路由、
    /// DNS 1.1.1.1 + 1.0.0.1、MTU 1280；不设 IPv6，避免 v6 出口黑洞。
    private func applyTunnelSettings(completion: @escaping (Error?) -> Void) {
        var v4 = GoBridge.accountV4()
        if v4.isEmpty {
            v4 = SharedConfig.fallbackTunnelIP
        }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "172.16.0.1")
        let ipv4 = NEIPv4Settings(addresses: [v4], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4
        settings.dnsSettings = NEDNSSettings(servers: SharedConfig.dnsServers)
        settings.mtu = NSNumber(value: SharedConfig.tunnelMTU)
        setTunnelNetworkSettings(settings, completionHandler: completion)
    }

    // MARK: - 包泵

    private func installHandlers() {
        // 引擎 → 系统：Go 回调的包写回 packetFlow。
        // 隧道参数生效前先丢弃（TCP 会重传），避免写进未就绪的隧道。
        let packet = PacketHandlerAdapter { [weak self] pkt in
            guard let self else { return }
            self.stateLock.lock()
            let ready = self.settingsApplied
            self.stateLock.unlock()
            guard ready else { return }
            self.packetFlow.writePackets([pkt], withProtocols: [NSNumber(value: AF_INET)])
        }
        packetHandler = packet
        GoBridge.setPacketHandler(packet)

        // Go 日志/进度 → 共享容器，主 App 轮询显示。
        let event = EventHandlerAdapter { json in
            guard let data = json.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: data),
                  let dict = obj as? [String: Any],
                  dict["type"] as? String == "progress",
                  let phase = dict["phase"] as? String else {
                return
            }
            SharedConfig.defaults.set(phase, forKey: SharedConfig.Key.phase)
        }
        eventHandler = event
        GoBridge.setEventHandler(event)
    }

    /// 系统 → 引擎：readPackets 循环逐包喂给 Go 核心。
    private func startPacketLoop() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            for pkt in packets {
                GoBridge.injectPacket(pkt)
            }
            self.stateLock.lock()
            let stillRunning = self.running
            self.stateLock.unlock()
            if stillRunning {
                self.startPacketLoop()
            }
        }
    }

    // MARK: - 停止

    override func stopTunnel(with reason: NEProviderStopReason,
                             completionHandler: @escaping () -> Void) {
        stateLock.lock()
        running = false
        settingsApplied = false
        stateLock.unlock()
        GoBridge.stopConnection()
        teardownCore()
        SharedConfig.writeStatus(phase: "", error: "")
        completionHandler()
    }

    private func teardownCore() {
        GoBridge.setPacketHandler(nil)
        GoBridge.setEventHandler(nil)
        packetHandler = nil
        eventHandler = nil
        stateLock.lock()
        running = false
        settingsApplied = false
        stateLock.unlock()
    }

    // MARK: - 主 App 消息 / 睡眠唤醒

    /// 主 App 可发消息查询扩展内 Go 状态（返回 StatusJSON）。
    override func handleAppMessage(_ messageData: Data,
                                   completionHandler: ((Data?) -> Void)?) {
        let status = GoBridge.status()
        let data = try? JSONSerialization.data(withJSONObject: status)
        completionHandler?(data)
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func wake() {
        // Go 核心有 QUIC 保活，唤醒后无需额外处理；
        // 隧道若已断，泵出错会走断开路径，主 App 显示未连接。
    }
}
