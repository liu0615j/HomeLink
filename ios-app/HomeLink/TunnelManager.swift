import Foundation
import NetworkExtension

// 主 App 侧的隧道管理：加载/保存 NETunnelProviderManager、启停连接、
// 观察系统 VPN 状态，并轮询扩展进程写入共享容器的阶段/错误。
// 真正的连接与激活门禁在扩展进程的 Go 核心里，这里只做界面状态。
@MainActor
final class TunnelManager: ObservableObject {
    @Published var vpnStatus: NEVPNStatus = .invalid
    @Published var activated = false
    @Published var activationName = ""
    @Published var activationReason = ""
    @Published var hasAccount = false
    @Published var phase = ""
    @Published var lastError = ""
    @Published var endpoint = ""
    @Published var homeName = ""
    @Published var registering = false

    @Published var wantHome: Bool {
        didSet { SharedConfig.defaults.set(wantHome, forKey: SharedConfig.Key.wantHome) }
    }
    @Published var homeCC: String {
        didSet { SharedConfig.defaults.set(homeCC, forKey: SharedConfig.Key.homeCC) }
    }

    private var manager: NETunnelProviderManager?
    private var statusTimer: Timer?
    private var observer: NSObjectProtocol?

    var isOn: Bool {
        vpnStatus == .connected || vpnStatus == .connecting || vpnStatus == .reasserting
    }

    var statusText: String {
        switch vpnStatus {
        case .connected: return "已连接"
        case .connecting: return "正在连接…"
        case .reasserting: return "正在重连…"
        case .disconnecting: return "正在断开…"
        case .disconnected, .invalid: return "未连接"
        @unknown default: return "未连接"
        }
    }

    init() {
        let defaults = SharedConfig.defaults
        wantHome = defaults.bool(forKey: SharedConfig.Key.wantHome)
        homeCC = defaults.string(forKey: SharedConfig.Key.homeCC) ?? "JP"
        // 主 App 进程也初始化 Go 核心（只做激活/注册/查状态，不跑连接）。
        _ = GoBridge.configure(dataDir: SharedConfig.dataDirPath())
        refreshLocalState()
        loadManager()
        startPolling()
    }

    deinit {
        statusTimer?.invalidate()
        if let observer {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    // MARK: - 本地状态（激活/账户，读共享数据目录）

    func refreshLocalState() {
        let act = GoBridge.activationStatus()
        activated = act["activated"] as? Bool ?? false
        activationName = act["name"] as? String ?? ""
        activationReason = act["reason"] as? String ?? ""
        hasAccount = GoBridge.hasAccount()
    }

    /// 输入激活码（本机验签，不上传）。返回空串 = 成功。
    func activate(code: String) -> String {
        let err = GoBridge.activate(code: code)
        refreshLocalState()
        return err
    }

    /// 注册 WARP 账户（给本机生成密钥，免费、不用邮箱、不用绑卡）。
    func registerAccount() {
        guard !registering else { return }
        registering = true
        lastError = ""
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let err = GoBridge.registerAccount()
            DispatchQueue.main.async {
                guard let self else { return }
                self.registering = false
                self.lastError = err
                self.refreshLocalState()
            }
        }
    }

    // MARK: - 隧道启停

    /// 开连接。未激活/无账户时返回提示文字，界面据此弹窗引导；
    /// 成功发出启动请求返回空串（连通与否看 vpnStatus/phase）。
    func start() -> String {
        refreshLocalState()
        if !activated {
            return activationReason.isEmpty
                ? "尚未注册激活，请先输入发布者发放的激活码"
                : activationReason
        }
        if !hasAccount {
            return "还没有 WARP 账户，请先到「账号」页点「注册新账户」"
        }
        lastError = ""
        SharedConfig.writeStatus(phase: "正在连接…", error: "")
        ensureManager { [weak self] manager, err in
            guard let self else { return }
            if let err {
                self.lastError = err
                return
            }
            guard let manager else { return }
            do {
                let options: [String: NSObject] = [
                    "homeCC": (self.wantHome ? self.homeCC : "") as NSString,
                ]
                try manager.connection.startVPNTunnel(options: options)
            } catch {
                self.lastError = "启动 VPN 失败：\(error.localizedDescription)"
            }
        }
        return ""
    }

    func stop() {
        manager?.connection.stopVPNTunnel()
    }

    // MARK: - NETunnelProviderManager 加载/保存

    private func loadManager() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, _ in
            DispatchQueue.main.async {
                guard let self else { return }
                self.manager = managers?.first {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                        .providerBundleIdentifier == SharedConfig.tunnelBundleID
                } ?? managers?.first
                self.observeStatus()
                self.syncVPNStatus()
            }
        }
    }

    private func ensureManager(completion: @escaping (NETunnelProviderManager?, String?) -> Void) {
        let manager = self.manager ?? NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = SharedConfig.tunnelBundleID
        proto.serverAddress = "HomeLink"
        proto.providerConfiguration = [
            "homeCC": wantHome ? homeCC : "",
            "dataDir": SharedConfig.dataDirPath(),
        ]
        manager.protocolConfiguration = proto
        manager.localizedDescription = "家链"
        manager.isEnabled = true
        manager.saveToPreferences { [weak self] error in
            DispatchQueue.main.async {
                guard let self else { return }
                if let error {
                    completion(nil, "保存 VPN 配置失败：\(error.localizedDescription)")
                    return
                }
                // 保存后必须重新加载，connection 才是可用的。
                manager.loadFromPreferences { loadError in
                    DispatchQueue.main.async {
                        if let loadError {
                            completion(nil, "加载 VPN 配置失败：\(loadError.localizedDescription)")
                            return
                        }
                        self.manager = manager
                        self.observeStatus()
                        completion(manager, nil)
                    }
                }
            }
        }
    }

    private func observeStatus() {
        if let observer {
            NotificationCenter.default.removeObserver(observer)
        }
        guard let connection = manager?.connection else { return }
        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: connection, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.syncVPNStatus() }
        }
    }

    private func syncVPNStatus() {
        vpnStatus = manager?.connection.status ?? .invalid
        refreshSharedStatus()
    }

    // MARK: - 扩展进程状态轮询

    private func startPolling() {
        statusTimer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.refreshSharedStatus()
                self?.refreshLocalState()
            }
        }
    }

    private func refreshSharedStatus() {
        let defaults = SharedConfig.defaults
        phase = defaults.string(forKey: SharedConfig.Key.phase) ?? ""
        let sharedError = defaults.string(forKey: SharedConfig.Key.error) ?? ""
        if !sharedError.isEmpty {
            lastError = sharedError
        }
        endpoint = defaults.string(forKey: SharedConfig.Key.endpoint) ?? ""
        homeName = defaults.string(forKey: SharedConfig.Key.homeName) ?? ""
    }
}
