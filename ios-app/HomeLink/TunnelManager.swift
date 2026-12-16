import AuthenticationServices
import Foundation
import NetworkExtension
import UIKit

// 主 App 侧的隧道管理：加载/保存 NETunnelProviderManager、启停连接、
// 观察系统 VPN 状态，并轮询扩展进程写入共享容器的阶段/错误。
// 真正的连接与谷歌登录门禁在扩展进程的 Go 核心里；主 App 做谷歌登录与界面状态。
@MainActor
final class TunnelManager: ObservableObject {
    @Published var vpnStatus: NEVPNStatus = .invalid
    @Published var authAllowed = false
    @Published var authLoggedIn = false
    @Published var authEmail = ""
    @Published var authStatus = "logged_out"
    @Published var authReason = ""
    @Published var lanShareOn = false
    @Published var lanShareActive = false
    @Published var lanShareAddr = ""
    @Published var lanShareNote = ""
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
    private var authSession: ASWebAuthenticationSession?
    private let authAnchor = AuthPresentationAnchor()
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
        // 主 App 进程也初始化 Go 核心（做谷歌登录/注册/查状态，不跑连接）。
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

    // MARK: - 本地状态（谷歌登录/账户/代理共享，读共享数据目录）

    func refreshLocalState() {
        let auth = GoBridge.authStatus()
        authAllowed = auth["allowed"] as? Bool ?? false
        authLoggedIn = auth["loggedIn"] as? Bool ?? false
        authEmail = auth["email"] as? String ?? ""
        authStatus = auth["status"] as? String ?? "logged_out"
        authReason = auth["reason"] as? String ?? ""
        let lan = GoBridge.lanShareStatus()
        lanShareOn = lan["on"] as? Bool ?? false
        lanShareActive = lan["active"] as? Bool ?? false
        lanShareAddr = lan["addr"] as? String ?? ""
        lanShareNote = lan["note"] as? String ?? ""
        hasAccount = GoBridge.hasAccount()
    }

    var authStatusText: String {
        if authAllowed {
            return "已登录：\(authEmail)（已同意，可以正常连接）"
        }
        switch authStatus {
        case "pending":
            return "已登录：\(authEmail)，等待发布者同意，同意后才能连接"
        case "disabled":
            return "账号已被停用：\(authEmail)，不能连接，请联系发布者"
        case "subscription_expired":
            return "订阅已到期：\(authEmail)，不能连接，请联系发布者续期"
        case "expired_offline":
            return "登录状态已过期：\(authEmail)，请联网后重新检查或重新登录"
        default:
            return authReason.isEmpty ? "还没登录谷歌账号，请先登录" : authReason
        }
    }

    /// 谷歌登录：Go 生成 PKCE 授权 URL，ASWebAuthenticationSession 打开，
    /// 回调 URL 交回 Go 校验 state 并换 token。密码只填谷歌页面。
    func loginWithGoogle() {
        let begin = GoBridge.beginGoogleLogin()
        guard begin["ok"] as? Bool == true,
              let urlText = begin["authUrl"] as? String,
              let url = URL(string: urlText) else {
            lastError = begin["error"] as? String ?? "谷歌登录没打开，请重试"
            return
        }
        let scheme = "com.googleusercontent.apps.386396342342-l8j9ofa3l6oss9spvhom9p6glrj3l6si"
        let session = ASWebAuthenticationSession(url: url, callbackURLScheme: scheme) { [weak self] callbackURL, error in
            guard let self else { return }
            if let error {
                if (error as NSError).code != ASWebAuthenticationSessionError.canceledLogin.rawValue {
                    Task { @MainActor in self.lastError = "谷歌登录没有完成，请重试" }
                }
                return
            }
            guard let callbackURL else { return }
            DispatchQueue.global(qos: .userInitiated).async {
                let err = GoBridge.completeGoogleLogin(callbackURL: callbackURL.absoluteString)
                DispatchQueue.main.async {
                    self.lastError = err
                    self.refreshLocalState()
                }
            }
        }
        session.presentationContextProvider = authAnchor
        session.prefersEphemeralWebBrowserSession = false
        authSession = session
        session.start()
    }

    /// 重新向后台检查账号状态（发布者同意后点这个）。
    func checkAuth() {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            _ = GoBridge.checkAuth()
            DispatchQueue.main.async {
                self?.refreshLocalState()
            }
        }
    }

    func logoutAuth() {
        stop()
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let err = GoBridge.logoutAuth()
            DispatchQueue.main.async {
                self?.lastError = err
                self?.refreshLocalState()
            }
        }
    }

    func setLanShare(_ on: Bool) {
        let err = GoBridge.setLanShare(on)
        lastError = err
        refreshLocalState()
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

    /// 开连接。未登录/待同意/无账户时返回提示文字，界面据此弹窗引导；
    /// 成功发出启动请求返回空串（连通与否看 vpnStatus/phase）。
    func start() -> String {
        refreshLocalState()
        if !authAllowed {
            return authStatusText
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


/// ASWebAuthenticationSession 的呈现锚点（当前 key window）。
final class AuthPresentationAnchor: NSObject, ASWebAuthenticationPresentationContextProviding {
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap { $0.windows }
            .first { $0.isKeyWindow } ?? ASPresentationAnchor()
    }
}
