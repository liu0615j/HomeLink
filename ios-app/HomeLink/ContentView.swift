import SwiftUI
import UIKit

// 家链 iOS 主界面：白底黑字、列表式结构（tai 定案，类似小火箭）。
// 首页连接开关、家宽国家、账号（谷歌登录 + WARP 账户）、设置（代理共享/隐私）。
struct ContentView: View {
    @EnvironmentObject private var manager: TunnelManager

    var body: some View {
        TabView {
            HomeView()
                .tabItem { Label("首页", systemImage: "house") }
            HomeCountryView()
                .tabItem { Label("家宽", systemImage: "globe") }
            AccountView()
                .tabItem { Label("账号", systemImage: "person.crop.circle") }
            SettingsView()
                .tabItem { Label("设置", systemImage: "gearshape") }
        }
        .preferredColorScheme(.light)
        .tint(.black)
    }
}

// MARK: - 首页

struct HomeView: View {
    @EnvironmentObject private var manager: TunnelManager
    @State private var showLogin = false
    @State private var alertText = ""
    @State private var showAlert = false

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack {
                        Text("家链连接")
                        Spacer()
                        Toggle("", isOn: Binding(
                            get: { manager.isOn },
                            set: { on in toggle(on) }
                        ))
                        .labelsHidden()
                    }
                    row("状态", manager.statusText)
                    if !manager.phase.isEmpty && manager.isOn {
                        row("进度", manager.phase)
                    }
                    if !manager.endpoint.isEmpty && manager.isOn {
                        row("前置", manager.endpoint)
                    }
                    if !manager.homeName.isEmpty && manager.isOn {
                        row("家宽", manager.homeName)
                    }
                    if !manager.lastError.isEmpty {
                        Text(manager.lastError)
                            .foregroundStyle(.red)
                            .font(.footnote)
                    }
                }
                Section {
                    Toggle("同时连家宽（住宅出口）", isOn: $manager.wantHome)
                    if manager.wantHome {
                        Picker("家宽国家", selection: $manager.homeCC) {
                            ForEach(SharedConfig.countries, id: \.cc) { item in
                                Text("\(item.label)（\(item.cc)）").tag(item.cc)
                            }
                        }
                    }
                } header: {
                    Text("连接方式")
                } footer: {
                    Text("先连 WARP 前置，再链家宽住宅 IP。改国家后请断开再重新连接。")
                }
                Section {
                    row("状态", manager.authStatusText)
                    if !manager.authAllowed {
                        Button(manager.authLoggedIn ? "查看登录状态" : "谷歌登录") { showLogin = true }
                            .foregroundStyle(.primary)
                    }
                    if manager.lanShareActive && !manager.lanShareAddr.isEmpty {
                        row("代理共享", manager.lanShareAddr)
                    }
                } header: {
                    Text("谷歌账号")
                }
            }
            .navigationTitle("家链")
            .sheet(isPresented: $showLogin) {
                GoogleLoginView()
            }
            .alert("家链", isPresented: $showAlert) {
                Button("知道了", role: .cancel) {}
            } message: {
                Text(alertText)
            }
        }
    }

    private func toggle(_ on: Bool) {
        if on {
            if !manager.authAllowed {
                showLogin = true
                return
            }
            let err = manager.start()
            if !err.isEmpty {
                alertText = err
                showAlert = true
            }
        } else {
            manager.stop()
        }
    }

    private func row(_ title: String, _ value: String) -> some View {
        HStack {
            Text(title)
            Spacer()
            Text(value).foregroundStyle(.secondary)
        }
    }
}

// MARK: - 家宽

struct HomeCountryView: View {
    @EnvironmentObject private var manager: TunnelManager

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Toggle("同时连家宽（住宅出口）", isOn: $manager.wantHome)
                } footer: {
                    Text("家宽在 WARP 前置连通后链式拨号，出口是住宅 IP。关掉则只走 WARP。")
                }
                Section {
                    ForEach(SharedConfig.countries, id: \.cc) { item in
                        Button {
                            manager.homeCC = item.cc
                            manager.wantHome = true
                        } label: {
                            HStack {
                                Text("\(item.label)（\(item.cc)）")
                                    .foregroundStyle(.primary)
                                Spacer()
                                if manager.homeCC == item.cc {
                                    Image(systemName: "checkmark")
                                        .foregroundStyle(.primary)
                                }
                            }
                        }
                    }
                } header: {
                    Text("国家")
                } footer: {
                    Text("某国家节点全拨不通时会自动换到其他国家。改国家后请断开再重新连接。")
                }
            }
            .navigationTitle("家宽")
        }
    }
}

// MARK: - 账号

struct AccountView: View {
    @EnvironmentObject private var manager: TunnelManager
    @State private var showLogin = false

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack {
                        Text("状态")
                        Spacer()
                        Text(manager.authStatusText)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.trailing)
                    }
                    if !manager.authAllowed && manager.authStatus != "pending"
                        && manager.authStatus != "disabled"
                        && manager.authStatus != "subscription_expired" {
                        Button("谷歌登录") { showLogin = true }
                            .foregroundStyle(.primary)
                    }
                    Button("重新检查状态") { manager.checkAuth() }
                        .foregroundStyle(.primary)
                    if manager.authLoggedIn {
                        Button("退出登录", role: .destructive) { manager.logoutAuth() }
                    }
                } header: {
                    Text("谷歌账号")
                } footer: {
                    Text("只有发布者同意的谷歌邮箱才能连接。登录在系统浏览器完成，密码只填谷歌页面；后台保存邮箱与账号状态，不保存谷歌密码。")
                }
                Section {
                    HStack {
                        Text("状态")
                        Spacer()
                        Text(manager.hasAccount ? "已保存账户" : "未注册")
                            .foregroundStyle(.secondary)
                    }
                    Button(manager.registering ? "正在注册…" : "注册新账户") {
                        manager.registerAccount()
                    }
                    .foregroundStyle(.primary)
                    .disabled(manager.registering)
                } header: {
                    Text("WARP 账户")
                } footer: {
                    Text("「注册新账户」是给这台手机生成 WARP 密钥，免费、不用邮箱、不用绑卡，也不是注册发布者的账号。")
                }
                if !manager.lastError.isEmpty {
                    Section {
                        Text(manager.lastError)
                            .foregroundStyle(.red)
                            .font(.footnote)
                    }
                }
            }
            .navigationTitle("账号")
            .sheet(isPresented: $showLogin) {
                GoogleLoginView()
            }
        }
    }
}

// MARK: - 谷歌登录

struct GoogleLoginView: View {
    @EnvironmentObject private var manager: TunnelManager
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section("谷歌账号") {
                    Text(manager.authStatusText)
                    if manager.authStatus != "pending"
                        && manager.authStatus != "disabled"
                        && manager.authStatus != "subscription_expired" {
                        Button("用谷歌账号登录") {
                            manager.loginWithGoogle()
                        }
                        .foregroundStyle(.primary)
                    }
                    Button("我已登录，重新检查") {
                        manager.checkAuth()
                    }
                    .foregroundStyle(.primary)
                }
                if !manager.lastError.isEmpty {
                    Section {
                        Text(manager.lastError)
                            .foregroundStyle(.red)
                            .font(.footnote)
                    }
                }
                Section {
                } footer: {
                    Text("只有发布者同意的谷歌邮箱才能连接。点登录会在系统浏览器打开谷歌页面，密码只填谷歌页面；登录后等发布者同意，同意后点「重新检查」就能连接。这一步和 WARP「注册新账户」不是一回事。")
                }
            }
            .navigationTitle("谷歌登录")
            .toolbar(content: {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
            })
            .onChange(of: manager.authAllowed) { _, allowed in
                if allowed { dismiss() }
            }
        }
        .preferredColorScheme(.light)
    }
}

// MARK: - 设置

struct SettingsView: View {
    @EnvironmentObject private var manager: TunnelManager

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Toggle("局域网代理共享", isOn: Binding(
                        get: { manager.lanShareOn },
                        set: { manager.setLanShare($0) }
                    ))
                    if manager.lanShareOn && !manager.lanShareAddr.isEmpty {
                        HStack {
                            Text("共享地址")
                            Spacer()
                            Text(manager.lanShareAddr).foregroundStyle(.secondary)
                        }
                    }
                    Text(manager.lanShareNote.isEmpty
                        ? "打开后同一 Wi-Fi 的设备填局域网地址就能走家链，不用密码。只在自己家 Wi-Fi 打开，公共 Wi-Fi 不要开。"
                        : manager.lanShareNote)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } header: {
                    Text("代理共享")
                } footer: {
                    Text("共享只在连接成功时存在，断开会自动关闭。第一次打开系统可能询问本地网络权限，请点允许。")
                }
                Section("关于") {
                    HStack {
                        Text("家链 HomeLink")
                        Spacer()
                        Text(GoBridge.version()).foregroundStyle(.secondary)
                    }
                    Text("只有发布者同意的谷歌邮箱才能连接。发布者可以在后台停用账号，被停用后联网约 2 分钟内会断开。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                Section("隐私") {
                    Text("谷歌登录时软件把谷歌登录凭证发给发布者后台核对，后台保存邮箱、账号状态、套餐与到期时间，不保存谷歌密码；登录 token 只存本机。代理共享打开时同一 Wi-Fi 设备的流量经本机转发，本机不记录内容。流量经过的 WARP 与家宽运营方能看到连接记录，这不是绝对匿名。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("设置")
        }
    }
}
