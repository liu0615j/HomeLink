import SwiftUI
import UIKit

// 家链 iOS 主界面：白底黑字、列表式结构（tai 定案，类似小火箭）。
// 首页连接开关、家宽国家、账号（注册激活 + WARP 账户）、设置说明。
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
    @State private var showActivation = false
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
                    if manager.activated {
                        row("状态", "已注册激活\(manager.activationName.isEmpty ? "" : "（\(manager.activationName)）")")
                    } else {
                        Button("输入激活码") { showActivation = true }
                            .foregroundStyle(.primary)
                        Text("家链免费公开，但需注册激活才能连接。没有激活码请找发布者领取。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                } header: {
                    Text("注册激活")
                }
            }
            .navigationTitle("家链")
            .sheet(isPresented: $showActivation) {
                ActivationView()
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
            if !manager.activated {
                showActivation = true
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
    @State private var showActivation = false

    var body: some View {
        NavigationStack {
            List {
                Section {
                    if manager.activated {
                        HStack {
                            Text("状态")
                            Spacer()
                            Text("已注册激活\(manager.activationName.isEmpty ? "" : "（\(manager.activationName)）")")
                                .foregroundStyle(.secondary)
                        }
                    } else {
                        Button("输入激活码") { showActivation = true }
                            .foregroundStyle(.primary)
                        if !manager.activationReason.isEmpty {
                            Text(manager.activationReason)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                } header: {
                    Text("注册激活")
                } footer: {
                    Text("激活码由发布者发放，一人一码，不要转发。激活码只在本机验证、不上传。")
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
            .sheet(isPresented: $showActivation) {
                ActivationView()
            }
        }
    }
}

// MARK: - 注册激活

struct ActivationView: View {
    @EnvironmentObject private var manager: TunnelManager
    @Environment(\.dismiss) private var dismiss
    @State private var code = ""
    @State private var error = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("激活码") {
                    TextField("粘贴激活码（HL1. 开头）", text: $code, axis: .vertical)
                        .autocapitalization(.none)
                        .autocorrectionDisabled()
                        .lineLimit(3...6)
                    Button("粘贴") {
                        if let text = UIPasteboard.general.string {
                            code = text
                        }
                    }
                    .foregroundStyle(.primary)
                }
                if !error.isEmpty {
                    Section {
                        Text(error)
                            .foregroundStyle(.red)
                            .font(.footnote)
                    }
                }
                Section {
                    Button("激活") {
                        error = manager.activate(code: code)
                        if error.isEmpty {
                            dismiss()
                        }
                    }
                    .disabled(code.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                } footer: {
                    Text("家链免费公开，但需注册激活才能连接。没有激活码请找发布者领取。激活码只在本机验证、不上传，软件只会向 GitHub 拉取公开的停用名单。")
                }
            }
            .navigationTitle("注册激活")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
            }
        }
        .preferredColorScheme(.light)
    }
}

// MARK: - 设置

struct SettingsView: View {
    var body: some View {
        NavigationStack {
            List {
                Section("关于") {
                    HStack {
                        Text("家链 HomeLink")
                        Spacer()
                        Text(GoBridge.version()).foregroundStyle(.secondary)
                    }
                    Text("免费公开，但需注册激活才能连接。激活码由发布者发放，一人一码；发布者可以停用某个激活码，被停用后联网约 2 分钟内会断开。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                Section("隐私") {
                    Text("激活码只在本机验证、不上传；软件只会向 GitHub 拉取公开的停用名单（不发送激活码和个人信息），账户密钥只存本机。但流量经过的 WARP 与家宽运营方能看到连接记录，这不是绝对匿名。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("设置")
        }
    }
}
