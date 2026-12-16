# 家链 HomeLink iOS 版（代码已写完，待签名+真机验证）

2026-12-16 tai 决定开始做苹果手机版，并决定先不花钱开通 Apple Developer
账号（有赞助再开通），先把不用签名的代码全部做完。本文记录已完成项、
验证结果与剩余清单。**未签名、未装真机前不要当作成品。**
注：v10 已按 tai 定案改谷歌账号登录（只有他同意的邮箱能用、
带后台）并加代理共享，iOS 代码已同步替换；v11 修复登录回跳
（有效期延长到 15 分钟、失败原因可见），iOS 侧同步了有效期；
v12 登录请求跟随 Windows 系统代理（iOS 无系统代理注册表，
保持直连/隧道），失败原因按阶段显示。
v11/v12 改动后须重跑 macOS 未签名编译，真机仍未验证。

## 已完成（2026-12-16，代码已上传 GitHub）

### 1. 包设备抽象（安卓/iOS 共用移动引擎）
- `internal/androidengine` 的真实引擎文件由 `*_android.go` 改名为
  `*_mobile.go`，build tag 改为 `android || ios`；桌面桩 tag 改为
  `!(android || ios)`。包名保留 androidengine 是历史原因。
- 新增 `PacketDevice` 接口（`packetdev.go`）：安卓是 VpnService 的
  TUN fd（`fdPacketDevice`，行为与旧代码一致，fd 通道拆到
  `tunfd_android.go`）；iOS 是内存 channel（`MemoryPacketDevice`，
  有界队列 256 包、满丢包、Close 唤醒读泵），Swift 经
  `NEPacketTunnelFlow` 喂包/取包，不用私有 API 取 utun fd。
- `Backend.NewWithPacketDevice` 供 iOS 注入包设备；安卓 `New` 不变。
- `internal/nodes` 新增 `MobileMode()`（安卓或 iOS），移动 DNS
  解析器 iOS 同样注入且只装一次。

### 2. Go 桥接层 `iosbridge`
- gomobile 友好 API（只用 string/bool/[]byte/接口回调，失败返回
  中文原因字符串）：`Configure`/`ConfigureExtension`（App Group
  数据目录，主 App 可写/扩展只读）、`BeginGoogleLogin`、
  `CompleteGoogleLogin`、`CheckAuth`、`LogoutAuth`、`IsAllowed`、
  `AuthStatusJSON`、`SetLanShare`、`LanShareStatusJSON`、
  `RegisterAccount`、`HasAccount`、`AccountV4`、
  `StartConnection(homeCC)`、`StopConnection`、`StopHome`、
  `StatusJSON`、`InjectPacket`、包/事件回调接口、`Version`。
- 谷歌登录门禁与 Windows/安卓一致（`internal/auth`）：主 App 登录、
  会话文件 `auth-session.json`（0600）放 App Group 共享目录；
  扩展只读同一文件（只读 Manager，Check 结果只留内存、不落盘、
  不做 OAuth），启动先复查、之后每 2 分钟复查后台，
  未登录/待同意/被停用/订阅到期拒绝连接，运行中被停用立即断开；
  后台不可达时凭 7 天断言离线放行，断言过期阻止新连接不误报停用。
- 代理共享：开关存共享目录 `lanshare.txt`，监听只能在
  PacketTunnel 扩展内起（连接成功后按开关启动、断开/被停用关闭），
  `internal/lanshare` HTTP CONNECT+SOCKS5 单端口、只允许私有网段、
  不用密码、并发上限 16（扩展内存约 50MB）。
- 连接编排与安卓一致：先 WARP 后家宽、家宽失败只摘家宽保 WARP、
  兜底换国家（JP/US/KR/GB/DE）、90 秒总预算。
- Go 内存上限：`debug.SetMemoryLimit(40MB)` + `SetGCPercent(50)`，
  适配 PacketTunnel 扩展约 50MB 上限。
- 主 App 与扩展两个进程各一份状态，靠 App Group 共享容器互通；
  连接只在扩展进程跑，主 App 做谷歌登录/注册/状态。

### 3. Swift 主 App（`HomeLink/` + `Shared/`）
- 白底黑字列表式界面，四个栏目：首页（连接开关、状态/进度/前置/
  家宽、连接方式、谷歌账号状态）、家宽（开关+国家）、账号
  （谷歌登录/退出、WARP 账户注册）、设置（代理共享开关与地址、
  版本/隐私说明）。
- `TunnelManager`：`NETunnelProviderManager` 加载/保存/启停、
  `NEVPNStatusDidChange` 状态观察、未登录/待同意点连接先弹登录、
  无账户先引导注册；扩展进程状态经 App Group 共享 defaults
  轮询显示（阶段/错误/前置/家宽）。
- 谷歌登录在主 App 用 `ASWebAuthenticationSession` + PKCE
  （iOS client ID、reversed client ID scheme 回跳，Info.plist 已登记
  `GIDClientID`/URL scheme/`NSLocalNetworkUsageDescription`），
  回调 URL 交 Go 校验 state 并换 token；会话存 App Group 容器，
  扩展进程只读复核（界面状态不作数）。
- 所有 gomobile 调用集中在 `Shared/GoBridge.swift`，命名已按
  macOS CI 实际生成结果核对（接口协议在 Swift 侧带 `Protocol`
  后缀，如 `IosbridgePacketHandlerProtocol`）。

### 4. PacketTunnel 扩展（`PacketTunnel/`）
- `startTunnel`：读 App Group 数据目录 → 谷歌登录门禁（未放行直接
  报错拒绝）→ 无账户报错 → 后台启动 Go 核心（先连通隧道）→
  `setTunnelNetworkSettings` 接管 → 开始泵包 → 回调系统。
- 隧道参数与安卓版一致：WARP 账户分配 IPv4/32、IPv4 默认路由、
  DNS 1.1.1.1 + 1.0.0.1、MTU 1280、不设 IPv6。
- 包泵：`packetFlow.readPackets` 循环逐包 `InjectPacket` 给 Go；
  Go 回调包 `writePackets` 写回（隧道参数生效前丢弃，TCP 重传）。
- `stopTunnel` 停 Go 核心后回调；`handleAppMessage` 返回状态
  JSON；sleep/wake 已处理。错误经共享 defaults 写给主 App 显示。

### 5. 工程与构建
- `project.yml`（XcodeGen）：主 App + PacketTunnel 扩展两个
  target、entitlements（packet-tunnel-provider + App Group
  `group.com.liu0615j.homelink`）、Info.plist、链接
  `Frameworks/Iosbridge.xcframework`（静态，不嵌入）。
  部署目标 iOS 16.0（用了 NavigationStack）。
- `build-ios.sh`：macOS 上 gomobile bind + xcodegen +
  xcodebuild 未签名编译。gomobile 要求 x/mobile 在 go.mod 里且
  认不出 `-modfile` 副本，脚本临时用 `android.mod` 盖 go.mod
  （移动依赖版本以它为准，避免缺失依赖被拉成最新版）再
  `go get` x/mobile，退出时还原，不污染仓库。
- `.github/workflows/ios.yml`：手动触发、macos-15 runner、
  未签名编译检查；签名/TestFlight 步骤与所需 Secrets 名单以
  注释写明，无任何证书/密钥。
- 桥接包在仓库根 `iosbridge/`，不能挪进 `internal/`：gomobile
  生成代码在模块外 import，internal 包会被 Go 拒绝（CI run #4
  实测）。

## 验证结果（2026-12-16 本机 Linux 实际运行）
- `gofmt -l .` 干净。
- v10/v11/v12 本地验证见仓库根 README 与交付报告（auth/lanshare/engine/
  iosbridge 单测、race、三端交叉编译）；Swift 本机无法编译，
  只做静态核对，v11/v12 改动后须重跑 macOS CI。
- 此前（激活版）`go test ./...` 全过、race 与交叉编译通过。
- `go test -race` iosbridge/androidengine/nodes 全过。
- `GOOS=ios GOARCH=arm64 CGO_ENABLED=0 go build -modfile=android.mod`
  核心包（auth/lanshare/model/ovpnclient/warp/nodes/androidengine）
  + `iosbridge` 通过。
- 回归：`GOOS=android GOARCH=arm64` 构建 `cmd/homelink` 通过；
  `GOOS=windows GOARCH=amd64` 构建 `cmd/homelink` 通过；
  桌面/Android/Windows `go vet` 通过（iOS vet 因 Linux 上
  cgo 外部链接限制跑不了，以 ios 交叉编译通过为准）。
- `project.yml`/`ios.yml` YAML 解析通过；Info.plist/entitlements
  plist 解析通过；`build-ios.sh` 语法检查通过。
- grep 确认新代码无原作者名字/原项目名/私钥/管理员邮箱硬编码。
- **macOS CI 未签名编译已通过**：run #6
  （https://github.com/liu0615j/HomeLink/actions/runs/49736557568，
  基于 main@76b7594）gomobile bind、XcodeGen 工程生成、
  xcodebuild 未签名编译（主 App + PacketTunnel 扩展）全部成功。
  此前 run #1–#5 依次卡在 macos-14 runner 退役、x/mobile 依赖
  探针、internal 包 import、Swift 协议命名，均已修复。
  **注意：run #6 是旧激活版代码；其后 v10 代码已由 run #10
  未签名编译通过。v11/v12 改动后须手动触发 ios workflow 重跑。**

## 没验证的（不要当成已验证）
- 真机一切未测：谷歌登录回跳、待同意/停用断开、代理共享监听与
  本地网络权限、隧道建立、变绿上网、关开关本地有网、家宽出口、
  扩展内存是否超 50MB、包泵吞吐（当前逐包
  writePackets，未做批量合并）、`startTunnel` 最长约 90 秒才
  回调系统是否被系统看门狗杀掉。
- App 图标未做（TestFlight/App Store 需要 1024 图标资产）。

## 开通付费账号后还差哪几步
1. tai 在苹果官方开通 Apple Developer Program（99 美元/年，
   中国大陆 ¥688/年），不要买第三方账号/证书。
2. 开发者后台建两个 App ID（主 App + 扩展），各开 Network
   Extensions（packet-tunnel-provider）与 App Groups 两个
   capability，生成描述文件；证书/描述文件走 GitHub Secrets
   或本机钥匙串，绝不进仓库。
3. ~~手动触发 `.github/workflows/ios.yml` 跑通未签名编译~~
   已完成（run #6 成功，见上）。改动 iOS 代码后需重跑。
4. 接签名步骤（workflow 注释已列 Secrets 名单），archive 出包，
   先装 tai 自己 iPhone 真机验证：谷歌登录 → 后台同意 → 注册账户 → 变绿上网 → 代理共享 →
   家宽出口 → 关开关本地有网 → 停用断开。
5. 真机通过后补 App 图标，走 TestFlight 给别人装（谷歌邮箱由
   tai 在后台同意/停用）。注意 App Store 上架 VPN 类 App 另有
   审核要求（如公司账号、隐私政策），TestFlight 分发不受此限
   的部分需届时再核对。
