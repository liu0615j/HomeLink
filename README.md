# 家链 HomeLink

把 Cloudflare WARP 前置和志愿者家宽节点链在一起的小工具：先拨通第一段 WARP，
再经它拨进一台家庭宽带节点，出口看起来就是普通家宽。
Windows、Android 和 iOS（代码已完成、待签名真机验证），内部界面采用类似小火箭的白底黑字列表结构与底部标签栏，六页：首页 / 前置 / 家宽 / 账号 / 设置 / 记录，
另有一个旧版节点列表页可以手动挑节点、下载 OpenVPN 配置。

> 本项目是**功能复刻、代码重写**的学习项目：功能与交互按既有产品行为重新实现，
> 代码、界面与文案全部重新编写。**非商业学习用途**，请勿用于商业目的。
> 家宽节点来自公开的志愿者列表 [vpngate.net](https://www.vpngate.net/)。

## 功能

- **第一段 · 前置线路（WARP）**：MASQUE 隧道，端点并行测速自动选最快，H3/H2 双协议，
  IPv4/IPv6 偏好可调，刷新端点可全量真测并自动切换。
- **第二段 · 家宽出口**：经前置链式拨 VPN Gate 家宽 OpenVPN 节点，
  按国家挑、可点选指定节点，断线自动接上预热备用，钉死模式可固定出口 IP。
  填了订阅链接或本机已有代理时，第二段可以不等第一段直接开。
- **一键启动**：首页连接行右侧开关点一下，先开第一段、通了自动开第二段；再点一下全断。
- **接管方式**：系统代理（默认）/ 虚拟网卡 TUN 增强（需管理员）/ 仅代理端口；
  安卓为全机接管（VPN 授权）或仅本地端口。
- **智能分流**：国内直连、国外走隧道（内置后缀表，离线可用）；也可切全局代理 / 全局直连。
- **账户管理**：本机保存多个 WARP 账户，注册 / 导入 / 导出 / 切换 / 改名 / 删除；
  导入兼容 usque / masque 常见工具的账户 JSON。
- **自检与修复**：连上后自动测国内 + 国外连通性，不通时一键修复
  （切系统代理与分流、DNS 降级、换端点）。
- **旧版节点列表**（`/hunter`）：筛选节点、看连通探活结果、下载单个 .ovpn
  配置（修复版 / 原版）、一键打包前 6 个能连通的、心跳自动退出、
  freesub / SOLProxy 免费家宽资源区。
- **谷歌账号门禁**：只有发布者同意的谷歌邮箱才能连接；发布者可在后台同意、
  停用、恢复账号，并预留订阅套餐与到期时间（暂未接在线支付）。
- **代理共享**：默认关闭、不用密码；打开后同一 Wi-Fi 的设备填局域网
  IP:端口就能走家链，只允许私有网段，只在自己家 Wi-Fi 打开。
- **诊断**：内存日志、一键抓取脱敏 BUG 报告（可复制 / 保存 / 安卓分享）。

## 下载与安装（Windows）

**推荐下载安装程序** `HomeLink-Windows-<版本>-Setup.exe`：双击安装，不用管理员权限，
装完桌面和开始菜单都会出现「家链」图标，以后双击桌面图标打开就行；
不用了可以在 Windows「设置 → 应用」里卸载（卸载只删程序，账户数据保留）。
升级时直接运行新版安装程序覆盖即可，**不用重新注册账户**（账户数据存在
`%LOCALAPPDATA%\HomeLink`，和安装目录分开，升级/卸载都不删）。
安装前请先退出正在运行的家链（安装程序会提醒），这样它能先恢复网络再覆盖。

便携版 `HomeLink-Windows-<版本>.zip` 是备选：解压后双击 `家链.exe` 直接运行，
不建快捷方式，适合临时试用；和安装版共用同一份账户数据。

## 谷歌登录（只有同意的邮箱能用）

家链**免费、公开**，不收费；但从 v10 起**只有发布者同意的谷歌邮箱才能用连接功能**。
第一次打开会先弹出「谷歌登录」界面，在系统浏览器用谷歌账号登录
（密码只填谷歌页面，家链不保存谷歌密码）；新账号默认待同意，
发布者在管理后台点「同意」后才能连接。发布者也可以停用/恢复账号、
设置订阅到期时间；被停用或订阅到期后，联网复查（约每 2 分钟一次）会断开现有连接。
登录成功后后台签发 7 天有效的登录断言：后台暂时不可达时凭未过期断言离线放行，
断言过期且联系不上后台时会阻止新连接并提示重新检查，不会误报停用。
重置数据会清掉本机登录状态，重置后需重新登录。

注意：国内未连 VPN 时谷歌登录页面可能打不开，第一次登录需要能打开谷歌的网络；
后台地址（pages.dev）国内可达性也未完全验证。旧版 v9 激活码版、v8 无验证版
不受新后台控制。仓库公开、源码可见，懂技术的人可以改源码绕过门禁——
这是给正常使用者的门禁，不是防破解的保险箱。一个被同意的邮箱可以多设备共用。

代理共享默认关闭、不用密码：连接成功后在设置里打开，
同一 Wi-Fi 的设备填面板显示的局域网 IP:端口（HTTP/SOCKS5）就能走家链。
只允许局域网私有网段，断开或被停用会自动关闭共享；只在自己家 Wi-Fi 打开，
公共 Wi-Fi 不要开。Windows 第一次打开可能弹防火墙「允许访问」，请点允许。

## 首次使用

1. 打开程序（Windows 双击桌面「家链」图标；安卓打开 App），面板会自己弹出来。
2. 先在「谷歌登录」界面用谷歌账号登录；新账号等发布者在后台同意后才能连接（见上一节）。
3. 接着会提示准备 WARP 账户：点「注册新账户」即可，免费、不用邮箱不用绑卡，
   大约十几秒；已经有密钥的可以选「导入已有密钥」。
   （这一步和谷歌登录是两回事：WARP 账户是本机生成的连接密钥，免费、不用绑卡。）
4. 回首页点连接开关：一键先连 WARP、再自动连家宽出口。家宽页可以先选国家，
   也可以点某个节点指定优先拨它。
5. 连上后看首页出口 IP 和自检结果；国内站打不开或国外不通，点「一键修复」。
6. 不想用了点连接开关断开，或底部标签栏的「退出」——退出会恢复系统代理 / TUN / VPN 到原样。

小提示：家宽节点是志愿者家里的宽带，慢、断、拨不上都常见，
换个国家或刷新节点再试；住宅出口的实际速度受志愿者上行限制，通常在 10–20 Mbps 量级。

## 隐私与诚实边界

- 谷歌登录时软件把谷歌登录凭证发给发布者后台
  （`https://homelink-api-0615.pages.dev`）核对，后台保存邮箱、账号状态、
  套餐与到期时间、首次/最近登录时间与平台，不保存谷歌密码、不存 IP。
  登录 token 只存在本机（会话文件 0600），不进日志，BUG 报告会脱敏；
  账户密钥只存在本机（面板只显示密钥尾号）。
- 代理共享打开时，同一 Wi-Fi 设备的流量经本机转发，本机不记录内容；
  共享不用密码，同网设备都能用，所以只在自己家 Wi-Fi 打开。
- **零日志默认开**：不写日志文件、不留历史，退出时清理；
  记录页可临时切到诊断模式排查问题，排查完请切回。
- 但要说实话：你的流量会经过 **Cloudflare** 和**家宽节点运营方**的设备，
  他们能看到连接记录（去了哪些站点、什么时候、多少流量）。
  这不是绝对匿名工具，重要账号请自己掂量，不要在不可信出口上登录。
- 家宽节点没有断线保护的绝对保证；软件的原则是链路真通才接管、
  接管失败自动回退、断开秒响应，尽量不断网，但志愿者节点本身随时可能掉线。

## 构建

### Windows

需要 Go。正式包内嵌官方 Mihomo 内核（v1.19.34 compatible 构建，兼容无 AVX2 的老 CPU），
先把官方 zip 放到 `internal/kernel/assets/`，再构建：

```powershell
# 先生成图标/版本信息资源（cmd/homelink/HomeLink.ico 由 internal/panel/icon.png
# 生成多尺寸图标，versioninfo.json 是产品名/版本号；.syso 构建时生成不入库）
go run github.com/josephspurrier/goversioninfo/cmd/goversioninfo@v1.4.0 -64 -o cmd/homelink/resource_windows_amd64.syso cmd/homelink/versioninfo.json
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags "-s -w -H windowsgui" -o "家链.exe" ./cmd/homelink
# 安装程序（需 Inno Setup 6，脚本 installer/HomeLink.iss，UTF-8 BOM）
ISCC.exe /DAppVersion=v12 installer\HomeLink.iss
```

没有内嵌内核时，程序会在首次开启连接时按官方发布地址下载，或提示手动放置。

### Android

需要 JDK 17、Android SDK（build-tools + platform 34）、Go。手工管线，无 Gradle：

```bash
export KEYSTORE_FILE=/path/outside/repo/homelink.keystore
export KEYSTORE_PASS=...   # 只走环境变量，不落盘
export KEY_PASS=...
export KEY_ALIAS=homelink  # 可省略，缺省 homelink
bash android-app/build.sh
# 产物：android-app/build/HomeLink-Android-<版本>.apk（仅 arm64-v8a，minSdk 26）
```

Go 子进程以 `-modfile=android.mod` 交叉编译为 `libhomelink.so`
（伪装成 .so 的独立可执行文件，由 Java 壳拉起，本机 127.0.0.1:8766 提供面板）。

### CI

推送 `v*` 标签或手动触发 `.github/workflows/build.yml`：
Windows job 拉官方 Mihomo compatible zip 内嵌、生成图标/版本资源后出
带家链图标的 `家链.exe`，打便携包 `HomeLink-Windows-<版本>.zip`，
并用 Inno Setup 出安装程序 `HomeLink-Windows-<版本>-Setup.exe`
（免管理员装到 `%LOCALAPPDATA%\Programs\HomeLink`，桌面/开始菜单快捷方式，
可卸载，升级保留账户数据）；安卓 job 用 JDK 17 跑 `android-app/build.sh` 出 APK
（配置了 `ANDROID_KEYSTORE_BASE64` 等 Secret 用正式钥匙，否则生成 debug 钥匙）。

### 环境变量

统一 `HL_` 前缀：`HL_LISTEN`（面板监听地址，默认 127.0.0.1:8767，安卓壳传 8766）、
`HL_NO_BROWSER=1`（直接进服务模式）、`HL_DATA_DIR`（数据目录父级）、
`HL_DNS`（安卓壳传入的系统 DNS）、`HL_PROXY`（拉节点列表时用的代理）、
`HL_OFFLINE_CSV`（离线节点 CSV）、`HL_CACHE_DIR`、`HL_KERNEL_PATH`，以及 `TZ`。
登录相关：`HL_BACKEND_URL`（后台地址覆盖）、`HL_GOOGLE_CLIENT_ID`、
`HL_GOOGLE_CLIENT_SECRET`（Windows 桌面 OAuth，发布构建经 ldflags 注入，
不要写进仓库；安卓与 iOS 共用内置的 iOS 类型客户端 ID + reversed
client ID scheme 回跳——Android 类型客户端 + 系统浏览器 + 自定义
scheme 被 Google 以 400 invalid_request 拒绝，真机实测后改此方案）。

## 说明

- 本项目为功能复刻、代码重写，与任何原产品无隶属关系；新项目名 HomeLink / 家链，
  当前版本 v12（安卓 versionCode 13 / versionName 1.0.12；iOS 1.0.11 (12)）。
  v11 修复 Windows 谷歌登录回跳：回跳有效期 5 分钟延长到 15 分钟
  （浏览器未登录主账号时输密码+两步验证不再轻易超时），回跳结果页
  先写完再关本机服务器，登录失败原因会显示在面板与记录里。
  v12 修复登录网络：谷歌换令牌/验签/联系后台的请求跟随 Windows
  系统代理（国内直连常被挡、浏览器靠别的代理软件能通时，登录
  不再卡在「无法联系后台」），代理连接层失败自动回退直连，
  失败原因按阶段显示。仅 PAC、无 ProxyServer 时仍直连。
  v11/v12 尚未真机验证。
- 非商业学习用途，许可见 [LICENSE](LICENSE)。
- 第三方组件署名见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)；
  其中 Mihomo 是 GPL-3.0 的独立二进制进程，CI 拉取官方发布包内嵌/随包，
  本项目不修改其代码。
- 节点数据来源：[vpngate.net](https://www.vpngate.net/) 公开列表；
  免费资源区引用 freesub、SOLProxy 等第三方公开列表，仅供展示与复制，
  使用前请自行评估风险（开放代理尤其不要登录账号）。
