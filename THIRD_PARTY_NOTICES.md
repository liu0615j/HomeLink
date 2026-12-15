# 第三方组件署名

家链 HomeLink 自身代码按仓库根目录的 LICENSE（非商业学习许可）授权。
下列第三方组件各自适用其原许可证，本项目不改变其权利与义务；
使用或分发本项目时，请同时遵守这些许可证。

## Go 依赖

| 组件 | 用途 | 许可证 |
| --- | --- | --- |
| [Diniboy1123/usque](https://github.com/Diniboy1123/usque) | 安卓端 WARP MASQUE（CONNECT-IP）客户端 | MIT |
| [Diniboy1123/connect-ip-go](https://github.com/Diniboy1123/connect-ip-go) | CONNECT-IP 协议实现（usque 的下层） | MIT |
| [quic-go/quic-go](https://github.com/quic-go/quic-go) | QUIC / HTTP3 传输（上游官方版本） | MIT |
| [gVisor](https://github.com/google/gvisor)（gvisor.dev/gvisor） | 安卓隧道内用户态 netstack | Apache-2.0 |
| [jchv/go-webview2](https://github.com/jchv/go-webview2) | Windows 原生窗口（WebView2） | MIT |
| [golang.org/x/sys](https://pkg.go.dev/golang.org/x/sys) | 平台系统调用封装 | BSD-3-Clause |

以上组件的版权归其各自作者所有。MIT / BSD-3-Clause / Apache-2.0
许可证全文可分别在其项目仓库或 pkg.go.dev 页面查看；
分发时请保留各组件的版权与许可声明。

## 独立二进制进程

| 组件 | 用途 | 许可证 |
| --- | --- | --- |
| [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) v1.19.34 | 桌面端代理内核，以独立进程运行；CI 拉取官方 compatible 构建 zip 内嵌/随包，本项目不修改其代码 | GPL-3.0 |

Mihomo 是 GPL-3.0 许可的自由软件，其源代码可在上表链接取得。
本项目与 Mihomo 之间为独立进程调用关系；分发包含 Mihomo 二进制的
安装包时，请按 GPL-3.0 的要求提供对应源代码的获取方式并保留其许可声明。

## 数据与公开资源（非代码依赖）

- 节点列表数据来自 [VPN Gate](https://www.vpngate.net/) 公开列表，
  运行时拉取，不随仓库分发。
- 旧版节点页的免费资源区引用社区公开列表（如 freesub、SOLProxy），
  运行时拉取展示，版权与可用性归其维护者；使用前请自行评估风险。
- MASQUE 端点订阅为第三方公开文本列表，运行时拉取，可在设置中更换或清空。

## 说明

- 本项目没有使用任何本地 fork 的第三方代码；上表组件均以官方版本引入。
- 如发现署名遗漏或许可证信息有误，欢迎提 issue 更正。
