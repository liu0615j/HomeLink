package auth

// 构建时注入的 OAuth 配置位（-ldflags -X），源码里不写任何假值：
//
//	-X homelink/internal/auth.AndroidClientID=<安卓 OAuth 客户端 ID>
//	-X homelink/internal/auth.WindowsClientSecret=<Windows 桌面客户端 secret>
//
// 安卓客户端 ID 要等固定签名指纹确定后创建；Windows secret 尚未取用。
// 环境变量 HL_GOOGLE_CLIENT_ID / HL_GOOGLE_CLIENT_SECRET 优先于这里。
var (
	AndroidClientID     string
	WindowsClientSecret string
)
