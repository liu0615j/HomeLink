package auth

// 构建时注入的 OAuth 配置位（-ldflags -X），源码里不写任何假值：
//
//	-X homelink/internal/auth.WindowsClientSecret=<Windows 桌面客户端 secret>
//
// Windows secret 尚未取用。安卓与 iOS 共用内置的 iOS 类型客户端 ID，
// 不再构建注入。环境变量 HL_GOOGLE_CLIENT_ID / HL_GOOGLE_CLIENT_SECRET
// 优先于这里。
var WindowsClientSecret string
