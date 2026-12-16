#!/usr/bin/env bash
# 家链 HomeLink iOS 构建：gomobile 打 Go 核心 XCFramework +
# XcodeGen 生成工程 + xcodebuild 未签名编译（只验编译，不产出可装包）。
# 必须在 macOS + Xcode 上跑。签名装真机/TestFlight 见 README 清单。
set -euo pipefail

cd "$(dirname "$0")/.."   # 仓库根
ROOT="$(pwd)"

if [ "$(uname)" != "Darwin" ]; then
  echo "错误：iOS 构建需要 macOS + Xcode（本机是 $(uname)）。" >&2
  echo "Linux 上只能交叉编译 Go 核心验证：GOOS=ios GOARCH=arm64 go build -modfile=android.mod ./iosbridge/" >&2
  exit 1
fi
command -v go >/dev/null || { echo "缺 Go：brew install go" >&2; exit 1; }
command -v xcodebuild >/dev/null || { echo "缺 Xcode：从 App Store 安装后打开一次" >&2; exit 1; }
if ! command -v gomobile >/dev/null; then
  echo "安装 gomobile…"
  go install golang.org/x/mobile/cmd/gomobile@latest
  export PATH="$PATH:$(go env GOPATH)/bin"
fi
if ! command -v xcodegen >/dev/null; then
  echo "缺 XcodeGen：brew install xcodegen" >&2
  exit 1
fi

# gomobile 要求 x/mobile 在当前模块（go.mod）里，-modfile 副本它认不出。
# 移动端依赖版本以 android.mod 为准：先把它盖到 go.mod 上，
# 否则缺失的依赖会被自动拉成最新版（曾拉到编译不过的 gvisor）。
# 临时写入 go.mod/go.sum，脚本退出时还原，不污染仓库。
cp go.mod go.mod.bak-iosbuild
cp go.sum go.sum.bak-iosbuild
trap 'mv -f go.mod.bak-iosbuild go.mod; mv -f go.sum.bak-iosbuild go.sum' EXIT
cp android.mod go.mod
cp android.sum go.sum
go get golang.org/x/mobile/bind@latest
go get -tool golang.org/x/mobile/cmd/gobind@latest
if ! command -v gobind >/dev/null; then
  go install golang.org/x/mobile/cmd/gobind@latest
  export PATH="$PATH:$(go env GOPATH)/bin"
fi

echo "gomobile bind（ios/arm64）…"
mkdir -p ios-app/Frameworks
gomobile bind -target=ios -iosversion=15.0 \
  -o ios-app/Frameworks/Iosbridge.xcframework \
  ./iosbridge

echo "xcodegen generate…"
(cd ios-app && xcodegen generate)

echo "xcodebuild 未签名编译…"
xcodebuild \
  -project ios-app/HomeLink.xcodeproj \
  -scheme HomeLink \
  -configuration Release \
  -destination 'generic/platform=iOS' \
  CODE_SIGNING_ALLOWED=NO \
  build

echo "完成：未签名编译通过。装真机需要付费开发者账号签名，见 ios-app/README.md。"
