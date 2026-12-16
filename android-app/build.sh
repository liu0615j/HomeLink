#!/usr/bin/env bash
# 家链 HomeLink 安卓构建：纯 build-tools 手工管线，无 Gradle。
# 前置：JDK 17、Android SDK（build-tools + platform）、Go。
# 签名钥匙绝不进仓库：KEYSTORE_FILE / KEYSTORE_PASS / KEY_PASS / KEY_ALIAS 走环境变量。
set -e
cd "$(dirname "$0")"
APP_DIR="$(pwd)"
ROOT_DIR="$(cd .. && pwd)"

# ---------- 工具链定位（环境变量优先，本机约定路径兜底） ----------
if [ -n "${JAVA_HOME:-}" ]; then
  export PATH="$JAVA_HOME/bin:$PATH"
elif [ -d "$HOME/workspace/tools/jdk" ]; then
  export JAVA_HOME="$HOME/workspace/tools/jdk"
  export PATH="$JAVA_HOME/bin:$PATH"
fi
command -v javac >/dev/null 2>&1 || { echo "找不到 javac，请安装 JDK 17 或设置 JAVA_HOME"; exit 1; }

SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/workspace/tools/android-sdk}}"
if [ ! -d "$SDK_ROOT" ]; then
  echo "找不到 Android SDK，请设置 ANDROID_SDK_ROOT 或 ANDROID_HOME"
  exit 1
fi
BUILD_TOOLS="$(ls -d "$SDK_ROOT"/build-tools/*/ 2>/dev/null | sort -V | tail -n 1)"
[ -n "$BUILD_TOOLS" ] || { echo "Android SDK 里没有 build-tools"; exit 1; }
BUILD_TOOLS="${BUILD_TOOLS%/}"
if [ -f "$SDK_ROOT/platforms/android-34/android.jar" ]; then
  ANDROID_JAR="$SDK_ROOT/platforms/android-34/android.jar"
else
  ANDROID_JAR="$(ls "$SDK_ROOT"/platforms/*/android.jar 2>/dev/null | sort -V | tail -n 1)"
fi
[ -n "$ANDROID_JAR" ] && [ -f "$ANDROID_JAR" ] || { echo "找不到 android.jar（platforms）"; exit 1; }

if [ -n "${GOROOT:-}" ] && [ -x "$GOROOT/bin/go" ]; then
  GO="$GOROOT/bin/go"
elif command -v go >/dev/null 2>&1; then
  GO="$(command -v go)"
elif [ -x "$HOME/workspace/tools/go/bin/go" ]; then
  GO="$HOME/workspace/tools/go/bin/go"
else
  echo "找不到 Go，请安装 Go 或设置 GOROOT"
  exit 1
fi

# ---------- 版本：单一来源为 Manifest 的 versionName，可用 VERSION 覆盖 ----------
if [ -z "${VERSION:-}" ]; then
  VERSION="$(sed -n 's/.*android:versionName="\([^"]*\)".*/\1/p' AndroidManifest.xml | head -n 1)"
fi
VERSION="${VERSION:-0.0.0}"
APK_NAME="HomeLink-Android-${VERSION}.apk"
echo "== 构建 $APK_NAME =="

# ---------- 第 0 步：Go 服务二进制（伪装成 .so 的独立可执行子进程） ----------
echo "-- [0] 交叉编译 Go 子进程 libhomelink.so"
mkdir -p native build/lib/arm64-v8a
(
  cd "$ROOT_DIR"
  LDFLAGS="-s -w"
  if [ -n "${ANDROID_GOOGLE_CLIENT_ID:-}" ]; then
    LDFLAGS="$LDFLAGS -X homelink/internal/auth.AndroidClientID=$ANDROID_GOOGLE_CLIENT_ID"
  else
    echo "警告：未设置 ANDROID_GOOGLE_CLIENT_ID，本包安卓谷歌登录不可用（仅限本地调试）"
  fi
  CGO_ENABLED=0 GOOS=android GOARCH=arm64 "$GO" build \
    -modfile=android.mod -trimpath -tags timetzdata \
    -ldflags "$LDFLAGS" \
    -o "$APP_DIR/native/libhomelink.so" ./cmd/homelink
)
cp native/libhomelink.so build/lib/arm64-v8a/libhomelink.so
ls -l build/lib/arm64-v8a/

# ---------- 第 1 步：资源编译与链接 ----------
echo "-- [1] aapt2 编译并链接资源"
rm -rf build/gen build/classes build/dex
mkdir -p build/gen build/classes build/dex
"$BUILD_TOOLS/aapt2" compile --dir res -o build/res.zip
"$BUILD_TOOLS/aapt2" link -o build/base.apk \
  -I "$ANDROID_JAR" --manifest AndroidManifest.xml \
  --java build/gen build/res.zip

# ---------- 第 2 步：Java 编译 ----------
echo "-- [2] javac 编译 Java 壳"
find src build/gen -name '*.java' > build/sources.txt
javac -source 8 -target 8 -encoding UTF-8 \
  -cp "$ANDROID_JAR" -d build/classes @build/sources.txt

# ---------- 第 3 步：转 dex ----------
echo "-- [3] d8 转 dex"
find build/classes -name '*.class' > build/classes.txt
"$BUILD_TOOLS/d8" --lib "$ANDROID_JAR" --min-api 26 \
  --output build/dex @build/classes.txt

# ---------- 第 4 步：组装 APK ----------
echo "-- [4] 组装 APK"
cp build/base.apk build/unsigned.apk
(
  cd build/dex && zip -q ../unsigned.apk classes.dex
)
(
  cd build && zip -q unsigned.apk lib/arm64-v8a/libhomelink.so
)

# ---------- 第 5 步：对齐与签名 ----------
echo "-- [5] zipalign 对齐 + apksigner 签名"
KEYSTORE_FILE="${KEYSTORE_FILE:-$HOME/workspace/tools/release-keystore/homelink.keystore}"
KEY_ALIAS="${KEY_ALIAS:-homelink}"
if [ ! -f "$KEYSTORE_FILE" ]; then
  echo "找不到签名钥匙：$KEYSTORE_FILE"
  echo "本地请把 keystore 放在仓库外并设置 KEYSTORE_FILE；CI 请配置 ANDROID_KEYSTORE_BASE64 Secret"
  exit 1
fi
if [ -z "${KEYSTORE_PASS:-}" ] || [ -z "${KEY_PASS:-}" ]; then
  echo "KEYSTORE_PASS / KEY_PASS 必须通过环境变量传入（不落盘、不回显）"
  exit 1
fi
"$BUILD_TOOLS/zipalign" -f -p 4 build/unsigned.apk build/aligned.apk
"$BUILD_TOOLS/apksigner" sign \
  --ks "$KEYSTORE_FILE" \
  --ks-pass "pass:$KEYSTORE_PASS" \
  --key-pass "pass:$KEY_PASS" \
  --ks-key-alias "$KEY_ALIAS" \
  --out "build/$APK_NAME" build/aligned.apk

"$BUILD_TOOLS/apksigner" verify --print-certs "build/$APK_NAME"
"$BUILD_TOOLS/aapt2" dump badging "build/$APK_NAME" | head -n 5
sha256sum "build/$APK_NAME"
echo "== 完成：android-app/build/$APK_NAME =="
