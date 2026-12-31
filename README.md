# LanLink for Android

LanLink 的 Android 控制端：在同一局域网内自动发现 Windows 电脑，通过 6 位配对码 + X25519 建立加密会话，实时接收 H.264 视频与 Opus 音频，并将手机触控映射为被控端键鼠输入。

- 语言 / 工具链：Kotlin 2.0.21 · Jetpack Compose (Material 3) · AGP 8.7.3 · Gradle 8.10.2 · JDK 17
- 最低系统：Android 12（API 31），目标 API 35
- 配套 Windows 被控端：[lanlink-windows](https://github.com/shibry88-netizen/lanlink-windows)

## 目录结构

```
lanlink-android/
├── .github/workflows/android-ci.yml   # CI：构建调试 APK、单测、标签发布
├── app/
│   ├── build.gradle.kts               # 应用模块配置（compileSdk 35 / minSdk 31）
│   ├── proguard-rules.pro
│   └── src/main/
│       ├── AndroidManifest.xml        # 权限与入口 Activity
│       ├── res/values/                # 主题与文案
│       └── java/com/lanlink/app/
│           ├── MainActivity.kt        # Compose 界面：设备列表、连接、全屏投屏、输入模式、恢复确认弹窗
│           ├── protocol/WireCodec.kt  # 与 Rust 端一致的线协议编解码（u32BE 长度 + JSON 信封）
│           ├── discovery/NsdDiscovery.kt   # mDNS/DNS-SD 服务发现（_lanlink._udp）
│           ├── crypto/
│           │   ├── SessionCrypto.kt   # 握手密钥派生与 4 位 SAS
│           │   └── Primitives.kt      # AES-CTR / HMAC / HKDF / X25519（JCA）
│           └── media/
│               ├── DtlsSrtpChannel.kt # DTLS-profile 记录层 + RFC 3711 SRTP + RTP/H.264/Opus 封包
│               ├── RtxNack.kt         # NACK 检测与 RTX 重传缓存
│               ├── ChannelSwitcher.kt # 主备媒体通道 make-before-break 切换
│               ├── NetworkHealthMonitor.kt # 弱网判定与「降级自动、恢复需确认」状态机
│               ├── SessionController.kt    # 会话编排（主备通道、健康上报、音频/视频分发）
│               ├── H264Decoder.kt     # MediaCodec H.264 硬解并渲染到 SurfaceView
│               └── AudioSink.kt       # Opus 音频解码与播放（设备不支持时静音降级）
├── proto/lanlink.proto                # 控制面协议 Schema（与 Windows 端共享契约）
├── build.gradle.kts
├── settings.gradle.kts
└── gradle.properties
```

## CI 工作流（`.github/workflows/android-ci.yml`）

| 触发条件 | 执行内容 | 产物 / 结果 |
|---|---|---|
| push 到 `main` | 安装 JDK 17、Android SDK 35、Gradle 8.10.2 → `assembleDebug testDebugUnitTest` | Actions Artifact `lanlink-android-debug-apk`（`lanlink-android-debug.apk`，保留 14 天） |
| Pull Request 指向 `main` | 同上，作为合并门禁 | 构建日志与测试结果 |
| push `v*` 标签（如 `v1.0.0`） | 先执行构建，再下载产物并创建 GitHub Release | Release 附件 `lanlink-android-debug.apk` |
| 手动触发（Actions → Run workflow） | 同 push `main` | 同上 |

配置要点：`permissions: contents: read` 默认最小权限，仅发布 Job 申请 `contents: write`；同一分支的重复触发由 `concurrency` 自动取消旧任务；Gradle 依赖缓存由 `gradle/actions/setup-gradle@v4` 托管。仓库暂未提交 Gradle Wrapper JAR，CI 通过 `setup-gradle` 指定 `gradle-version` 提供 Gradle，因此无需二进制文件入库。

## 本地构建

```bash
# 需要 JDK 17、Android SDK Platform 35 与 Build-Tools 35.0.0
gradle assembleDebug          # 产物：app/build/outputs/apk/debug/app-debug.apk
gradle testDebugUnitTest
```

安装到已连接的设备：

```bash
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

## 协议与安全约定（与 Windows 端一致）

- 控制面 `TCP 47830`（帧头 4 字节大端长度 + UTF-8 JSON 信封）；主媒体 `UDP 47831`；备媒体 `UDP 47832`。
- 握手：`hello` / `hello_resp`，校验 6 位 PIN，交换 X25519 公钥与 salt，双方独立计算 4 位 SAS 比对。
- 媒体：DTLS-profile 记录层（AES-128-CTR + HMAC-SHA256 EtM）+ RFC 3711 SRTP（AES-CTR + HMAC-SHA1-80），视频 PT=96、音频 PT=111（Opus），H.264 按 RFC 6184 单 NALU / FU-A 分片。
- 弱网策略：RTX/NACK 反馈驱动重传；弱网需 ≥2 项指标持续 2s 才降档，恢复稳定 8s 后只弹出确认框，用户确认后才恢复原分辨率/刷新率，降级绝不覆盖用户原设置。

## 当前状态与限制

- 应用定位为「控制端」：Android 仅作投屏观看与输入控制，不做被控端。
- 发布构建当前输出 debug APK（自动签名，可直接安装）；上架商店前需补充 release 签名与 AAB 打包。
- 协议细节见 [proto/lanlink.proto](proto/lanlink.proto)，架构说明见配套仓库文档。
