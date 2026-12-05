# ProxySelector · 代理选择器

一款轻量、零外部框架依赖的 **Windows 按应用精准分流工具**（单文件 ~200 KB，原生 C# WPF + WinDivert）。

配合任意开启 **TUN / 虚拟网卡模式** 的代理客户端（Clash Verge Rev、FlClash、Mihomo Party、v2rayN、sing-box、Hiddify、WireGuard 等）使用：**默认所有软件走物理网卡直连，仅勾选的软件（及其整个目录与子进程树）走 TUN 代理**。

---

## 核心特性

- **反向白名单分流（默认全直连，精选走代理）**：开启代理软件全局 TUN 模式后，国内软件、游戏、会议软件自动走物理网卡直连，无需手工维护复杂域名规则；只需勾选需要代理的软件。
- **整个文件夹 & 进程树自动继承**：
  - 支持「整个文件夹 / 仅此程序」一键切换，Electron、浏览器、商店应用多进程统一接管；
  - 内置 **Windows 进程树追溯**（含创建时间校验防 PID 复用，遇 `explorer.exe`/`svchost.exe` 自动止步），勾选软件拉起的 `powershell`/`cmd`/`curl`/`python`/`node` 等外部子进程同样自动继承代理。
- **即时生效（自动清理旧长连接）**：切换开关或启动时自动调用 `SetTcpEntry` 清理存量 TCP 长连接并刷新 DNS，浏览器无需重启即可秒切直连/代理。
- **双重防泄漏保护**：
  - **防直连泄漏（Kill Switch）**：高优先级守护物理网卡（IPv4 + IPv6，TCP + UDP），即使 TUN 代理断线/重启，已勾选软件也绝不允许向公网裸连（自动放行本地回环与局域网）。
  - **防 DNS 泄漏**：内置开关一键控制 Windows `DisableSmartNameResolution`（禁用多网卡并发 DNS 查询 SMHNR），防止系统向国内 DNS 泄露域名，且不影响直连软件。
- **双出口 IP 检测 & IP 历史库**：
  - 并发探测 **代理出口（TUN）** 与 **直连出口（物理网卡）**，展示公网 IP、中文归属地、运营商/ASN 及家宽/机房判定；
  - 启动、切网、每 5 分钟巡检自动记录连接过的 IP 与首次/最近时间至本地 `ip_history.tsv`，支持搜索与导出 CSV。
- **每次启动流量总额统计**：
  - 分别精准统计每次打开软件的 **走代理总额（上传/下载）** 与 **走本地总额（上传/下载）**，每 15 秒及退出/关机自动存盘，支持导出 CSV。
- **现代 Bento 桌面界面**：
  - 左侧导航栏 + 顶部三栏 Bento 概览 + 实时平滑贝塞尔速率曲线 + 彩色可筛选连接日志；
  - 支持 Windows 11 原生圆角窗口，默认跟随系统浅/深色主题并支持手动切换。

---

## 工作原理

```mermaid
flowchart LR
    App["应用程序发出数据包"] --> TUN["TUN 虚拟网卡"]
    TUN --> Engine["ProxySelector 分流核心 (WinDivert)"]
    Engine -- "命中代理规则 / 进程树继承" --> Proxy["放行继续走 TUN 代理"]
    Engine -- "未命中（默认）" --> DNS["Fake-IP 反查域名 → 物理网卡真实 DNS"]
    DNS --> NAT["NAT 改道 → 物理网卡直连"]
    Phys["物理网卡出站 (IPv4/IPv6)"] --> Guard["Kill Switch 防泄漏守护"]
    Guard -- "已勾选软件企图直连公网" --> Drop["直接拦截丢弃"]
    Guard -- "普通直连 / 代理内核 / 局域网" --> Allow["正常放行"]
```

---

## 快速使用

1. 前往 [Releases](../../releases) 下载最新压缩包并解压（内含 `DirectApp.exe`、`WinDivert.dll`、`WinDivert64.sys`）。
2. 在你的代理客户端中开启 **TUN / 虚拟网卡模式**（建议关闭「系统代理」，代理客户端可放心开全局模式）。
3. 以管理员权限运行 `DirectApp.exe`，勾选需要走代理的软件即可生效。
4. 点击窗口关闭按钮会最小化到右下角托盘继续运行，右键托盘图标可彻底退出。

> [!NOTE]
> 所有本地配置与历史记录均保存在程序同级目录（`proxy_rules.txt`、`settings.txt`、`ip_history.tsv`、`traffic_history.tsv`），纯绿色便携，不写多余注册表（仅在开启「防 DNS 泄漏」时写入系统策略 `DisableSmartNameResolution`，关闭开关即自动还原）。

---

## 从源码编译（零 SDK 依赖）

Windows 10/11 自带 `.NET Framework 4.x` 编译器，无需安装 Visual Studio 或 .NET SDK：

1. 从 [WinDivert 官方发布页](https://github.com/basil00/WinDivert/releases) 下载 64 位版本，将 `WinDivert.dll` 和 `WinDivert64.sys` 放到项目根目录。
2. 运行编译脚本：

```cmd
src\build.cmd
```

脚本会直接调用系统自带的 `csc.exe` 编译生成根目录下的 `DirectApp.exe`。

---

## 致谢与协议

- 本项目源码基于 [MIT License](LICENSE) 开源。
- 底层网络包拦截基于 [WinDivert](https://github.com/basil00/WinDivert)（LGPL-3.0-or-later / GPL-2.0-or-later），完整协议文本见 [`licenses/`](licenses/) 目录。
