# 第 14 章：非 Linux 环境怎么做沙箱：macOS 与 Windows 沙箱机制

## 本章学习目标

- 理解为什么大量开发者使用的本地 Coding Agent 必须面对 macOS 和 Windows 没有原生 Linux Namespaces 的现实
- 掌握 **macOS Seatbelt（SBPL 策略语言）** 的核心机制、规则编写与高频避坑点（`/private` 符号链接、Mach 服务、弃用争议）
- 了解 macOS 现代轻量 Linux 虚拟化方案（`Virtualization.framework`、Apple Containerization、Lima、OrbStack）
- 掌握 **Windows 原生隔离原语**（AppContainer、Restricted Token、Job Objects）以及 **WSL2 / Windows Sandbox** 的工程取舍

---

## 14.1 为什么本地 AI Agent 绕不开跨平台沙箱？

在云端服务器上，Linux 占据绝对统治地位；但在**开发者个人电脑**上运行本地 Coding Agent（例如终端里的 CLI Agent 或 IDE 内置 Agent）时，绝大多数开发者用的是 **macOS（Apple Silicon）** 或 **Windows**。

macOS（基于 XNU/Darwin 内核）和 Windows（基于 NT 内核）**都没有原生的 Linux Namespaces、Cgroups v2、Seccomp-BPF 或 Landlock**。因此，跨平台本地 Agent 通常采用「双层架构战略」：
1. **极速低摩擦模式（OS 原生轻量沙箱）**：直接在当前系统里毫秒级拦截文件写越权和非法出网，完美复用开发者本机已配好的编译器、SDK 和工具链；
2. **强隔离模式（本地轻量 Linux 虚拟机）**：当需要彻底隐藏宿主机文件系统、运行不可信外部仓库或复现 Linux 生产环境时，通过硬件虚拟化拉起一台本地 Linux 沙箱 VM。

---

## 14.2 macOS 原生沙箱：Seatbelt 与 SBPL 策略语言

macOS 内核（XNU）内置了源自 TrustedBSD 的强制访问控制框架 **MACF（Mandatory Access Control Framework）**，其中最核心的安全模块就是苹果自家的 **Seatbelt（`Sandbox.kext`）**——Safari、Chrome、iOS/macOS App Store 全部应用沙箱都建立在它之上。

### 关于 `sandbox-exec` 的「Deprecated」真相
你可能会在 `man sandbox-exec` 里看到一行 `DEPRECATED` 提示。工程现实是：
- 苹果确实不再鼓励外部应用直接把 `sandbox-exec` 当作公开稳定 API 依赖，并转向面向 App Store 的声明式 Entitlements（App Sandbox）；
- 但其底层的内核 Seatbelt 引擎是整个 macOS 系统的安全地基，至今稳定运行在最新 macOS 上，因此 **Chromium、Bazel、Nix、Claude Code、OpenAI Codex CLI** 等主流工具依然广泛使用它（或底层私有/受限接口）为本地命令行子进程提供毫秒级强制访问控制。

### 看懂并编写一份 AI Coding Agent 的 SBPL 策略

Seatbelt 使用一种类似 Scheme（S-expression）的策略语言 **SBPL（Sandbox Profile Language）**。其核心语义与 Landlock 异曲同工：**先默认拒绝（`(deny default)`），再按精准白名单放行读、写、进程创建与受控网络！**

下面是一份高度精炼、直观展示本地 Coding Agent 思路的 SBPL 示例（`agent.sb`）：

```scheme
(version 1)

;; 1. 默认拒绝一切，确保「没写出来的全部拦截」
(deny default)

;; 2. 允许执行常规进程派生与基础系统信息读取
(allow process-fork)
(allow process-exec)
(allow signal (target self))
(allow sysctl-read)

;; 3. 允许读取系统运行时、库和工具链（注意保护用户隐私目录！）
(allow file-read*
    (subpath "/usr")
    (subpath "/bin")
    (subpath "/sbin")
    (subpath "/System")
    (subpath "/Library")
    (subpath "/opt/homebrew")
    (literal "/dev/null")
    (literal "/dev/urandom")
    (literal "/dev/tty"))

;; 4. 仅允许读写当前工作区和临时目录（注意 macOS /tmp 实际是 /private/tmp 的符号链接！）
(allow file-read* file-write*
    (subpath "/Users/yk/work/my-repo")
    (subpath "/private/tmp")
    (subpath "/private/var/folders"))

;; 5. 显式禁止修改仓库内高危目录（如 .git/hooks）与隐私凭据
;;    (SBPL 采用「最后匹配规则优先」原则，因此 deny 必须写在宽泛 allow 之后！)
(deny file-write*
    (subpath "/Users/yk/work/my-repo/.git/hooks")
    (literal "/Users/yk/work/my-repo/.git/config"))

;; 6. 完全禁止外网访问（若需走本地出口代理，可仅放行 localhost 指定端口）
(deny network*)
;; 如需放行本机代理，可替换为：
;; (allow network-outbound (remote tcp "localhost:18080"))
```

测试运行：
```bash
sandbox-exec -f agent.sb /bin/bash -c 'ls ~/.ssh; curl -I https://example.com'
# 结果：读取 ~/.ssh 与发起网络请求全部立刻被内核返回 Operation not permitted！
```

### macOS Seatbelt 的四大实战踩坑点
1. **符号链接陷阱（`/tmp` -> `/private/tmp`，`/var` -> `/private/var`，`/etc` -> `/private/etc`）**：Seatbelt 在内核做路径匹配时使用的是**规范化后的真实路径（canonical path）**！如果你只写了 `(subpath "/tmp")`，实际写入会全部失败——必须在生成策略前对所有路径做 `realpath()` 解析。
2. **规则优先级是「Last Match Wins（后写覆盖先写）」**：与很多防火墙「先写优先」相反，SBPL 是**后面的规则覆盖前面的规则**（除非涉及更复杂的操作继承），把 `(deny file-write* ...)` 放在 `(allow file-write* ...)` 后面才能正确扣洞！
3. **Mach IPC / XPC 服务逃逸风险**：macOS 进程间通信大量依赖 Mach 端口（`mach-lookup`）。如果盲目写 `(allow mach-lookup)`，沙箱内进程可能通过向宿主机 LaunchServices、Pasteboard（剪贴板）、Keychain 或 AppleEvents 发 IPC 消息绕过文件/网络限制！应只放行极少数必要系统服务（如 `com.apple.system.logger`）。
4. **无原生独立 PID / Mount Namespace 视图隔离与 Cgroups 限额**：Seatbelt 属于 MAC 权限拦截，它能挡住进程「打开」其他目录，但不会像 Linux 那样构造一棵虚拟根树，也缺乏对内存/CPU 像 Cgroups v2 那样细粒度的硬限额（需辅助 `setrlimit` 与超时进程组清理）。

---

## 14.3 macOS 强隔离解法：`Virtualization.framework` 与轻量 Linux VM

得益于 Apple Silicon 强大的硬件虚拟化支持，苹果官方提供了高性能的 **`Virtualization.framework`**（以及新一代原生开源容器框架 Apple Containerization），加上社区成熟的 **Lima**、**OrbStack**、**Colima**：
- 可以在 macOS 上几百毫秒至一两秒拉起一台极轻量的 **Linux MicroVM**，并支持通过 **`VirtioFS`** 高速共享项目目录；
- 一旦进入这台 Linux VM，你就重新拥有了完整的 **Linux Namespaces + Cgroups v2 + Seccomp + Landlock + Docker/gVisor** 全部能力！
- 这也是目前 macOS 上处理「高风险不可信开源项目」或「完整 CI/CD 复现」最稳妥的强隔离架构。

---

## 14.4 Windows 原生隔离原语与 WSL2 / Windows Sandbox

在 Windows 上构建本地 AI Agent 沙箱，有两条截然不同的技术路线：

### 路线一：Windows NT 原生进程隔离三件套

如果 Agent 必须直接调用 Windows 原生命令（PowerShell、MSBuild、`.exe`），应组合以下三大 NT 内核原语：

| 原语 | 对应 Linux 概念 | 核心作用 |
| :--- | :--- | :--- |
| **Restricted Token + Low Integrity Level** | 降权 UID + 去 Capabilities | 剥离管理员 SID、移除所有特权、把进程设为低完整性级别，阻止其修改中/高完整性文件或向桌面窗口发送消息（UIPI 防护） |
| **AppContainer** | Mount/Net 权限约束 + Landlock | Windows 8+ 现代沙箱核心（Edge/Chrome/Codex Windows 沙箱采用）。每个 AppContainer 有唯一隔离 SID，**默认既不能读用户目录也不能访问网络**，必须通过 ACL 显式给项目目录授予该 AppContainer SID 权限，并通过 Capability SID 精细控制网络权限 |
| **Job Objects** | Cgroups v2 + `--die-with-parent` | 限制整个进程树的 CPU 速率、总内存提交量、最大活跃进程数（防 Fork 炸弹）；关键标志 **`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`** 可保证父进程一关闭句柄，内核立刻杀光所有子孙进程！ |

> **Windows 实战注意点**：给目录添加 AppContainer SID 授权 ACL 时，要留意权限继承以及路径穿越、符号链接/目录联接点（Junction / Reparse Point）和命名管道（Named Pipes `\\.\pipe\*`）访问控制。

### 路线二：WSL2 与 Windows Sandbox（Hyper-V 硬件虚拟化）
- **WSL2（Windows Subsystem for Linux 2）**：底层其实是一台由 Hyper-V 管理的极轻量 Linux 虚拟机。Agent 可以把不可信任务丢进 WSL2 里用 `bwrap`/Docker 隔离——但要注意一个常见误区：**默认 WSL2 会把 Windows 的 `C:\` 盘挂载到 `/mnt/c` 且共享环境变量与 `.exe` 互操作（Interop）**！如果要拿 WSL2 做强安全沙箱，务必在 `/etc/wsl.conf` 中关闭自动挂载宿主盘（`[automount] enabled=false`）和禁用 Windows 互操作（`[interop] enabled=false`）！
- **Windows Sandbox（`.wsb`）**：Windows 专业版/企业版自带的一次性 Hyper-V 隔离桌面环境，关闭即彻底销毁，适合高风险 Windows GUI 自动化或 Computer Use Agent。

---

## 14.5 跨平台 Agent 沙箱统一抽象对照表

如果你正在设计一个跨三端的本地 AI Agent 执行引擎，可以按下面这张映射表把底层差异封装在统一接口（`SandboxProvider`）之后：

| 能力 | Linux 实现 | macOS 实现 | Windows 实现 |
| :--- | :--- | :--- | :--- |
| **目录读写白名单** | `bwrap` (Mount NS) + Landlock | Seatbelt (SBPL `file-read*`/`file-write*`) | AppContainer SID ACL |
| **默认断网 / 仅走代理** | `CLONE_NEWNET` + UDS 代理 / Landlock TCP | Seatbelt `(deny network*)` + 仅放行代理端口 | AppContainer 禁用 `internetClient` + 本地代理 |
| **父死子亡 & 进程树清场** | `PR_SET_PDEATHSIG` + PID NS / `cgroup.kill` | 独立进程组 `-PGID` + 子进程监控 | Job Object (`KILL_ON_JOB_CLOSE`) |
| **资源限额（防 DoS）** | Cgroups v2 (`cpu`/`memory`/`pids`) | `setrlimit` + 超时监控 | Job Object 限额 |
| **终极强隔离升级** | Firecracker / gVisor / Kata | `Virtualization.framework` (Linux MicroVM) | Hyper-V / 隔离配置 WSL2 / 远程云沙箱 |

---

## 本章小结

- 跨平台本地 Coding Agent 普遍采用「原生 OS 轻量沙箱优先 + 轻量 Linux VM 强隔离兜底」的双轨策略。
- macOS 的 Seatbelt（SBPL）可实现毫秒级文件与网络拦截，编写时务必处理 `realpath`（`/private/*`）、牢记「后写规则优先」并收紧 Mach IPC。
- Windows 上应组合 **AppContainer + Job Objects** 实现权限、网络与进程树资源隔离；若用 WSL2 当沙箱，务必关闭默认的 `/mnt/c` 自动挂载与 Windows Interop。

## 自测思考题

1. 为什么在 macOS 的 SBPL 规则中，写了 `(allow file-write* (subpath "/tmp"))` 后，程序往 `/tmp/test.txt` 写文件依然可能报 `Operation not permitted`？
2. 为什么说默认开箱即用的 WSL2 **并不是**一个安全的不可信代码沙箱？它在哪两个默认特性上与 Windows 宿主机打通了？
3. 对比 Linux `bwrap` 与 Windows Job Object：两者分别靠什么内核机制保证「Agent Runner 崩溃后，不会在后台留下一堆孤儿恶意进程」？

---

上一章：[第 13 章：强隔离架构：gVisor、Firecracker、Kata Containers 与 Wasm/WASI](13-strong-isolation-gvisor-kata-firecracker.md) | 下一章：[第 15 章：Agent 执行环境设计：持久化 Shell、文件同步与极速冷启动](../part4-agent-sandbox-engineering/15-agent-execution-runtime-design.md)
