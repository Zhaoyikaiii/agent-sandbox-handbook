# 《AI Agent 沙箱与 Linux 系统完全指南》

> **一本从零基础到内核原语、再到生产级 AI Agent 沙箱架构的全量 Markdown 技术手册。**

---

## 为什么要写这本书？

当大语言模型（LLM）从「只会聊天的问答机器」进化为「能读代码、跑命令、装依赖、调 API、操控浏览器的 **AI Agent**」时，工程架构的瓶颈从模型推理迅速延伸到了**代码执行环境（Execution Environment）**。

如果把 Bash 和文件系统权限直接交给 Agent，会发生什么？
- 模型的一次幻觉，可能执行 `rm -rf` 删掉宿主机重要数据；
- 仓库 `README.md` 或网页里隐藏的一段间接提示词注入（Indirect Prompt Injection），可能诱导 Agent 把 `~/.ssh`、`~/.aws` 或环境变量里的 API Key 打包外传；
- Agent 安装的一个恶意依赖包，可能在内网扫描云元数据接口 `169.254.169.254` 或横向渗透；
- 一个死循环脚本或 Fork 炸弹，可能瞬间拖垮整台宿主机，影响同机其他任务。

因此，**沙箱（Sandbox）** 已经成为现代 AI Agent 系统的核心基础设施。而无论你使用的是 Docker、Bubblewrap、gVisor、Firecracker、Kata Containers，还是 E2B、Modal、Daytona 等云端 Agent 沙箱平台，它们底层几乎全都建立在 **Linux 操作系统内核机制** 之上。

本书的目标是：**不跳过任何一个关键前置概念**，带你从最基础的「进程、文件、权限、网络」出发，逐步深入到 Linux 内核的隔离原语（Namespaces、Cgroups v2、OverlayFS、Capabilities、Seccomp、Landlock/LSM），再横跨容器、微虚拟机（MicroVM）与跨平台沙箱，最终落地到生产级 AI Agent 沙箱工程实战。

---

## 全书知识全景图

```mermaid
flowchart TB
    P1["第一篇：Linux 基础底座<br/>进程 / PTY / VFS / 权限 / 网络"]
    P2["第二篇：内核隔离原语<br/>Namespaces / Cgroups v2 / OverlayFS / Capabilities / Seccomp & LSM"]
    P3["第三篇：主流沙箱技术栈<br/>unshare & bwrap / Docker & OCI / gVisor & Firecracker & Kata & Wasm / macOS & Windows"]
    P4["第四篇：AI Agent 沙箱工程实战<br/>持久 Shell & 快照冷启动 / 零信任出口与凭据隔离 / 逃逸与加固 / 生产平台架构"]
    APP["附录：12 个动手实验 + 排障速查表 + 术语词汇表"]

    P1 --> P2 --> P3 --> P4 --> APP
```

---

## 完整目录

### 第一篇：为什么 Agent 需要沙箱 & Linux 基础底座

如果你对 Linux 系统编程还不够熟悉，这一篇将用 Agent 的视角帮你打牢全部地基。

| 章节 | 标题 | 核心内容 |
| :--- | :--- | :--- |
| 第 1 章 | [为什么 AI Agent 必须运行在沙箱中](part1-foundations/01-why-agents-need-sandboxes.md) | Agent 威胁模型、Prompt Injection 到 RCE、沙箱的六大核心属性、不同类型 Agent 的隔离诉求 |
| 第 2 章 | [Linux 操作系统全景：用户态、内核态、系统调用与 VFS](part1-foundations/02-linux-architecture-and-syscalls.md) | Ring 0/Ring 3 特权级、系统调用机制、`strace` 追踪、一切皆文件与 `/proc` `/sys` 伪文件系统 |
| 第 3 章 | [进程生命周期、进程树、信号、管道与 PTY](part1-foundations/03-processes-signals-and-pty.md) | `fork`/`execve`/`wait`、孤儿/僵尸进程与 PID 1、进程组清理、管道缓冲与 PTY 伪终端原理 |
| 第 4 章 | [文件系统、inode、挂载树、DAC 权限与特权边界](part1-foundations/04-filesystem-permissions-and-mounts.md) | inode/dentry、硬链接与符号链接安全、挂载树与传播属性、`rwx`/SUID/FD 泄漏问题 |
| 第 5 章 | [Linux 网络基础：Socket、虚拟网卡、Bridge 与防火墙](part1-foundations/05-linux-networking-basics.md) | Socket 与 UDS、`veth` pair、Linux Bridge、路由与 NAT、`iptables`/`nftables` 与 SSRF 防护基础 |

### 第二篇：Linux 内核隔离原语（沙箱的乐高积木）

容器和轻量沙箱本质上不是魔法，而是下面这些 Linux 内核特性的组合。

| 章节 | 标题 | 核心内容 |
| :--- | :--- | :--- |
| 第 6 章 | [Linux Namespaces 全解](part2-kernel-isolation/06-namespaces.md) | 8 大命名空间（PID/MNT/NET/UTS/IPC/USER/CGROUP/TIME）、`clone`/`unshare`/`setns`、User Namespace 深度剖析 |
| 第 7 章 | [Cgroups v2 资源限制与防 DoS](part2-kernel-isolation/07-cgroups-v2.md) | v1 到 v2 演进、统一层级树、CPU/Memory/IO/PIDs 限额、OOM Killer 机制、PSI 与 Rootless 委托 |
| 第 8 章 | [chroot、pivot_root、OverlayFS 与只读根文件系统](part2-kernel-isolation/08-unionfs-and-rootfs.md) | 为何 `chroot` 不是安全边界、`pivot_root` 正确用法、OverlayFS CoW 机制与磁盘配额治理 |
| 第 9 章 | [Linux Capabilities 与最小权限原则](part2-kernel-isolation/09-capabilities-and-no-new-privs.md) | root 特权拆分、五大能力集（Permitted/Effective/Bounding 等）、高危 Capability 与 `PR_SET_NO_NEW_PRIVS` |
| 第 10 章 | [系统调用过滤与强制访问控制：Seccomp-BPF、Landlock 与 LSM](part2-kernel-isolation/10-seccomp-and-lsm.md) | Seccomp-BPF 过滤与 `USER_NOTIF`、高危系统调用清单、Landlock 无特权自沙箱、AppArmor 与 SELinux |

### 第三篇：从轻量沙箱到微虚拟机（主流沙箱技术栈全景）

看懂单个内核原语之后，我们把它们组装起来，并全面对比业界从轻量隔离到硬件虚拟化的完整谱系。

| 章节 | 标题 | 核心内容 |
| :--- | :--- | :--- |
| 第 11 章 | [动手拆解：从零拼装一个 Linux 沙箱](part3-sandbox-runtimes/11-diy-linux-sandbox-from-scratch.md) | 用 `unshare`、Bubblewrap（`bwrap`）、`nsjail` 实战构建沙箱，以及 100 行沙箱启动器核心逻辑剖析 |
| 第 12 章 | [容器到底是什么：Docker、containerd、runc 与 OCI 规范](part3-sandbox-runtimes/12-containers-and-oci-internals.md) | 镜像分层、OCI Runtime `config.json`、容器调用链、Rootless 容器，以及为何默认 Docker 不等于强沙箱 |
| 第 13 章 | [强隔离架构：gVisor、Firecracker、Kata Containers 与 Wasm/WASI](part3-sandbox-runtimes/13-strong-isolation-gvisor-kata-firecracker.md) | 用户态内核、KVM 微虚拟机、VirtIO 与快照恢复、Wasm 能力沙箱，以及多维选型对比矩阵 |
| 第 14 章 | [非 Linux 环境怎么做沙箱：macOS 与 Windows 沙箱机制](part3-sandbox-runtimes/14-cross-platform-sandboxing.md) | macOS Seatbelt（SBPL）与 Virtualization.framework/Apple 容器，Windows AppContainer/Job Object/WSL2 |

### 第四篇：AI Agent 沙箱工程实战与生产架构

这一篇专门解决「把沙箱真正用好在 AI Agent 场景」时才会遇到的真实工程难题。

| 章节 | 标题 | 核心内容 |
| :--- | :--- | :--- |
| 第 15 章 | [Agent 执行环境设计：持久化 Shell、文件同步与极速冷启动](part4-agent-sandbox-engineering/15-agent-execution-runtime-design.md) | 有状态沙箱、PTY 会话协议、进程组超时清理、工作区同步陷阱、暖池与 MicroVM 内存快照、浏览器 GUI 沙箱 |
| 第 16 章 | [网络出口管控、零信任代理与凭据隔离](part4-agent-sandbox-engineering/16-network-egress-and-secret-isolation.md) | 默认拒绝出网、域名白名单与防 DNS Rebinding、无密钥沙箱（Secretless Sandbox）与代理层凭据注入 |
| 第 17 章 | [沙箱逃逸全景剖析与加固清单](part4-agent-sandbox-engineering/17-security-attacks-and-hardening.md) | 经典逃逸路径复盘（防御视角）、Agent 供应链与 Prompt Injection 攻击链、L1–L4 分级安全加固评分卡 |
| 第 18 章 | [生产级 Agent Sandbox 平台架构与开源生态选型](part4-agent-sandbox-engineering/18-production-architecture-and-ecosystem.md) | 控制面与数据面架构、生命周期状态机、观测与审计（eBPF/Falco）、E2B/Modal/Daytona/K8s 生态对比 |

### 附录：实验、速查表与词典

| 附录 | 标题 | 核心内容 |
| :--- | :--- | :--- |
| 附录 A | [由浅入深的 12 个动手实验](appendix/A-hands-on-labs.md) | 从 `strace`、`/proc` 到 `unshare`、`cgroups v2`、`bwrap`、gVisor 与凭据注入代理的完整实操步骤 |
| 附录 B | [Linux 沙箱排障、观测与安全审计命令速查表](appendix/B-linux-sandbox-cheatsheet.md) | 日常定位命名空间、cgroup、挂载、能力集、网络、FD 泄漏与加固验证的高频命令 |
| 附录 C | [核心术语表与延伸阅读资料](appendix/C-glossary-and-references.md) | 中英文核心概念速查、Linux Man Pages、内核文档、安全论文与代表性开源项目索引 |

---

## 推荐阅读路线

不同背景的读者可以按自己的节奏选择阅读路径：

1. **完全新手 / 应用层 AI 工程师（想系统补齐 Linux 与沙箱内功）**
   - 顺序通读：`第 1 章 -> 第 18 章`，每读完一篇配合 [附录 A](appendix/A-hands-on-labs.md) 完成对应实验。
2. **熟悉 Linux 和 Docker，想设计本地 Coding Agent 沙箱（如 CLI/IDE Agent）**
   - 重点精读：`第 1、3、6、9、10、11、14、15、16、17 章`。
3. **后端 / 基础设施工程师，想搭建多租户云端 Agent Sandbox 平台**
   - 重点精读：`第 6、7、8、10、12、13、15、16、17、18 章`。
4. **安全工程师，想审计或加固现有 Agent 执行环境**
   - 重点精读：`第 1、4、5、9、10、16、17 章` + [附录 B](appendix/B-linux-sandbox-cheatsheet.md)。

---

## 实验环境建议

为了边读边验证书中的大部分命令与实验，推荐准备以下任意一种 Linux 环境（内核版本建议 `>= 5.15`，若想体验完整 Landlock 与 Cgroups v2 推荐 `>= 6.1`）：

- **Linux 宿主机或云主机**：Ubuntu 22.04 / 24.04、Debian 12 或 Fedora（最直接，支持全部内核实验）。
- **macOS 用户**：通过 [Lima](https://lima-vm.io/)、OrbStack 或 UTM 启动一台 Ubuntu Linux 虚拟机，即可无痛运行全书所有 Linux 实验（同时也可在本机体验第 14 章的 macOS Seatbelt）。
- **Windows 用户**：使用 **WSL2**（开启 systemd 支持）或 Hyper-V Ubuntu 虚拟机。

> **安全提示**：切勿在存有重要数据的生产机或个人主力机上直接测试特权逃逸类或破坏性资源耗尽（如 Fork 炸弹）实验。务必在独立虚拟机或一次性容器中进行。

---

准备好之后，从 [第 1 章：为什么 AI Agent 必须运行在沙箱中](part1-foundations/01-why-agents-need-sandboxes.md) 开始旅程吧！
