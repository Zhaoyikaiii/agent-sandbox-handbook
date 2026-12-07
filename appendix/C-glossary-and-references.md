# 附录 C：核心术语表与延伸阅读资料

---

## 一、核心术语中英文速查表

### 操作系统与进程基础
- **Syscall（系统调用）**：用户态进程向内核请求受特权保护服务（文件、网络、进程、内存等）的唯一合法入口（第 2 章）。
- **VFS（Virtual File System，虚拟文件系统）**：Linux 内核的统一文件抽象层，把磁盘、内存盘、管道、设备、`/proc`、`/sys` 统一呈现为文件与文件描述符（第 2 章）。
- **FD（File Descriptor，文件描述符）**：进程打开文件/管道/套接字的整数索引；未设置 `O_CLOEXEC` 会跨 `execve` 发生 FD 泄漏（第 3、4 章）。
- **PGID / SID（进程组 ID / 会话 ID）**：用于信号批量投递与终端作业控制；超时清理必须杀整个 `-PGID`（第 3 章）。
- **Subreaper（子孤儿收养进程）**：通过 `prctl(PR_SET_CHILD_SUBREAPER, 1)` 设置，使非 PID 1 的进程也能收割后代孤儿，防止僵尸进程堆积（第 3 章）。
- **PTY（Pseudo-Terminal，伪终端）**：由 Master/Slave 组成的内核虚拟终端设备对，用于运行交互式 CLI 和持久 Shell（第 3、15 章）。
- **TIOCSTI**：传统终端 `ioctl`，允许低权限进程向共享的控制终端反向注入键盘输入；必须通过 `setsid()` 独立会话与内核参数禁用（第 3、11 章）。
- **DAC（Discretionary Access Control，自主访问控制）**：Linux 传统的 UID/GID/`rwx` 权限模型（第 4 章）。
- **TOCTOU（Time-of-Check to Time-of-Use）**：检查资源合法性与实际使用之间的时间窗竞争漏洞，常见于符号链接路径校验与 DNS Rebinding（第 4、10、16 章）。
- **Abstract UDS（抽象 Unix 域套接字）**：名称以空字节开头、不落在文件系统路径而绑定在 Network Namespace 上的本机套接字（第 5 章）。

### 内核隔离与安全原语
- **Namespaces（命名空间）**：Linux 的 8 种资源视图隔离机制（`mnt`/`pid`/`net`/`uts`/`ipc`/`user`/`cgroup`/`time`），管「能看到什么」（第 6 章）。
- **User Namespace（用户命名空间）**：允许非特权用户映射沙箱内 UID/GID 并获得局部 Capabilities 的关键原语，也是 Rootless 沙箱的基石（第 6 章）。
- **Cgroups v2（Control Groups v2，控制组）**：统一层级树的资源限额与记账框架，管「能用多少」（CPU/Memory/IO/PIDs）并提供 `cgroup.kill` 与 `cgroup.freeze`（第 7 章）。
- **PSI（Pressure Stall Information）**：Cgroups v2 暴露的资源争抢阻塞压力指标（第 7 章）。
- **`pivot_root`**：在 Mount Namespace 中将新目录替换为真正根文件系统并允许彻底卸载宿主机旧根的系统调用，安全性远高于 `chroot`（第 8 章）。
- **OverlayFS**：通过只读 `lowerdir` + 可写 `upperdir`（CoW Copy-Up 与 Whiteout `0/0` 设备）实现毫秒级分层文件系统的联合文件系统（第 8 章）。
- **Capabilities（能力集）**：将传统全能 root 细分为 41 项独立特权；包含 `Eff`/`Prm`/`Inh`/`Bnd`/`Amb` 五大集合（第 9 章）。
- **`PR_SET_NO_NEW_PRIVS`**：单向不可逆进程安全锁，彻底废除 SUID/SGID 与 File Capabilities 提权，也是无特权加载 Seccomp/Landlock 的法定前提（第 9 章）。
- **Seccomp-BPF**：在系统调用入口用 cBPF 字节码过滤系统调用号与整数参数的内核机制，支持 `ERRNO`/`KILL`/`USER_NOTIF`（第 10 章）。
- **LSM（Linux Security Modules）**：内核对象级的强制访问控制框架，包括 **Landlock**（无特权自沙箱）、**AppArmor**（路径策略）与 **SELinux**（标签与 MCS 多租户隔离）（第 10 章）。

### 运行时、虚拟化与跨平台
- **OCI（Open Container Initiative）**：制定容器镜像规范与运行时规范（`config.json`）的开放标准组织（第 12 章）。
- **Rootless Container（无根容器）**：连容器引擎自身也完全不依赖宿主机 root 运行的容器模式（如 Rootless Podman/Docker）（第 12 章）。
- **gVisor (`runsc`)**：Google 开源的用户态 Go 内核（Sentry + Gofer），拦截系统调用大幅压缩宿主机内核攻击面，无需 KVM（第 13 章）。
- **MicroVM（微虚拟机）**：基于硬件虚拟化（KVM）与极简设备模型（VirtIO）的轻量虚拟机（如 Firecracker、Cloud Hypervisor），百毫秒冷启动、硬件级多租户隔离（第 13 章）。
- **UFFD（Userfaultfd）**：Linux 用户态缺页处理机制，常用于 Firecracker 内存快照的毫秒级按需懒加载恢复（在普通不可信容器内则因常被用于内核漏洞利用而需禁用）（第 10、13 章）。
- **`virtio-vsock`**：宿主机与虚拟机 Guest 之间不走 TCP/IP 协议栈的高速通信套接字，是无网 MicroVM 控制通道与代理隧道的首选（第 13、15、16 章）。
- **WASI（WebAssembly System Interface）**：基于纯能力模型（无默认环境权限）的 WebAssembly 标准化系统接口（第 13 章）。
- **Seatbelt / SBPL**：macOS XNU 内核基于 MACF 的原生沙箱引擎及其类 Scheme 策略语言（第 14 章）。
- **AppContainer / Job Object**：Windows 原生低完整性 SID 沙箱隔离机制与进程树资源/生命周期约束对象（第 14 章）。

### AI Agent 沙箱工程与安全
- **Indirect Prompt Injection（间接提示词注入）**：攻击者将恶意指令藏在网页、文档、PR 或代码注释中，诱导读取该数据的 Agent 越权执行命令（第 1、17 章）。
- **TTFE（Time To First Execution）**：从用户发起任务到沙箱内第一行代码真正开始执行的端到端延迟（第 15 章）。
- **Warm Pool（暖池）**：提前创建并预热就绪的空闲沙箱池，用于将冷启动耗时隐藏在后台（第 15、18 章）。
- **IMDS（Instance Metadata Service）**：云主机上的实例元数据接口（如 `169.254.169.254`），Agent 沙箱必须严防通过 SSRF 访问窃取云 IAM 凭证（第 5、16 章）。
- **DNS Rebinding（DNS 重绑定）**：通过极短 TTL 让同域名两次解析返回不同 IP（先公网后内网）以绕过 SSRF 校验的攻击手法（第 16 章）。
- **Secretless Sandbox（无密钥沙箱）**：沙箱内不存放真实长期密钥，仅注入占位符令牌，由外部受信任出口代理按白名单域名和策略动态替换真实短期凭据（第 16 章）。
- **Canary Token（金丝雀令牌）**：诱饵/占位符凭据，一旦出现在发往非预期域名的出向流量中，立即阻断并触发高危外泄告警（第 16 章）。

---

## 二、高质量延伸阅读资料

### 1. Linux 官方手册与内核权威文档（第一手真理来源）
- Linux Man Pages（直接在终端用 `man` 查阅）：
  - `man 7 namespaces`、`man 7 user_namespaces`、`man 7 pid_namespaces`、`man 7 mount_namespaces`
  - `man 7 cgroups`、`man 7 capabilities`、`man 2 seccomp`、`man 2 seccomp_unotify`
  - `man 7 landlock`、`man 2 pivot_root`、`man 2 openat2`、`man 7 pty`、`man 2 prctl`
- Linux Kernel Official Documentation（`docs.kernel.org`）：
  - *Control Group v2*（Cgroups v2 最权威规范）
  - *Overlay Filesystem*（Copy-Up、Whiteout 与挂载参数全解）
  - *Landlock LSM: Unprivileged Access Control*

### 2. 经典书籍与系统论文
- Michael Kerrisk, *The Linux Programming Interface (TLPI)* —— Linux 系统调用、进程、信号、文件与 PTY 的百科全书级经典。
- Liz Rice, *Container Security* —— 极佳的容器与 Linux 隔离原语安全实战读物。
- Alexandru Agache et al. (AWS), *Firecracker: Lightweight Virtualization for Serverless Applications* (USENIX NSDI 2020) —— 读懂现代 MicroVM 与快照冷启动设计的必读论文。
- Google gVisor Architecture Docs（`gvisor.dev/docs/architecture_guide/`）—— 深入理解用户态内核、Sentry、Gofer 与 `systrap`。

### 3. 核心开源项目源码与文档索引
- **轻量原生沙箱**：
  - [Bubblewrap (`containers/bubblewrap`)](https://github.com/containers/bubblewrap) —— 代码量极小，读一遍 `bubblewrap.c` 胜过十篇博客！
  - [nsjail (`google/nsjail`)](https://github.com/google/nsjail)
- **OCI 与容器运行时**：
  - [OCI Runtime Spec (`opencontainers/runtime-spec`)](https://github.com/opencontainers/runtime-spec)
  - [runc (`opencontainers/runc`)](https://github.com/opencontainers/runc) & [crun (`containers/crun`)](https://github.com/containers/crun)
- **强隔离与微虚拟机**：
  - [gVisor (`google/gvisor`)](https://github.com/google/gvisor)
  - [Firecracker (`firecracker-microvm/firecracker`)](https://github.com/firecracker-microvm/firecracker)
  - [Cloud Hypervisor (`cloud-hypervisor/cloud-hypervisor`)](https://github.com/cloud-hypervisor/cloud-hypervisor)
  - [Kata Containers (`kata-containers/kata-containers`)](https://github.com/kata-containers/kata-containers)
  - [Wasmtime (`bytecodealliance/wasmtime`)](https://github.com/bytecodealliance/wasmtime)
- **AI Agent 沙箱平台与运行时安全观测**：
  - [E2B (`e2b-dev/e2b`)](https://github.com/e2b-dev/e2b) —— 开源 Firecracker Agent 沙箱基础设施参考实现
  - [Daytona (`daytonaio/daytona`)](https://github.com/daytonaio/daytona)
  - [Cilium Tetragon (`cilium/tetragon`)](https://github.com/cilium/tetragon) & [Falco (`falcosecurity/falco`)](https://github.com/falcosecurity/falco) —— 宿主机 eBPF 运行时安全检测与强制执行

---

返回：[全书目录总览](../README.md) | 上一篇：[附录 B：Linux 沙箱排障、观测与安全审计命令速查表](B-linux-sandbox-cheatsheet.md)
