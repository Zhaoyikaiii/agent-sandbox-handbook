# 第 2 章：Linux 操作系统全景：用户态、内核态、系统调用与 VFS

## 本章学习目标

- 理解 CPU 特权级（用户态 User Space 与内核态 Kernel Space）以及沙箱为什么必须依赖内核裁决
- 掌握系统调用（Syscall）的工作原理，学会使用 `strace` 透视任意程序的底层行为
- 理解 Linux「一切皆文件」与虚拟文件系统（VFS）的抽象意义
- 掌握 `/proc` 和 `/sys` 两个伪文件系统的关键信息，理解它们为何既是调试神器又是沙箱重点防护对象

---

## 2.1 硬件赋予的边界：用户态与内核态

当你理解了「用户态」和「内核态」，就看懂了 Linux 安全体系的第一道防线。

现代 CPU 在硬件层面内置了**特权级别（Privilege Levels）**：
- 在 **x86_64** 架构中，常用的是 **Ring 0（最高特权，内核态）** 和 **Ring 3（受限特权，用户态）**；
- 在 **ARM64（Apple Silicon / AWS Graviton）** 架构中，对应 **EL1（内核态）** 和 **EL0（用户态）**，外加专门给虚拟化用的 **EL2（Hypervisor 层）**。

```text
┌────────────────────────────────────────────────────────────────────┐
│  用户态 (User Space / Ring 3 / EL0)                                 │
│                                                                    │
│   [Agent 进程]   [Bash]   [Python]   [Node.js]   [libc / glibc]    │
│        │            │         │          │              │          │
│        └────────────┴─────────┴──────────┴──────────────┘          │
│                               │                                    │
│═══════════════ 系统调用边界 (Syscall Interface) ════════════════════│
│     CPU 执行 syscall / svc 指令陷入内核，检查权限与沙箱策略            │
│                               │                                    │
│  内核态 (Kernel Space / Ring 0 / EL1)                              │
│  ┌───────────┐  ┌──────────┐  ┌──────────┐  ┌───────────────────┐  │
│  │  进程调度  │  │ 内存管理  │  │  VFS /   │  │   网络协议栈       │  │
│  │ Namespaces│  │ Cgroups  │  │ 文件系统  │  │   Netfilter       │  │
│  └───────────┘  └──────────┘  └──────────┘  └───────────────────┘  │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │ 安全钩子层：DAC 权限 / Capabilities / Seccomp-BPF / LSM       │  │
│  └──────────────────────────────────────────────────────────────┘  │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │ 硬件驱动层：磁盘、网卡、中断控制器、虚拟化 KVM                  │  │
│  └──────────────────────────────────────────────────────────────┘  │
└────────────────────────────────────────────────────────────────────┘
                                │
                       [ 物理硬件 / 虚拟硬件 ]
```

### 为什么这套分层对沙箱至关重要？

用户态程序（无论是 Agent 自己，还是 Agent 跑起来的恶意二进制）受到 CPU 硬件的绝对约束：
- 它**不能**直接读写磁盘扇区；
- 它**不能**直接操作网卡发包；
- 它**不能**直接读写其他进程的物理内存（因为每个进程看到的是由 MMU 页表映射出来的独立虚拟地址空间）；
- 它**不能**修改时钟、中断表或加载内核模块。

用户态进程想要和外部世界产生**任何交互**——读一个字节的文件、开一个网络连接、创建一个子进程、申请更多内存——都**唯一且必须**向内核发起请求。这个唯一的窄门，就是 **系统调用（System Call，简称 Syscall）**。

> **沙箱的本质洞察**：既然用户态程序只能通过「系统调用」影响外部世界，那么只要在**内核里拦截、过滤、重定向或限制系统调用**（比如用 Namespaces 骗它看到假资源，用 Cgroups 限制它要的配额，用 Seccomp 拒绝危险调用），或者干脆**不让它接触宿主机内核**（比如给它套一层 MicroVM 或 gVisor），沙箱就成立了！

---

## 2.2 系统调用（Syscall）：穿透黑盒的 X 光机

### 一次系统调用发生了什么？

假设 Agent 执行了 Python 代码 `open("/etc/passwd").read()`，底层链路如下：

1. Python 解释器调用 C 标准库（`glibc` 或 `musl`）的 `open()` 包装函数；
2. C 标准库把系统调用号（x86_64 上 `openat` 是 `257`）放进寄存器 `rax`，把路径指针、标志位放进 `rdi`/`rsi`/`rdx`，然后执行 CPU 指令 `syscall`；
3. CPU 硬件切换到 Ring 0，跳转到 Linux 内核的系统调用入口；
4. 内核依次检查：
   - **Seccomp 过滤器**：允许这个进程调用 `openat` 吗？（第 10 章）
   - **Mount Namespace**：`/etc/passwd` 在这个进程的根文件系统里指向哪个真实 inode？（第 6、8 章）
   - **DAC 与 Capabilities**：当前进程的 UID/GID 有读权限吗？（第 4、9 章）
   - **LSM（AppArmor/SELinux/Landlock）**：强制访问策略放行吗？（第 10 章）
5. 全部通过后，内核读取文件，把结果拷回用户态缓冲区，返回文件描述符 `fd`（或返回负的错误码，如 `-EACCES`、`-EPERM`、`-ENOENT`）。

### Agent 沙箱领域最常见的核心系统调用分类

Linux 约有 350–450 个系统调用（因架构和内核版本略有差异），下面这些是沙箱工程师必须烂熟于心的：

| 类别 | 典型系统调用 | 与沙箱的关系 |
| :--- | :--- | :--- |
| **进程控制** | `clone`, `clone3`, `fork`, `vfork`, `execve`, `execveat`, `exit_group`, `wait4`, `kill` | 创建子进程、新建 Namespace（`clone` 带 `CLONE_NEW*`）、限制 Fork 炸弹、清理进程树 |
| **文件与目录** | `openat`, `read`, `write`, `close`, `statx`, `unlinkat`, `renameat2`, `symlinkat`, `chmod` | 文件读写访问控制、Landlock 策略拦截点、符号链接逃逸防范 |
| **文件系统挂载** | `mount`, `umount2`, `pivot_root`, `chroot` | 构建隔离根文件系统，同时也是极高危调用，沙箱内通常禁止 |
| **内存管理** | `brk`, `mmap`, `munmap`, `mprotect`, `userfaultfd` | 内存分配受 Cgroups 限制；`userfaultfd` 常被用于内核条件竞争漏洞利用，沙箱常禁用 |
| **网络通信** | `socket`, `connect`, `bind`, `listen`, `accept4`, `sendto`, `recvfrom` | 控制外联、拦截 Unix Domain Socket 与 Raw Socket |
| **命名空间与权限** | `unshare`, `setns`, `setuid`, `capset`, `prctl`, `seccomp` | 沙箱初始化核心 API；初始化完成后常通过 Seccomp 禁止再次调用 `unshare`/`bpf` 等 |
| **调试与内核特权** | `ptrace`, `process_vm_readv`, `bpf`, `io_uring_setup`, `kexec_load`, `init_module` | 极高危攻击面，几乎所有强安全沙箱默认禁用 |

### 实战工具：用 `strace` 看穿任何程序

当你在沙箱里跑一个程序突然莫名其妙报错（如 `Operation not permitted`），不要猜——直接用 `strace` 看它在哪一个系统调用上失败了：

```bash
# 追踪 ls /tmp 涉及的文件类系统调用
strace -e trace=file ls /tmp

# 追踪整个进程树（-f 跟踪子进程）的进程与网络调用，输出到文件
strace -f -e trace=process,network -o trace.log python3 -c "import urllib.request; urllib.request.urlopen('http://example.com')"

# 统计一个命令一共发起了哪些系统调用、耗时和失败次数（做 Seccomp 白名单时非常有用）
strace -f -c python3 -c "print('hello sandbox')"
```

看一个典型的输出片段：

```text
openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = -1 EACCES (Permission denied)
socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = -1 EPERM (Operation not permitted)
```

这里有个**极具实战价值的排障细节**：
- `EACCES (Permission denied)`：通常是普通文件权限（DAC）或 AppArmor/Landlock 拒绝；
- `EPERM (Operation not permitted)`：通常是缺少 Capability、或者被 **Seccomp**（配置了 `SCMP_ACT_ERRNO(EPERM)`）拦截。

> 注意：`strace` 本身依赖 `ptrace` 系统调用，因此在已经开启严格 Seccomp 或禁用 `CAP_SYS_PTRACE` 的沙箱内部通常无法运行 `strace`，需要从宿主机侧或调试模式追踪。

---

## 2.3 「一切皆文件」与虚拟文件系统（VFS）

Linux 有句著名的设计哲学：**Everything is a file（一切皆文件）**。

这并不是说所有东西都存在硬盘上，而是指 Linux 内核构建了一层统一的抽象接口——**虚拟文件系统（Virtual File System, VFS）**。无论是：
- 磁盘上的普通文本文件（ext4 / xfs / btrfs）
- 内存里的临时文件系统（`tmpfs`）
- 终端设备（`/dev/tty`, `/dev/pts/0`）与伪设备（`/dev/null`, `/dev/urandom`）
- 进程间通信的管道（Pipe）和网络套接字（Socket）
- 内核运行时状态的实时视图（`/proc`, `/sys`）

在内核眼中，它们都统一暴露为**文件描述符（File Descriptor, FD）**，支持相同的 `read()`、`write()`、`close()`、`poll()/epoll()` 接口。

```text
用户态:  read(fd, buf, n)   /   write(fd, buf, n)
                     │
                     ▼
内核态:        [ VFS 统一抽象层 ]
         ┌──────┬────┴─────┬─────────┬──────────┐
         ▼      ▼          ▼         ▼          ▼
       ext4  OverlayFS   tmpfs    procfs      sysfs
      (磁盘)  (容器分层)  (纯内存) (进程/内核) (设备/cgroup)
```

### 对沙箱设计的巨大意义

正因为「一切皆文件」，Linux 才能用**文件系统挂载与路径隔离**统一管控大量系统资源：
- 想让沙箱看不到真实磁盘？换一棵 VFS 挂载树（Mount Namespace + `pivot_root`）；
- 想让沙箱不能操作底层硬件设备？给它一个极简 `/dev`，只放 `null`、`zero`、`full`、`random`、`urandom`、`tty`、`pts`；
- 想限制沙箱的内存与 CPU？只需往 `/sys/fs/cgroup/.../memory.max` 这个「文件」里写入一个数字！

---

## 2.4 `/proc` 与 `/sys`：沙箱最容易忽略的「信息窗口」与「后门」

初学者常以为把 `/home` 和 `/etc` 藏起来就安全了，却忘了 Linux 把内核和进程的大量秘密都挂在了 `/proc`（procfs）和 `/sys`（sysfs）这两个**内存动态生成的伪文件系统**里。

### 1. `/proc`：进程与内核运行时的透视镜

每个正在运行的进程在 `/proc/<PID>/` 下都有自己的目录（`/proc/self` 永远指向当前进程自己）。先看最重要的几个文件：

| 路径 | 内容 | 沙箱视角为什么关键？ |
| :--- | :--- | :--- |
| `/proc/<pid>/cmdline` | 启动命令行参数 | 若未隔离 PID Namespace，Agent 可偷窥宿主机其他进程的启动参数（里面常带密钥！） |
| `/proc/<pid>/environ` | 进程的环境变量 | 只要进程仍在运行，同 UID 进程或工具可读取环境变量；这也是为何**不能把真实 API Key 放进沙箱环境变量** |
| `/proc/<pid>/fd/` | 该进程打开的所有文件描述符 | 排查 FD 泄漏！如果沙箱启动器忘了给宿主机目录 FD 设置 `O_CLOEXEC`，沙箱内可直接经 `/proc/self/fd/N` 访问宿主机文件 |
| `/proc/<pid>/root` | 指向该进程根目录的符号链接 | 逃逸与容器检查核心路径 |
| `/proc/<pid>/exe` | 指向可执行文件本身的符号链接 | 历史上著名的 `runc` 逃逸漏洞（CVE-2019-5736）就利用了 `/proc/self/exe` |
| `/proc/<pid>/status` | 进程 UID/GID、Capabilities 位图、Seccomp 模式、NoNewPrivs 状态 | **审计沙箱加固是否生效的第一首选文件！** |
| `/proc/<pid>/mountinfo` | 当前挂载表全貌 | 检查是否误挂宿主机敏感路径、根文件系统是否只读 |
| `/proc/<pid>/ns/` | 进程所属的全部 Namespace 句柄 | 确认进程是否真的进入了独立命名空间 |
| `/proc/<pid>/cgroup` | 进程所属的 cgroup 路径 | 确认进程是否受到 CPU/内存配额约束 |

除了进程目录，`/proc` 根目录下的几个路径对沙箱也极具敏感性：
- `/proc/sys/*`（对应 `sysctl` 内核参数）：如果以可写方式暴露给有权限的容器，可篡改核心内核行为（如 `kernel.core_pattern` 曾被用来实现容器逃逸！）；
- `/proc/kcore`：宿主机物理内存镜像；
- `/proc/kallsyms`、`/proc/kmsg`：内核符号地址与日志（辅助内核漏洞利用，泄露 KASLR 地址）；
- `/proc/sysrq-trigger`：写入字符可直接强制重启或崩溃宿主机。

> **生产沙箱最佳实践**：容器运行时（如 `runc`）默认会对 `/proc` 中的高危路径做 **Masked Paths**（用 `/dev/null` 或空只读目录覆盖挂载）和 **Readonly Paths**（将 `/proc/bus`、`/proc/fs`、`/proc/irq`、`/proc/sys`、`/proc/sysrq-trigger` 设为只读）。

### 2. `/sys`（sysfs）：硬件、内核子系统与 Cgroups 的总控台

- `/sys/fs/cgroup/`：控制资源配额的 Cgroups 挂载点（第 7 章重点剖析）；
- `/sys/kernel/security/`：LSM 安全模块（AppArmor 等）控制接口；
- `/sys/devices/`、`/sys/block/`：硬件设备与拓扑信息。

在沙箱里，`/sys` 通常应以**只读**方式挂载，或在最简轻量沙箱（如 `bwrap`）里直接不挂载，以减少宿主机信息泄露与硬件侧信道暴露面。

### 动手体验：一条命令看懂当前进程的安全画像

你可以在任意 Linux 终端或容器里执行以下命令，立刻看到自己进程的安全状态：

```bash
grep -E '^(Name|Pid|Uid|Gid|Cap|NoNewPrivs|Seccomp)' /proc/self/status
```

典型输出示例：

```text
Name:   grep
Pid:    4219
Uid:    1000    1000    1000    1000
Gid:    1000    1000    1000    1000
CapInh: 0000000000000000
CapPrm: 0000000000000000
CapEff: 0000000000000000
CapBnd: 000001ffffffffff
CapAmb: 0000000000000000
NoNewPrivs:     0
Seccomp:        0
Seccomp_filters:        0
```

现在你可能还看不懂 `CapEff` 的 16 进制掩码，以及 `NoNewPrivs: 0` 和 `Seccomp: 0` 代表什么——没关系！读完第二篇后，你扫一眼这十几行输出，就能像老中医把脉一样，瞬间判断一个 Agent 沙箱是否真正安全。

---

## 2.5 共享内核 vs 独立内核：一切沙箱路线的分水岭

理解了系统调用和内核态后，就能一针见血地看懂沙箱领域最根本的架构分水岭：

1. **共享宿主机内核（Container / Namespace / bwrap）**
   - 所有沙箱内的进程直接向**同一份宿主机 Linux 内核**发系统调用。
   - 优点：几乎零性能损耗、毫秒级启动、内存极省。
   - 致命弱点：Linux 内核代码量超过 3000 万行，几百个系统调用构成了庞大的**攻击面（Attack Surface）**。一旦攻击者利用内核漏洞实现提权（Kernel Exploit），整个内核态（Ring 0）失守，所有同机沙箱瞬间沦陷。
2. **拦截并重写内核实现（gVisor）**
   - 在用户态用内存安全语言（Go）重写一个 Linux 内核（Sentry），把沙箱进程的系统调用拦下来在用户态处理，仅向真实宿主机内核转发极少数受限调用。
   - 优点：攻击面大幅缩小，依然保持容器形态与较快启动。
3. **硬件虚拟化独立内核（MicroVM：Firecracker / Kata）**
   - 利用 CPU 的硬件虚拟化扩展（Intel VT-x / AMD-V / ARM EL2 + KVM），每个沙箱运行**完全独立的 Guest Linux 内核**，沙箱与宿主机之间隔着极简的 VMM（虚拟机监控器）与硬件边界。
   - 优点：即使 Guest 内核被彻底打穿，攻击者依然困在虚拟机内部，无法触及宿主机或其他租户。

记住这张「攻击面递减模型」，后面读到第 12、13 章时你会豁然开朗。

---

## 本章小结

- CPU 通过用户态（Ring 3/EL0）和内核态（Ring 0/EL1）的硬件特权级，强制所有用户程序必须通过 **系统调用（Syscall）** 与外界交互。
- `strace` 是排查沙箱权限拒绝和制作 Seccomp 策略的必备工具；区分 `EACCES` 与 `EPERM` 能快速定位拦截层级。
- VFS 让 Linux 实现了「一切皆文件」，而 `/proc` 和 `/sys` 是洞察内核与进程状态的窗口，也是沙箱必须严格屏蔽和设为只读的敏感区域。
- 「共享内核」还是「独立内核」，是区分轻量沙箱、容器与微虚拟机的根本分水岭。

## 自测思考题

1. 为什么用 Python 写一段死循环消耗内存不需要调用 `write`，但仍然会触发系统调用？它触发了哪类系统调用？
2. 如果一个 Agent 沙箱没有隔离 PID Namespace，但把宿主机 `/home` 目录屏蔽了，攻击者能否依然从 `/proc` 中窃取到宿主机上其他服务的密钥？怎么做到的？
3. 在你的 Linux 环境（或 Docker 容器）里运行 `grep -E '^(Cap|NoNewPrivs|Seccomp)' /proc/self/status`，观察当前环境是否启用了 Seccomp 和 `NoNewPrivs`。

---

上一章：[第 1 章：为什么 AI Agent 必须运行在沙箱中](01-why-agents-need-sandboxes.md) | 下一章：[第 3 章：进程生命周期、进程树、信号、管道与 PTY](03-processes-signals-and-pty.md)
