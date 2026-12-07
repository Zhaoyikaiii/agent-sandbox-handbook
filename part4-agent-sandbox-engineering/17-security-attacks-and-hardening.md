# 第 17 章：沙箱逃逸全景剖析与加固清单

## 本章学习目标

- 从防御与架构审计视角，系统掌握五大类沙箱逃逸与失守路径的底层根因
- 看懂 AI Agent 专属的端到端攻击链（从间接提示词注入到仓库投毒、跨会话驻留与凭据窃取）
- 掌握覆盖 L1（本地个人）到 L4（公网对抗多租户）的四级**可执行安全加固清单（Hardening Checklist）**

---

## 17.1 沙箱安全第一课：绝大多数事故不是「黑客 0-day」，而是配置漏洞

在真实世界的生产攻防复盘中，超过 **80% 的容器与沙箱逃逸事故** 并不需要复杂的 Linux 内核零日漏洞，而是源于开发者为了图省事或不懂底层原理留下的**配置缺口**。

我们可以将沙箱威胁归类为五大层面，逐一拆解根因与根治方案。

---

## 17.2 五大类沙箱逃逸与失效路径复盘（防御视角）

### 类型一：特权配置与挂载失误型逃逸（最高发！）

| 经典失效模式 | 底层原理（为什么会失守？） | 根治手段 |
| :--- | :--- | :--- |
| **`--privileged` 或 `CAP_SYS_ADMIN`** | 沙箱内拥有宿主机级挂载能力：可直接挂载宿主机块设备（如 `/dev/nvme0n1`）读写宿主机全盘；在旧 Cgroups v1 下甚至可通过挂载 cgroupfs 写入 `release_agent` 让宿主机内核直接以 root 执行恶意脚本！ | 坚决禁止 `--privileged`；一律 `--cap-drop=ALL` + 非 root 用户；宿主全面迁移至纯 Cgroups v2 |
| **挂载 `/var/run/docker.sock`（或 `containerd.sock`）** | 容器引擎套接字等价于宿主机 root 控制接口：沙箱内只需发一条 API 请求，就能创建一个把宿主机 `/` 挂载进去的新特权容器 | 严禁向不可信沙箱暴露宿主机容器运行时 Socket；若 Agent 真需要构建镜像，使用无特权构建工具（如 Buildah/Kaniko）或把 Docker 放进**独立 MicroVM 内部**运行！ |
| **可写的 `/proc/sys` 或宿主机敏感路径挂载** | 若 `/proc/sys/kernel/core_pattern` 对高权限容器可写，触发程序崩溃（Core Dump）时内核会以宿主机 root 管道执行指定命令 | 确保 Masked Paths 与 Readonly Paths 生效，永不挂载宿主机 `/proc/sys` 可写，并始终开启 `no-new-privileges` |
| **`CAP_SYS_PTRACE` + `--pid=host`** | 沙箱可见宿主机进程树且有权附加调试，可直接向宿主机进程写入指令并接管宿主机 | 永远启用独立 PID Namespace 并丢弃 `CAP_SYS_PTRACE` |
| **`CAP_DAC_READ_SEARCH`（Shocker 类）** | 可调用 `open_by_handle_at()` 绕过 Mount Namespace 路径树，直接按底层文件系统 inode 句柄遍历读取宿主机任意文件 | 丢弃全部 Capabilities 并在 Seccomp 中禁用 `open_by_handle_at` |
| **FD 泄漏与共享控制终端（`TIOCSTI`）** | 启动器未设 `O_CLOEXEC` 或未脱离宿主 TTY，导致沙箱经 `/proc/self/fd/N` 读写宿主文件或向宿主终端注入按键 | 强制 `close_range(3, ~0U, 0)`、`setsid()`（`bwrap --new-session`）、`dev.tty.legacy_tiocsti=0` |

### 类型二：容器运行时与宿主机文件交互漏洞

即便容器配置本身看似严格，**沙箱与宿主机交互的接缝处** 依然是历史漏洞高发区：
1. **运行时进程自身漏洞（`runc` 经典案例启示）**：
   - **CVE-2019-5736**：恶意容器在 `docker exec` 进入瞬间，通过覆写 `/proc/self/exe` 指向的宿主机 `runc` 二进制实现逃逸（现代 `runc` 通过 `memfd` 自拷贝为只读副本根治）；
   - **CVE-2024-21626（Leaky Vessels）**：`runc` 内部打开的宿主机 `/sys/fs/cgroup` 文件描述符在特定工作目录配置下意外泄漏进了容器子进程，导致容器通过 `/proc/self/fd/N` 访问宿主机文件系统！
   - **防御教训**：保持 `runc`/`crun`/`containerd`/Linux 内核持续安全更新，且绝不把共享内核容器当成单一防线（必须配合 UserNS 重映射或升级至 gVisor/MicroVM）。
2. **宿主机侧读取/解包沙箱产物漏洞**：
   - 当宿主机编排器把 Agent 修改后的工作区打包（`tar`）拉回，或者读取沙箱导出的结果文件时，恶意 Agent 可能在目录里预先放好指向 `/etc/passwd` 的符号链接，或在 `tar` 归档中构造 `../../.ssh/authorized_keys`（Zip Slip）。
   - **防御铁律**：宿主机永远不要在宿主机高权限上下文里盲目解包或 `open()` 不可信沙箱目录；使用 `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`、严格的 Tar 路径消毒，或把解包放在另一个受限非特权上下文中执行。

### 类型三：共享内核零日漏洞（Kernel LPE）

当攻击者无法靠配置漏洞逃逸，就会瞄准共享的宿主机 Linux 内核本身（例如历史上的 Dirty COW、Dirty Pipe、以及近年高发的 `io_uring`、`nf_tables`、`overlayfs`、`userfaultfd` 条件竞争漏洞）。
- **纵深防御手段**：
  1. **Seccomp 砍掉高危子系统**：封堵 `io_uring_*`、`unshare`/`clone(CLONE_NEWUSER)`、`bpf`、`userfaultfd`、`keyctl`、`perf_event_open`、`ptrace`；
  2. **多租户强制跨界隔离**：直接采用 **Firecracker / Kata MicroVM**（硬件 KVM 边界）或 **gVisor**（用户态 Go 内核）斩断对宿主机内核的直接系统调用接触！

### 类型四：资源耗尽 DoS 与硬件侧信道

- **隐蔽的资源盲区**：
  - 限制了 `memory.max` 但没设 `memory.swap.max=0` -> 刷爆宿主机 Swap；
  - 限制了 `io.max` 但没限 OverlayFS `upperdir` 容量和 **inode 数量** -> 创建百万个 0 字节空文件耗尽宿主机 inode 表，整台宿主机再也建不了任何新文件！
  - 限制了磁盘但没限 `/tmp`（`tmpfs`）大小 -> 瞬间吃光配额内存；
  - 限制了出网带宽但没限单机 `conntrack` 连接跟踪表 -> 疯狂建半连接打满宿主机 NAT 表。
- **硬件微架构侧信道（Spectre / Meltdown / SMT 超线程）**：
  - 在极高安全要求的多租户裸金属 MicroVM 宿主机上（如金融/公有云 FaaS），如果两个不同租户的 vCPU 跑在同一颗物理 CPU 核心的两个超线程（Hyper-Threading / SMT）上，理论上存在 L1/分支预测缓存侧信道风险；
  - 高密安全集群通常会**关闭 SMT（`nosmt`）** 或使用 Linux **Core Scheduling（`PR_SCHED_CORE`）** 确保同一物理核的两个超线程永远只调度同一个租户沙箱的线程！

### 类型五：AI Agent 专属端到端攻击链

哪怕底层沙箱 100% 坚不可摧（零内核逃逸），攻击者依然可以针对 **Agent 工作流本身** 发起致命打击：

```text
[外部恶意 PR / 网页 / 依赖包]
      │ (1) 间接提示词注入 或 恶意 postinstall / conftest.py
      ▼
[沙箱内 Agent 被劫持]
      ├──► 攻击路径 A (凭据窃取): 读取沙箱环境变量/文件密钥 -> 借白名单/DNS 外传
      ├──► 攻击路径 B (宿主反杀): 篡改挂载工作区里的 .git/hooks/pre-commit 或 Makefile
      │                           -> 开发者稍后在宿主机上手动 git commit / make 时中招！
      ├──► 攻击路径 C (跨会话投毒): 污染共享构建缓存 (pip/npm cache) 或复用容器镜像
      │                           -> 感染下一位使用该缓存的租户！
      └──► 攻击路径 D (输出投毒): 在 Agent 提交的合法 PR/报告中悄悄植入后门代码或钓鱼链接
```

看清楚路径 B 和路径 C：这就是为什么**第 11 章强调要只读保护 `.git/hooks`**、**第 16 章强调绝对无密钥沙箱**，以及**生产平台严禁把可写依赖缓存直接跨租户共享**！

---

## 17.3 L1–L4 分级安全加固清单（可直接对照打勾审计）

不同业务场景的安全投入应当与风险匹配。请根据你的系统定位，对照相应等级逐项验收：

| 级别 | 典型场景 | 核心目标 |
| :--- | :--- | :--- |
| **L1** | 本地个人电脑 Coding Agent（如开发者本机 CLI） | 防止幻觉误删、阻断访问 `~/.ssh`/`~/.aws`、防非授权出网 |
| **L2** | 企业内网 CI / 团队可信仓库自动化 Agent | 防失控资源耗尽、保护内网服务、防凭据泄露与构建污染 |
| **L3** | 多租户 SaaS Agent（面向外部企业/个人用户） | 严格防跨租户窥探、防宿主机逃逸、全链路零信任凭据隔离与审计 |
| **L4** | 高对抗公网任意代码 / 浏览器执行平台 | 假定沙箱内 100% 是专业黑客，硬件级隔离 + 侧信道治理 + 运行时入侵检测 |

### 完整加固核对清单

#### 1. 计算与内核隔离边界
- [ ] **L1+**：启用 OS 级轻量隔离（Linux `bwrap` + Landlock / macOS Seatbelt / Windows AppContainer），绝不裸跑无隔离 Shell。
- [ ] **L2+**：独立全套 Namespaces（`mnt`, `pid`, `net`, `ipc`, `uts`, `cgroup`），使用独立 PID 1（`tini`/`dumb-init`）。
- [ ] **L3+**：升级至强隔离边界——**Firecracker / Kata MicroVM**（首选）或 **gVisor (`runsc`)**；禁用宿主机共享内核直接执行多租户代码。
- [ ] **L4**：MicroVM 外层套 **Jailer**（独立 chroot + cgroup + seccomp + 非特权 UID）；宿主机启用 `nosmt` 或 Core Scheduling；严禁复用脏沙箱，任务结束即彻底销毁磁盘与内存状态。

#### 2. 身份、权限与系统调用
- [ ] **L1+**：禁止以 `UID 0` 运行 Agent 载荷；启用 `PR_SET_NO_NEW_PRIVS`（`no-new-privileges:true`）；清空环境变量（`--clearenv`）仅传入白名单变量。
- [ ] **L2+**：`--cap-drop=ALL` 清空全部 41 项 Capabilities（验证 `/proc/self/status` 中 `CapEff/CapPrm/CapBnd/CapAmb` 全为 `0000000000000000`）。
- [ ] **L2+**：挂载严格 Seccomp-BPF 策略，明确禁用 `io_uring_*`、`unshare`/`clone(CLONE_NEWUSER)`、`bpf`、`ptrace`、`userfaultfd`、`keyctl`、`mount`、`open_by_handle_at`、`TIOCSTI`。
- [ ] **L2+**：隔离终端会话（`setsid()`）并在 `execve` 前执行 `close_range(3, ~0U, 0)` 杜绝 FD 泄漏。
- [ ] **L3+**：开启 AppArmor / SELinux（含 MCS 多租户随机标签）或 UserNS 互不重叠 UID 区间。

#### 3. 文件系统与存储治理
- [ ] **L1+**：只读保护系统路径与工作区敏感文件（`.git/hooks`、`.git/config`、`.env`），绝不暴露 `~/.ssh`、`~/.aws`、`~/.kube`、`~/.gnupg`。
- [ ] **L2+**：启用只读根文件系统（`--read-only`）；所有可写挂载显式带 `nosuid,nodev`（数据/临时目录加 `noexec`）；`/tmp` 使用带容量和 inode 上限的 `tmpfs`。
- [ ] **L2+**：屏蔽 `/proc` 高危路径（Masked Paths）与只读挂载 `/proc/sys`、`/sys`。
- [ ] **L3+**：实施严格的**单沙箱磁盘空间与 inode 硬配额**（XFS `pquota` / 独立块设备镜像 / Thin Pool）；跨租户缓存严格只读，绝不共享可写缓存。
- [ ] **L3+**：宿主机侧读取/解包沙箱产物时防御符号链接穿越与 Tar Zip Slip。

#### 4. 资源防 DoS 与进程生命周期
- [ ] **L1+**：每条命令强制配置执行超时，超时后按整个进程组（`-PGID`）优雅转强杀；限制单次输出截断上限，清洗 ANSI 序列。
- [ ] **L2+**：强制 Cgroups v2 限额：`cpu.max`、`memory.max`、`memory.swap.max=0`、`memory.oom.group=1`、`pids.max`、`io.max`。
- [ ] **L3+**：支持 `cgroup.kill` 原子清场与沙箱总存活时长硬上限（Max TTL），防止僵尸沙箱永久驻留消耗计费资源。

#### 5. 网络出口与凭据零信任
- [ ] **L1+**：默认无外网（Air-gapped / `--network=none`）；需要访问网络时走明确白名单域名代理。
- [ ] **L2+**：IPv4 与 IPv6 双栈封禁 RFC1918 内网、回环地址、云元数据 `169.254.169.254`（云主机同时强制 IMDSv2 hop-limit=1）、禁用沙箱间二层互通（Bridge port isolation）与直连 UDP 53。
- [ ] **L3+**：**彻底实施无密钥沙箱（Secretless Sandbox）**——真实密钥不进沙箱，采用外部代理按域名/路径策略动态注入短效 Token，并对占位符外泄配置金丝雀告警。
- [ ] **L3+**：代理层防 DNS Rebinding（单次解析 + IP 绑定直连）、校验 TLS SNI 与重定向目标。

#### 6. 审计与运行时入侵检测
- [ ] **L2+**：全量记录沙箱内执行的命令、出口代理请求域名与状态码、资源超限/OOM 事件。
- [ ] **L4**：宿主机部署基于 **eBPF 的运行时安全探针（Tetragon / Falco）**，实时告警异常提权、非预期二进制执行、快照熵异常与逃逸探测特征，触发后自动冻结/熔断该租户并保留取证现场。

---

## 本章小结

- 绝大多数沙箱失守来自特权配置失误（`--privileged`、`docker.sock`、高危 Capabilities、宿主敏感挂载与 FD 泄漏），而非神秘的 0-day。
- AI Agent 安全不能只防「内核逃逸」，还必须防「凭据外泄」「篡改 `.git/hooks` 反杀宿主机」「跨会话缓存投毒」等应用工作流级攻击。
- 结合 L1–L4 分级核对清单定期做自动化回归测试（在 CI 里跑一组逃逸与越权探针用例！），才能保证沙箱边界不会在迭代中意外退化。

## 自测思考题

1. 为什么在本地使用 Coding Agent 时，即使你用了极其安全的 `bwrap` 把 `~/.ssh` 藏了起来，但如果允许 Agent 随意修改项目目录下的 `.git/hooks/`，开发者依然可能在之后丢掉整个电脑的控制权？
2. 如果你的团队正在开发一个面向外部开发者的云端 Code Interpreter，请你对照 L3 清单，列出最先必须落地的 5 项「一票否决级」安全底线。
3. 为什么「在 CI 流水线里跑一组模拟恶意 Agent 的安全自检用例（如尝试读 `/etc/shadow`、访问 `169.254.169.254`、Fork 炸弹、写满 `/tmp`、尝试 `unshare`）」比口头安全规范有效得多？

---

上一章：[第 16 章：网络出口管控、零信任代理与凭据隔离](16-network-egress-and-secret-isolation.md) | 下一章：[第 18 章：生产级 Agent Sandbox 平台架构与开源生态选型](18-production-architecture-and-ecosystem.md)
