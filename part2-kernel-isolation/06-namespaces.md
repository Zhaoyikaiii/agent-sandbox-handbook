# 第 6 章：Linux Namespaces 全解

## 本章学习目标

- 理解 Linux Namespaces 的核心思想：**隔离进程看到的全局资源视图（「你能看到什么」）**
- 掌握全部 8 种 Linux Namespaces 的作用、细节与 Agent 沙箱配置要点
- 理解操控 Namespace 的三大系统调用（`clone`、`unshare`、`setns`）与 `/proc/<pid>/ns/*`
- 彻底吃透 **User Namespace**（UID/GID 映射、无特权沙箱原理，以及它带来的内核攻击面权衡）

---

## 6.1 什么是 Namespace？（把一台机器「幻化」成无数台）

在没有 Namespace 的传统 Linux 里，所有进程共享同一份全局视图：同一棵进程树、同一套挂载目录、同一张网卡和端口表、同一个主机名。

**Namespace（命名空间）** 是 Linux 内核提供的一种**视图虚拟化机制**：它把原本全局唯一的系统资源包装进一个个独立槽位中。同一个 Namespace 里的进程彼此可见、共享该资源视图；不同 Namespace 里的进程则对彼此一无所知，仿佛各自独占一台独立的 Linux 机器。

一句话区分第二篇的三大核心原语：
- **Namespaces**：管「**你能看到什么**」（视图隔离）
- **Cgroups**：管「**你能用掉多少**」（资源配额）
- **Capabilities / Seccomp / LSM**：管「**你能做什么操作**」（权限与系统调用约束）

---

## 6.2 Linux 全部 8 大 Namespaces 全景图

截至现代 Linux 内核（5.6+），共有 **8 种** Namespace：

| 命名空间 | Flag (`clone`) | 隔离的资源 | 在 AI Agent 沙箱中的核心作用 |
| :--- | :--- | :--- | :--- |
| **Mount (`mnt`)** | `CLONE_NEWNS` | 文件系统挂载点视图 | **必开**。隐藏宿主机目录，只暴露最小 Rootfs 与工作区 |
| **PID (`pid`)** | `CLONE_NEWPID` | 进程号空间（树） | **必开**。沙箱内 PID 从 1 开始，看不到宿主机进程；杀 PID 1 可连锅端 |
| **Network (`net`)** | `CLONE_NEWNET` | 网卡、IP、路由、端口、iptables、抽象 UDS | **必开**。实现完全断网或独立受控虚拟网络，同时隔绝抽象 UDS |
| **User (`user`)** | `CLONE_NEWUSER` | UID/GID 映射与命名空间内 Capabilities | **Rootless 沙箱基石**。普通用户也能安全建沙箱；防止沙箱内 UID 0 对应宿主机 root |
| **IPC (`ipc`)** | `CLONE_NEWIPC` | System V IPC 与 POSIX 消息队列、共享内存 | **必开**。防止沙箱通过共享内存段或信号量偷窥/干扰宿主机进程 |
| **UTS (`uts`)** | `CLONE_NEWUTS` | 主机名（hostname）与域名（domainname） | 推荐开启。避免泄露宿主机内部主机名（如 `prod-k8s-worker-09`） |
| **Cgroup (`cgroup`)** | `CLONE_NEWCGROUP` | `/proc/self/cgroup` 与 cgroup 根目录视图 | 推荐开启。防止沙箱看到宿主机完整 cgroup 层级路径与同机容器信息 |
| **Time (`time`)** | `CLONE_NEWTIME` | `CLOCK_MONOTONIC` 与 `CLOCK_BOOTTIME` 偏移 | 可选。在需要时间快照恢复（CRIU/Checkpoint）或隐藏宿主机开机时长时极有用 |

查看当前进程所属的所有 Namespace（每个符号链接里的数字就是该 Namespace 的唯一内核 inode 编号）：
```bash
ls -la /proc/self/ns/
```
典型输出：
```text
lrwxrwxrwx 1 yk yk 0 cgroup -> 'cgroup:[4026531835]'
lrwxrwxrwx 1 yk yk 0 ipc    -> 'ipc:[4026531839]'
lrwxrwxrwx 1 yk yk 0 mnt    -> 'mnt:[4026531841]'
lrwxrwxrwx 1 yk yk 0 net    -> 'net:[4026531840]'
lrwxrwxrwx 1 yk yk 0 pid    -> 'pid:[4026531836]'
lrwxrwxrwx 1 yk yk 0 time   -> 'time:[4026531834]'
lrwxrwxrwx 1 yk yk 0 user   -> 'user:[4026531837]'
lrwxrwxrwx 1 yk yk 0 uts    -> 'uts:[4026531838]'
```
两个进程只要某种 namespace 的 `[inode]` 号相同，就处于同一个该类命名空间。

---

## 6.3 操控 Namespace 的三大系统调用

1. **`clone()` / `clone3()`**：创建新子进程的同时，通过传入 `CLONE_NEWPID | CLONE_NEWNS | ...` 直接让子进程诞生在全新的 Namespace 里。
2. **`unshare()`**：让**当前进程自己**脱离旧 Namespace，进入新创建的 Namespace（命令行工具 `unshare` 就是直接封装它）。
3. **`setns()`**：传入一个指向 `/proc/<pid>/ns/<type>` 的文件描述符，让当前进程**钻进一个已经存在的 Namespace**（`docker exec` 和 `nsenter` 进入正在运行的沙箱就是用它实现的！）。

### 两个极易踩坑的 Namespace 行为细节

#### 坑 1：PID Namespace 的「延迟生效」与 `/proc` 重新挂载
- 当进程调用 `unshare(CLONE_NEWPID)` 时，**当前进程自己的 PID 不会变**（否则进程运行到一半 PID 突然改了会让 `libc` 缓存崩掉），只有它之后 **`fork()` 出来的第一个子进程** 才会成为新 PID Namespace 里的 **PID 1**！
- 此外，仅仅进入新的 PID Namespace，你运行 `ps aux` 依然会看到宿主机所有进程！为什么？因为 `ps` 读的是 `/proc` 目录，而你还没在新的 Mount Namespace 里重新挂载一份属于新 PID Namespace 的 `procfs`（`mount -t proc proc /proc`）！

演示对比：
```bash
# 错误示范：没加 --mount-proc，ps 依然看到旧 /proc
unshare --user --map-root-user --pid --fork ps aux | head

# 正确示范：--mount-proc 重新挂载 /proc，立刻只剩 PID 1 和 ps 自己
unshare --user --map-root-user --pid --fork --mount-proc ps aux
```

#### 坑 2：PID Namespace 是一棵嵌套树
沙箱里的 PID 1，在宿主机上依然有一个真实的宿主机 PID（比如 `PID 28419`）。
- 沙箱内进程看不到宿主机进程，也不能向宿主机进程发信号；
- **但宿主机可以看到沙箱内的所有进程**，并且可以通过 `/proc/28419/status` 里的 `NSpid: 28419 1` 同时看到它的宿主机 PID 与沙箱内 PID。

---

## 6.4 User Namespace 深度剖析：Rootless 沙箱的魔法与隐患

**User Namespace（`CLONE_NEWUSER`）** 是 8 种命名空间里最精妙、也最容易让人困惑的一个。

### 为什么它如此神奇？
在没有 User Namespace 之前，调用 `unshare(CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID)` 和执行 `mount` 全都需要宿主机 `CAP_SYS_ADMIN`（即宿主机 root）。

User Namespace 打破了这一限制：
1. 宿主机上的**普通无特权用户（例如 `uid=1000`）** 可以不借助 `sudo`，直接创建一个新的 User Namespace；
2. 在新 User Namespace 内部，这个进程自动获得**命名空间局部的全套 Capabilities**（注意：这些 Capabilities **只对自己拥有的新 Namespace 生效，对宿主机资源零权限！**）；
3. 有了这层局部特权，它就可以接着创建自己的 Mount / PID / Net / UTS / IPC Namespace，挂载隔离根目录，完成完整的沙箱构建！

### UID / GID 映射机制（`uid_map` 与 `gid_map`）

User Namespace 通过 `/proc/<pid>/uid_map` 和 `/proc/<pid>/gid_map` 建立「沙箱内 UID」与「宿主机真实 UID」之间的翻译表：

```text
┌──────────────────────────────┐        ┌──────────────────────────────┐
│  沙箱内部 (User Namespace)    │        │  宿主机 (Init User NS)        │
│                              │        │                              │
│  UID 0 (看起来像 root!)       │ ──映射─►│  UID 100000 (毫无特权的普通ID) │
│  UID 1 .. 65535              │ ──映射─►│  UID 100001 .. 165535        │
└──────────────────────────────┘        └──────────────────────────────┘
```

`uid_map` 每行格式为：`<沙箱内起始UID> <宿主机起始UID> <连续映射数量>`。
- 普通无特权进程在没有外部辅助（如 `newuidmap` + `/etc/subuid`）时，**只能映射一条记录**：把沙箱里的某个 UID（如 `0` 或 `1000`）映射到自己在宿主机上的真实 UID（`1000`），且写 `gid_map` 前必须先向 `/proc/<pid>/setgroups` 写入 `deny`（防止通过丢弃负面限制组绕过组拒绝 ACL——经典的 CVE-2014-8989 修复机制）。
- 当配合系统的 `/etc/subuid`、`/etc/subgid` 和 `newuidmap` 时，就能为每个沙箱分配独立的 65536 个非重叠宿主机 UID（如沙箱 A 用 `100000-165535`，沙箱 B 用 `200000-265535`），即使沙箱内程序以 `UID 0` 逃逸出来，落在宿主机上也只是一个毫无权限的普通非特权 UID，连宿主机任何文件都改不了！

### 双刃剑：User Namespace 与内核攻击面

User Namespace 既是最强的纵深防线之一，也是 Linux 内核安全史上最具争议的特性：
- **好处**：沙箱内完全不接触宿主机真实 UID 0，且允许本地 Coding Agent（如 Bubblewrap）无需 root 权限即可沙箱化。
- **风险**：进入新 User Namespace 后，进程获得了局部 `CAP_SYS_ADMIN` / `CAP_NET_ADMIN`，这意味着它能够触发原本只有 root 才能触及的大量复杂内核代码路径（如 `nftables`、`overlayfs`、`io_uring`、各种文件系统挂载解析器）。过去几年里，大量 Linux 内核本地提权（LPE）漏洞都需要先开一个 User Namespace 才能利用！
- **现代 Linux 的应对与沙箱最佳实践**：
  1. 像 Ubuntu 24.04 引入了 `kernel.apparmor_restrict_unprivileged_userns=1`，仅允许受信任的沙箱启动器（如 `bwrap`、Chrome、Podman 的 AppArmor profile）创建 User Namespace；
  2. **极其重要的沙箱加固原则**：沙箱启动器自己利用 User Namespace 建好隔离环境后，在执行 Agent 代码之前，**必须通过 Seccomp 禁止沙箱内部再次调用 `unshare`、`clone(CLONE_NEWUSER)`、`clone3`**！绝不能允许沙箱内的不可信代码嵌套创建新的 User Namespace 来扩充内核攻击面！

---

## 6.5 为什么仅有 Namespaces 还远远不够？

如果只给 Agent 套上全套 8 个 Namespaces，安全了吗？**绝对没有！** 原因很直观：
1. **挡不住资源耗尽**：进程依然可以跑死循环吃光宿主机 100% CPU、申请 64GB 内存把宿主机 OOM 干翻、疯狂 Fork 吃光全局进程数——所以必须配合 **Cgroups v2（第 7 章）**。
2. **挡不住未隔离的全局内核资源**：如内核模块、硬件设备、部分 `/proc/sys`、系统时钟、以及直接系统调用漏洞——所以必须配合 **只读 Rootfs（第 8 章）**、**Capabilities 裁剪（第 9 章）** 与 **Seccomp/LSM（第 10 章）**。

---

## 本章小结

- Namespaces 隔离进程「看到的系统视图」，AI Agent 沙箱通常至少需要组合开启 `mnt`、`pid`、`net`、`ipc`、`uts`、`cgroup`（以及视架构选择的 `user`）。
- 启用 PID Namespace 后必须 `fork` 子进程并重新挂载 `/proc`，否则 `ps` 仍会看到宿主机进程。
- User Namespace 让无特权沙箱和 UID 重映射成为可能，但沙箱初始化完成后应通过 Seccomp 禁止内部再次嵌套创建 User Namespace，压缩内核漏洞攻击面。

## 自测思考题

1. 执行 `unshare --user --map-root-user --net ip addr` 会看到什么网卡？为什么它处于 `DOWN` 状态且没有外网 IP？
2. 为什么在沙箱内部执行 `id` 显示 `uid=0(root)`，有时却依然无法修改宿主机 bind mount 进来的 `/etc/hosts`？
3. 为什么说「沙箱启动器可以用 User Namespace，但应该用 Seccomp 禁止沙箱里的 Agent 自己再调用 `unshare(CLONE_NEWUSER)`」？

---

上一章：[第 5 章：Linux 网络基础：Socket、虚拟网卡、Bridge 与防火墙](../part1-foundations/05-linux-networking-basics.md) | 下一章：[第 7 章：Cgroups v2 资源限制与防 DoS](07-cgroups-v2.md)
