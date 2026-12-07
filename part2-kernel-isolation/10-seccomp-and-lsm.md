# 第 10 章：系统调用过滤与强制访问控制：Seccomp-BPF、Landlock 与 LSM

## 本章学习目标

- 理解 Linux 内核纵深安全检查链条：**Seccomp-BPF（系统调用入口） -> DAC / Capabilities -> LSM（内核对象钩子）**
- 掌握 **Seccomp-BPF** 的工作原理、动作类型（含高级特性 `USER_NOTIF`）、高危系统调用黑名单以及其固有的指针参数局限性
- 掌握现代无特权自沙箱神器 **Landlock LSM**（无需 root 即可按路径与 TCP 端口限制 Agent）
- 理解 **AppArmor**（基于路径）与 **SELinux**（基于安全标签与 MCS 多租户隔离）的核心区别与应用场景

---

## 10.1 内核的三道安检门：Seccomp、DAC/Caps 与 LSM

当沙箱里的 Agent 发起一次系统调用（例如 `openat("/etc/shadow", O_RDONLY)` 或 `io_uring_setup(...)`），请求会在内核里依次穿过三道安检门，**任何一道亮红灯，调用立刻失败**：

```text
沙箱进程发起 syscall (如 openat / socket / io_uring_setup / clone)
       │
       ▼
┌──────────────────────────────────────────────────────────────────┐
│ 第一道门：Seccomp-BPF (系统调用入口过滤)                           │
│  只看「架构 + 系统调用号 + 6 个寄存器整数参数」                       │
│  可一键砍掉 300+ 个不需要的内核入口，极大缩小内核漏洞攻击面！         │
└───────────────────────────────┬──────────────────────────────────┘
                                │ 放行 (SECCOMP_RET_ALLOW)
                                ▼
┌──────────────────────────────────────────────────────────────────┐
│ 第二道门：传统 DAC 权限 + Capabilities 检查                        │
│  检查进程 UID/GID、文件 rwx 权限位、以及 CapEff 位图                │
└───────────────────────────────┬──────────────────────────────────┘
                                │ 通过
                                ▼
┌──────────────────────────────────────────────────────────────────┐
│ 第三道门：LSM 强制访问控制 (Landlock / AppArmor / SELinux)         │
│  在内核已经把路径解析为真实 inode / socket 对象之后做策略裁决！      │
│  不怕符号链接和 TOCTOU，真正做到「按路径、按端口、按标签」强约束！    │
└───────────────────────────────┬──────────────────────────────────┘
                                │ 放行
                                ▼
                       执行真实内核操作
```

看懂这张图，你就瞬间明白为什么 **Seccomp 和 LSM（Landlock/AppArmor/SELinux）不是谁替代谁，而是天作之合的互补关系**！

---

## 10.2 Seccomp-BPF：大幅削减内核攻击面的利刃

**Seccomp（Secure Computing Mode）** 最初只允许进程调用 4 个系统调用（`read`、`write`、`exit`、`sigreturn`，称为 `SECCOMP_MODE_STRICT`），对于需要跑 Bash/Python/Node 的 Agent 来说太严苛了。现代沙箱使用的是 **`SECCOMP_MODE_FILTER`（即 Seccomp-BPF）**。

### 工作原理
进程（或沙箱启动器）在 `PR_SET_NO_NEW_PRIVS` 开启后，通过 `seccomp(SECCOMP_SET_MODE_FILTER, ...)` 向内核挂载一段极简的 **cBPF（经典伯克利包过滤器）字节码程序**。此后该进程及其所有子孙进程每次发起系统调用前，内核都会把如下结构体喂给 BPF 程序：

```c
struct seccomp_data {
    int   nr;                   // 系统调用号 (例如 x86_64 上 openat = 257)
    __u32 arch;                 // CPU 架构 (AUDIT_ARCH_X86_64 / AUDIT_ARCH_AARCH64，必须校验防 32 位 compat 绕过！)
    __u64 instruction_pointer;  // 发起调用的指令地址
    __u64 args[6];              // 6 个系统调用寄存器参数 (纯 64 位整数)
};
```

> **经典绕过坑：忘记校验 `arch`！** 在 x86_64 Linux 上，攻击者可能使用 32 位兼容模式（`int 0x80`）发起系统调用——32 位和 64 位的系统调用号表完全不同（比如 64 位的 `read=0` 对应 32 位的不同调用）！因此任何手写 Seccomp BPF 规则的**第一条指令永远必须是校验 `arch`**。

### Seccomp 的核心返回动作

| 动作 | 行为 | Agent 沙箱中的使用场景 |
| :--- | :--- | :--- |
| `SECCOMP_RET_ALLOW` | 放行系统调用 | 白名单内常规调用 |
| `SECCOMP_RET_ERRNO` | 拦截并返回指定错误码（常用 `EPERM` 或 `ENOSYS`） | **最推荐用于兼容性！** 很多库（如 glibc/Go/Node）探测高级 syscall（如 `clone3`、`io_uring`）失败时，收到 `ENOSYS` 会自动优雅降级，而不直接崩溃！ |
| `SECCOMP_RET_KILL_PROCESS` | 立刻杀死整个进程组（全部线程），触发 `SIGSYS` | 用于绝对不允许出现的恶意高危调用（如 `kexec_load`、`init_module`） |
| `SECCOMP_RET_LOG` | 放行但记录到内核审计日志（`dmesg`/`auditd`） | 灰度测试新规则集、排查未知程序需要哪些 syscall |
| `SECCOMP_RET_USER_NOTIF` | **暂停该系统调用并通知宿主机上的「用户态监护进程（Supervisor）」裁决甚至代为执行！** | 现代沙箱黑科技！可用于细粒度拦截 `connect()`/`openat()`，或由可信代理代办敏感操作（如 `mount` 或虚拟网络代理） |

### Seccomp 的根本局限性：不能过滤文件路径字符串！
初学者常问：「我能不能用 Seccomp 禁止进程打开 `/etc/shadow`？」
**绝对不行！** 因为 `openat(dirfd, pathname_ptr, flags)` 传入的 `args[1]` 只是一个指向用户态内存的**指针地址**，BPF 程序既不允许解引用用户态内存，而且就算允许，沙箱里的另一个线程也能在 BPF 检查完路径到内核真正 `copy_from_user` 的几纳秒间隙把内存字符串改成 `/etc/shadow`（TOCTOU 竞态）。
**所以：Seccomp 负责「裁剪系统调用面」，文件路径控制必须交给 Mount Namespace 或 Landlock/LSM！**

### AI Agent 沙箱必须重点封堵的高危系统调用清单

现代 Linux 有 ~400 个系统调用，Docker 默认 Seccomp Profile 采用**白名单（Default Deny）** 策略，已经封掉了约 44+ 个危险调用。但在运行高度不可信 AI Agent 代码时，还应**特别确认以下高危调用被封堵**：

- **`io_uring_setup` / `io_uring_enter` / `io_uring_register`**：近几年 Linux 内核漏洞的「头号重灾区」（Google 安全报告显示它贡献了大量内核提权漏洞），且绝大多数 Agent 任务完全不需要 `io_uring`！**强烈建议默认禁用（返回 `ENOSYS` 或 `EPERM`）**。
- **`unshare` / `setns` / `clone`（含 `CLONE_NEWUSER` 等标志）/ `clone3`**：防止沙箱内部再次嵌套创建 User Namespace 来解锁原本被封印的内核攻击面。
- **`bpf` / `perf_event_open` / `userfaultfd`**：内核漏洞利用三件套（`userfaultfd` 常用于精准卡时间窗制造内核 UAF 条件竞争）。
- **`ptrace` / `process_vm_readv` / `process_vm_writev`**：防止跨进程内存注入与偷窥。
- **`keyctl` / `add_key` / `request_key`**：内核密钥环操作（历史内核漏洞多发区，且普通 Agent 用不到）。
- **`mount` / `umount2` / `pivot_root` / `chroot` / `open_by_handle_at`**：文件系统逃逸核心原语。
- **`init_module` / `finit_module` / `kexec_load` / `reboot` / `swapon` / `acct`**：宿主机全局控制类调用。
- **`ioctl` 特定高危命令（如 `TIOCSTI`）**：防止终端按键注入。

检查进程是否已启用 Seccomp：
```bash
grep -E '^Seccomp' /proc/self/status
# Seccomp:        2   (0=禁用, 1=Strict模式, 2=BPF Filter模式)
# Seccomp_filters: 1  (已叠加的过滤规则层数)
```

---

## 10.3 Landlock LSM：为现代本地 AI Agent 量身定制的无特权沙箱

传统 LSM（AppArmor / SELinux）有一个让普通开发者非常头疼的问题：**它们需要宿主机 root 权限由系统管理员统一加载全局策略**。如果我只是开发一个跑在用户自己 Linux 电脑上的本地 Coding Agent CLI，总不能要求每个用户用 `sudo` 装一套 SELinux 策略吧？

**Landlock（Linux 5.13 合入主线，持续演进至 ABI v6+）** 彻底改变了游戏规则！

### Landlock 的四大革命性特点
1. **完全无特权（Unprivileged）**：普通用户在 `PR_SET_NO_NEW_PRIVS` 之后，可以直接用三个系统调用（`landlock_create_ruleset` -> `landlock_add_rule` -> `landlock_restrict_self`）给自己和未来所有子进程戴上牢笼，**不需要 root，甚至不需要 User Namespace！**
2. **内核级真实对象校验（无 TOCTOU / 符号链接绕过）**：Landlock 规则绑定在已经打开的目录 FD（真实 inode/挂载树节点）上，哪怕恶意代码建 100 层符号链接指向 `~/.ssh/id_rsa`，内核在解析完真实目标后一样直接 `EACCES` 拦截！
3. **支持文件系统 + 网络端口 + 抽象 Socket 隔离**：
   - ABI v1–v3（Linux 5.13–6.2）：精确控制任意目录树的读、写、执行、创建、删除、截断（`TRUNCATE`）权限；
   - ABI v4（Linux 6.7+）：支持限制 TCP `bind` 与 `connect` 端口（可直接禁掉所有出网 TCP，或只允许连接本地代理端口！）；
   - ABI v6（Linux 6.12+）：支持 `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` 与 `LANDLOCK_SCOPE_SIGNAL`，连第 5 章提到的「抽象 UDS 跨沙箱连接」也能一键隔绝！
4. **只收不放（Composable）**：已套上 Landlock 的进程只能继续叠加更严的规则，永远无法放宽父进程施加的限制。

### 典型落地场景（如 Codex CLI / 本地 Coding Agent）
想象一下一个本地 Coding Agent 启动任意用户命令时的流程：
1. 允许以**只读+执行**方式访问 `/usr`、`/bin`、`/lib`、`/etc`（保证系统工具链能跑）；
2. 允许以**读写**方式访问当前项目目录 `/home/yk/my-project` 和 `/tmp`；
3. **拒绝访问其他一切目录**（自动保护 `~/.ssh`、`~/.aws`、`~/.gnupg`、`~/.kube`、浏览器目录、其他项目！）；
4. 叠加禁止出网 TCP（或仅放行本地受控代理端口）与禁止连接外部抽象 UDS；
5. `execve("/bin/bash", ...)`！

全程**不到 1 毫秒启动开销，零宿主机挂载修改，无需 Docker 守护进程，也无需 `sudo`**！而且如果宿主机恰好把 User Namespace 禁用了（很多严格加固的企业 Linux 机器会禁 `unprivileged_userns`），Landlock + Seccomp 依然能够稳稳工作！

---

## 10.4 AppArmor 与 SELinux：容器集群层的强制访问控制

在服务器和云端容器运行时（Docker / containerd / Kubernetes）中，你一定会频繁遇到这两个老牌 LSM：

| 维度 | AppArmor | SELinux |
| :--- | :--- | :--- |
| **默认发行版** | Ubuntu、Debian、SUSE | RHEL、CentOS/Rocky、Fedora、Android |
| **核心授权模型** | **基于文件路径（Path-based）** | **基于安全标签（Label-based，存储在文件扩展属性 `xattr` 上）** |
| **上手与维护难度** | 规则像配置文件，可读性强、上手快 | 概念较复杂（Type Enforcement / Role / MCS），但严谨度极高 |
| **多租户容器隔离强项** | Docker 自动生成 `docker-default` profile，阻止写 `/proc/sysrq-trigger`、禁止容器内部分挂载操作 | **sVirt / MCS（Multi-Category Security）**：自动为每个容器分配独一无二的随机双类别标签（如 `s0:c102,c789`），哪怕两个容器以同一 UID 共享宿主机或某文件意外可见，只要标签不匹配，内核一律拒绝跨容器读写！ |
| **查看状态命令** | `sudo aa-status` / `cat /proc/self/attr/current` | `sestatus` / `id -Z` / `ls -Z` |

### 在容器中查看 SELinux / AppArmor 约束状态
```bash
# 查看当前进程的安全上下文/Profile
cat /proc/self/attr/current
# Ubuntu/Docker 下常见输出：docker-default (enforce)
# Fedora/RHEL 容器下常见输出：system_u:system_r:container_t:s0:c123,c456
```

> **生产红线**：切勿在遇到权限报错时随手加上 `--security-opt apparmor=unconfined` 或 `setenforce 0`（关闭 SELinux）或 `--security-opt seccomp=unconfined`！这相当于为了图省事把房子所有的防盗门全拆了。正确的排障方法是查看 `dmesg` / `audit.log` 找到被拒的精确对象，按最小权限修正挂载或配置。

---

## 本章小结

- 内核对系统调用依次施加 **Seccomp-BPF -> DAC/Caps -> LSM** 三重纵深拦截。
- Seccomp-BPF 擅长大幅削减内核系统调用攻击面（尤其是 `io_uring`、嵌套 `userns`、`bpf`、`ptrace`、`userfaultfd`），但不能安全过滤路径字符串，必须校验 CPU 架构。
- Landlock 让无特权进程可以毫秒级按目录树与 TCP 端口自我沙箱化，是现代本地 AI Agent 沙箱的关键技术。
- AppArmor 与 SELinux 在宿主机与容器集群层提供强大的系统级强制访问控制（特别是 SELinux MCS 对多租户隔离的加持）。

## 自测思考题

1. 为什么不能仅靠 Seccomp-BPF 来阻止进程打开 `/etc/shadow`？应该使用哪两种 Linux 机制来解决文件路径访问控制？
2. 为什么在很多生产 Agent 沙箱里，拦截 `io_uring_setup` 或 `clone3` 时更推荐返回 `ENOSYS` 而不是直接 `KILL_PROCESS`？
3. 对比 Landlock 与 AppArmor：如果你正在用 Go 或 Rust 开发一个分发给千千万万开发者的本地 Coding Agent CLI，为什么 Landlock 更适合内置在程序里？

---

上一章：[第 9 章：Linux Capabilities、`PR_SET_NO_NEW_PRIVS` 与最小权限原则](09-capabilities-and-no-new-privs.md) | 下一章：[第 11 章：动手拆解：从零拼装一个 Linux 沙箱](../part3-sandbox-runtimes/11-diy-linux-sandbox-from-scratch.md)
