# 第 11 章：动手拆解：用 100 行代码与原生 Linux 工具拼装一个沙箱

## 本章学习目标

- 将第二篇学到的全部内核原语串联起来，掌握沙箱初始化的**严格执行顺序**（顺序错一步就会失败或留洞！）
- 熟练使用工业界最流行的两款轻量原生 Linux 沙箱工具：**Bubblewrap (`bwrap`)** 与 **`nsjail`**
- 读懂一段 ~100 行核心沙箱启动器的系统调用全链路逻辑，彻底祛魅「沙箱黑盒」

---

## 11.1 组装沙箱的黄金 10 步（为什么顺序绝不能乱？）

现在你已经掌握了全部乐高积木：Namespaces、Cgroups v2、`pivot_root`、OverlayFS、Capabilities、`PR_SET_NO_NEW_PRIVS`、Seccomp-BPF、Landlock、进程组与 FD 清理。

但把它们拼在一起时，**先后顺序极其关键**！比如你不能先降权再去做 `pivot_root`，也不能先装禁止 `mount` 的 Seccomp 过滤器再去挂 `/proc`。

一个教科书级的 Linux 沙箱启动器，其标准执行时序如下：

```text
[父进程: Agent Runner]
  1. 创建独立 Cgroups v2 目录，写入 cpu.max / memory.max / pids.max / memory.swap.max=0
  2. 通过 pipe / socketpair 建立父子同步通道，准备只读镜像或 OverlayFS merged 目录
  3. clone(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWCGROUP)
  4. 父进程将子进程写入 cgroup.procs，并写入子进程的 /proc/<child>/uid_map & gid_map，发信号通知子进程继续
         │
         ▼
[子进程: 沙箱 PID 1 引导期 (此时仅在沙箱 UserNS 内有局部特权)]
  5. 隔离终端会话与环境：setsid() 脱离宿主机 TTY 防 TIOCSTI；清理敏感环境变量 (clearenv)
  6. 重构文件系统视图：
       - mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)  # 防止挂载传播污染宿主机！
       - 挂载精简 /dev (null/zero/urandom/pts)、新 /proc、受限 /tmp (tmpfs size=64m)
       - 只读 bind mount 依赖路径，读写 bind mount /workspace (nosuid,nodev)
       - pivot_root(".", ".") + umount2(".", MNT_DETACH)    # 彻底卸载宿主机根！
  7. 关闭全部多余文件描述符：close_range(3, ~0U, 0)          # 杜绝 FD 泄漏！
  8. 降权与锁定棘轮：
       - 切到目标非特权 UID/GID (setgroups + setresgid + setresuid)
       - 清空 CapBnd / CapEff / CapPrm / CapInh / CapAmb
       - prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)             # 永久禁用 SUID 与提权！
  9. 施加 LSM 与系统调用过滤（必须在 execve 前最后一步！）：
       - 加载 Landlock 目录/端口白名单规则 (landlock_restrict_self)
       - 加载 Seccomp-BPF 规则 (禁用 io_uring / unshare / bpf / ptrace / mount 等)
 10. execve("/bin/bash", ...) ──► 正式运行不可信 Agent 代码！
```

请细细品一下第 5 步到第 10 步的依赖关系：
- 第 6 步必须早于第 8 步，因为 `mount` 和 `pivot_root` 需要 UserNS 内的局部 `CAP_SYS_ADMIN`；
- 第 8 步的 `PR_SET_NO_NEW_PRIVS` 必须早于第 9 步，因为内核要求先锁死提权才允许装 Landlock/Seccomp；
- 第 9 步必须紧贴 `execve` 之前（且 Seccomp 规则中必须放行 `execve` 本身，或使用 `SECCOMP_FILTER_FLAG_TSYNC`），否则启动器自己接下来的系统调用都会被自己拦截！

---

## 11.2 工具一：用原生 `unshare` 命令行体验裸隔离

Linux `util-linux` 自带的 `unshare` 非常适合学习与验证原语（无需安装任何第三方软件）：

```bash
unshare \
  --user --map-root-user \
  --pid --fork --mount-proc \
  --net --ipc --uts --cgroup \
  -- bash -c '
    hostname agent-sandbox
    echo "=== Hostname: $(hostname) ==="
    echo "=== PIDs ===" && ps aux
    echo "=== Network ===" && ip addr
  '
```
你会立刻看到：
- `ps aux` 里只有 PID 1 和 `ps` 自己；
- `ip addr` 里只有一块 `DOWN` 状态的 `lo`，彻底断网；
- `hostname` 改成了 `agent-sandbox`，完全不影响宿主机。

**为什么生产环境不直接拿 `unshare` 当完整沙箱？**
因为 `unshare` 不会帮你做 `pivot_root`、不会自动屏蔽敏感目录、不会丢弃 Capabilities、不会加载 Seccomp、也不会自动清理环境变量和脱离宿主机 TTY（存在 `TIOCSTI` 风险）。所以生产中我们要用更完备的轻量封装工具：**Bubblewrap (`bwrap`)** 或 **`nsjail`**。

---

## 11.3 工具二：Bubblewrap (`bwrap`) — 本地 Coding Agent 的工业标准

**Bubblewrap (`bwrap`)** 最初由 Red Hat 为 Flatpak 开发，现已被 Anthropic Claude Code、OpenAI Codex CLI 等众多现代 AI Coding Agent 广泛用作 Linux 本地轻量沙箱。

它的哲学极其迷人：**极简 C 代码（几千行，零常驻守护进程）、完全无特权（Rootless）、每次命令启动仅 1–3 毫秒，却把几乎所有坑都替你填平了！**

### 一份可直接用于 AI Coding Agent 的生产级 `bwrap` 命令模板

假设宿主机的项目仓库在 `/home/yk/my-repo`，我们想让 Agent 在里面安全地跑 `pytest`（只读系统工具链 + 读写当前仓库 + 完全断网 + 隐藏 `~/.ssh` 和宿主一切私人文件 + 防 `TIOCSTI` + 随父进程同生共死）：

```bash
bwrap \
  --unshare-all \
  --die-with-parent \
  --new-session \
  --hostname agent-box \
  --clearenv \
  --setenv PATH "/usr/local/bin:/usr/bin:/bin" \
  --setenv HOME "/tmp/agent-home" \
  --setenv PYTHONUNBUFFERED "1" \
  --ro-bind /usr /usr \
  --ro-bind /bin /bin \
  --ro-bind /lib /lib \
  --ro-bind-try /lib64 /lib64 \
  --ro-bind /etc/alternatives /etc/alternatives \
  --ro-bind /etc/ld.so.cache /etc/ld.so.cache \
  --ro-bind /etc/ssl/certs /etc/ssl/certs \
  --proc /proc \
  --dev /dev \
  --tmpfs /tmp \
  --dir /tmp/agent-home \
  --bind /home/yk/my-repo /workspace \
  --ro-bind-try /home/yk/my-repo/.git/hooks /workspace/.git/hooks \
  --chdir /workspace \
  --cap-drop ALL \
  -- /usr/bin/pytest -q
```

### 逐行拆解这份模板里的安全巧思

- **`--unshare-all`**：一键开启 `user`、`pid`、`ipc`、`uts`、`cgroup`、`net`、`mount` 全部 7 大命名空间！默认连外网都被完全掐断（若需联网才显式加 `--share-net`，但更推荐挂代理 Socket！）。
- **`--die-with-parent`**：利用内核 `PR_SET_PDEATHSIG(SIGKILL)`，一旦外层的 Agent Runner 崩溃或被杀，内核立刻杀死沙箱 PID 1，顺带原子清剿沙箱内所有子进程，绝不留孤儿！
- **`--new-session`**：调用 `setsid()` 脱离宿主机控制终端，彻底根除 `TIOCSTI` 终端注入漏洞！
- **`--clearenv` + 白名单 `--setenv`**：把宿主机环境变量里的 `OPENAI_API_KEY`、`AWS_SECRET_ACCESS_KEY`、`GITHUB_TOKEN` 洗得干干净净，只注入无害的 `PATH` 和 `HOME`！
- **空白根 + 精准白名单 `--ro-bind`**：`bwrap` 会新建一个空白的 `tmpfs` 当根目录 `/`，宿主机上的 `/home`、`/root`、`/var`、`/etc/shadow` 根本就不存在！
- **保护敏感项目子目录**：注意 `--ro-bind-try /home/yk/my-repo/.git/hooks /workspace/.git/hooks` 这一手——即便整个 `/workspace` 是可读写的，把 `.git/hooks`（以及 `.git/config`、`.env` 等敏感文件）用只读或 `/dev/null` 覆盖挂载，就能防止被注入的 Agent 篡改 Git 钩子，在开发者下次手动 `git commit` 时在宿主机触发提权！
- **叠加 Seccomp & Cgroups**：
  - `bwrap` 原生支持 `--seccomp <fd>` 参数，传入预编译好的 cBPF 过滤程序文件描述符（如屏蔽 `io_uring` 和嵌套 `userns`）；
  - 外层套上第 7 章学过的 `systemd-run --user --scope -p CPUQuota=100% -p MemoryMax=1G -p TasksMax=128 -- bwrap ...`，一个近乎完美的 Rootless 本地 Agent 沙箱就成型了！

---

## 11.4 工具三：`nsjail` — Google 出品的全能轻量沙箱

如果你在做在线评测系统（OJ）、代码解释器（Code Interpreter）或需要「单工具集成 Cgroups + Seccomp DSL + Rlimits + 网络代理」的后端服务，Google 开源的 **`nsjail`** 是极佳选择。

与 `bwrap` 相比，`nsjail` 的亮点在于：
- 原生支持 **Protobuf 配置文件** 与 **Kafel（人类可读的 Seccomp DSL 语言）**，不用手写晦涩的 BPF 字节码；
- 原生内置 **Cgroups v2** 资源限制、**`rlimit`**（打开文件数、文件大小、CPU 时间）、**最大执行超时时间（`time_limit`）**；
- 内置 **监听模式（LISTEN / ONCE / RERUN）**，可直接作为轻量沙箱执行器嵌入后端。

一份精简的 `nsjail` Agent Python 沙箱配置（`agent.cfg`）：

```protobuf
name: "agent-python-sandbox"
mode: ONCE
hostname: "agent-box"
time_limit: 30                 # 最多运行 30 秒，超时强杀整个 PID NS
cwd: "/workspace"

clone_newnet: true             # 完全断网
clone_newuser: true
clone_newns: true
clone_newpid: true
clone_newipc: true
clone_newuts: true
clone_newcgroup: true

# Cgroups v2 资源配额
use_cgroupv2: true
cgroup_mem_max: 536870912      # 512 MiB
cgroup_pids_max: 64
cgroup_cpu_ms_per_sec: 1000    # 1.0 vCPU

# Rlimit 防小把戏
rlimit_fsize: 64               # 单文件最大 64 MiB
rlimit_nofile: 128             # 最多打开 128 个 FD

# 极简只读挂载 + 受限内存盘
mount { src: "/usr" dst: "/usr" is_bind: true rw: false }
mount { src: "/lib" dst: "/lib" is_bind: true rw: false }
mount { src: "/bin" dst: "/bin" is_bind: true rw: false }
mount { dst: "/tmp" fstype: "tmpfs" rw: true options: "size=67108864,nosuid,nodev,noexec" }
mount { dst: "/proc" fstype: "proc" rw: false }

# Kafel Seccomp 策略：清晰可读地封禁高危系统调用
seccomp_string: "
  POLICY agent_policy {
    ERRNO(38) {
      io_uring_setup, io_uring_enter, io_uring_register,
      bpf, userfaultfd, ptrace, keyctl, mount, umount2,
      unshare, setns, kexec_load, init_module
    }
  }
  USE agent_policy DEFAULT ALLOW
"
```

运行：`nsjail --config agent.cfg -- /usr/bin/python3 /workspace/script.py`。

---

## 11.5 揭开黑盒：~100 行极简 C 沙箱启动器核心骨架

为了让你真正拥有「能自己手搓沙箱」的底气，下面给出一段浓缩后的 Linux C 启动器核心代码（省去了冗长的错误检查宏），每一行都精准对应 11.1 节的黄金步骤：

```c
#define _GNU_SOURCE
#include <sched.h>
#include <unistd.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/close_range.h>
#include <linux/capability.h>
#include <seccomp.h>   // libseccomp
#include <stdlib.h>
#include <stdio.h>

static void setup_pivot_root(const char *new_root) {
    // 1. 切断挂载传播，绝不污染宿主机
    mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
    // 2. 确保 new_root 本身是挂载点并切换进入
    mount(new_root, new_root, NULL, MS_BIND | MS_REC, NULL);
    chdir(new_root);
    // 3. 挂载新 /proc 与受限 /tmp
    mount("proc", "proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    mount("tmpfs", "tmp", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=64m,nr_inodes=2048");
    // 4. 无临时目录 pivot_root 并彻底卸载宿主机旧根
    syscall(SYS_pivot_root, ".", ".");
    umount2(".", MNT_DETACH);
    chdir("/");
}

static void apply_seccomp(void) {
    // 默认放行常规调用，封堵核心高危系统调用（更严场景可改为默认拒绝白名单）
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ALLOW);
    int blocked[] = {
        SCMP_SYS(io_uring_setup), SCMP_SYS(io_uring_enter), SCMP_SYS(io_uring_register),
        SCMP_SYS(bpf), SCMP_SYS(ptrace), SCMP_SYS(userfaultfd),
        SCMP_SYS(unshare), SCMP_SYS(setns), SCMP_SYS(mount), SCMP_SYS(umount2),
        SCMP_SYS(pivot_root), SCMP_SYS(keyctl), SCMP_SYS(kexec_load)
    };
    for (size_t i = 0; i < sizeof(blocked)/sizeof(blocked[0]); i++) {
        seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOSYS), blocked[i], 0);
    }
    seccomp_load(ctx);
    seccomp_release(ctx);
}

static int sandbox_child(void *arg) {
    const char *rootfs = (const char *)arg;
    // 父进程已通过管道同步写完 uid_map/gid_map 并加入 cgroups v2
    prctl(PR_SET_PDEATHSIG, SIGKILL);               // 父死子亡
    setsid();                                        // 脱离宿主机控制终端 (防 TIOCSTI)
    clearenv();                                      // 清空宿主机敏感环境变量
    setenv("PATH", "/usr/bin:/bin", 1);

    setup_pivot_root(rootfs);                        // 切换根文件系统并卸载旧根
    syscall(SYS_close_range, 3, ~0U, 0);             // 关闭一切多余 FD，防泄漏

    // 清空 Bounding Capability 并锁定 NO_NEW_PRIVS
    for (int cap = 0; cap <= CAP_LAST_CAP; cap++) {
        prctl(PR_CAPBSET_DROP, cap, 0, 0, 0);
    }
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);

    // 此处可叠加 Landlock 规则 (landlock_restrict_self)
    apply_seccomp();                                 // 最后一刻挂载 Seccomp 过滤

    char *const argv[] = {"/bin/sh", "-c", "id && ls /", NULL};
    execve("/bin/sh", argv, environ);                // 启动不可信代码！
    _exit(127);
}
```

看到这里你会惊叹：原来无论是 Bubblewrap、`nsjail`，还是后面第 12 章要拆解的 `runc`/Docker，它们核心干的**就是上面这几十行系统调用的工程化封装**！

---

## 本章小结

- 拼装 Linux 沙箱必须严守初始化顺序：先建 Cgroup 与 Namespace -> 脱离 TTY 与清环境变量 -> 重构挂载树与 `pivot_root` -> 关多余 FD -> 降权与 `NO_NEW_PRIVS` -> 加载 Landlock/Seccomp -> `execve`。
- `bwrap`（Bubblewrap）轻量、无守护进程、无特权、毫秒启动，是本地 Linux AI Coding Agent 的黄金标准；注意保护仓库内的 `.git/hooks` 等敏感路径。
- `nsjail` 集成了 Cgroups v2、Kafel Seccomp DSL、Rlimits 与超时控制，非常适合服务端代码评测与轻量 Code Interpreter。

## 自测思考题

1. 在上述 `bwrap` 命令模板中，为什么除了 `--bind /home/yk/my-repo /workspace` 外，还要特意加一行 `--ro-bind-try /home/yk/my-repo/.git/hooks /workspace/.git/hooks`？还有哪些仓库里的文件值得同样设为只读保护？
2. 如果在 `sandbox_child()` 中把 `apply_seccomp()` 挪到 `setup_pivot_root()` 之前，程序会发生什么？
3. 为什么原生沙箱工具（`bwrap`、`nsjail`）依然无法防御 Linux 内核自身的零日提权漏洞？如果面对公开互联网多租户不可信代码，我们该如何升级架构？（提示：预告第 13 章！）

---

上一章：[第 10 章：系统调用过滤与强制访问控制：Seccomp-BPF、Landlock 与 LSM](../part2-kernel-isolation/10-seccomp-and-lsm.md) | 下一章：[第 12 章：容器到底是什么：Docker、containerd、runc 与 OCI 规范](12-containers-and-oci-internals.md)
