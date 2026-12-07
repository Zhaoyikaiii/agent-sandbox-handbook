# 第 3 章：进程生命周期、进程树、信号、管道与 PTY（Agent Shell 的基石）

## 本章学习目标

- 理解 Linux 进程的创建与销毁机制（`fork`/`clone`、`execve`、`exit`、`wait`）
- 理解僵尸进程（Zombie）、孤儿进程（Orphan）、PID 1 回收职责与 `PR_SET_CHILD_SUBREAPER`
- 掌握信号（Signal）、进程组（PGID）与会话（SID），学会彻底清理超时 Agent 留下的后台子进程树
- 彻底搞懂管道（Pipe）缓冲坑与伪终端（PTY）机制，明白为什么 Agent 执行器要区分普通管道与 PTY 模式

---

## 3.1 进程是如何诞生与消亡的？

在 Linux 中，**进程（Process）** 是资源分配的基本单位，内核用 `struct task_struct` 描述一个进程（包括它的 PID、内存页表、打开的文件描述符表、工作目录、环境变量、安全凭证、所属 Namespaces 与 Cgroup）。

Linux 创建新进程采用经典的 **`fork` + `exec` 两步模型**（底层在现代内核里统一由 `clone`/`clone3` 实现）：

```text
[父进程: Agent Runner (PID 100)]
       │
       ├── 1. fork() / clone()  ──► 复制出子进程 (PID 101)，写时复制 (CoW) 共享内存页，
       │                            同时继承父进程的 FD 表、cwd、环境变量、信号掩码！
       │                            ▼
       │                      [子进程 (PID 101): 此时还是 Runner 的副本]
       │                            │  ◄── 沙箱初始化的黄金窗口！
       │                            │      (关掉多余 FD、切换 Namespace、降权、装 Seccomp)
       │                            ▼
       ├── 2. execve("/bin/bash") ─► 用目标程序映像替换当前进程的代码段与数据段，
       │                            PID 仍为 101，但所有已施加的沙箱限制永久生效！
       │                            ▼
       │                      [bash (PID 101) 执行 Agent 命令]
       │                            │
       │                            ▼ exit(0)
       └── 3. waitpid(101) ◄────── 变成僵尸 (Zombie) 等待父进程读取退出码并回收
```

### 为什么「`fork` 和 `execve` 之间的黄金窗口」对沙箱无比重要？

因为所有沙箱原语（切换目录、关闭宿主机 FD、丢弃 Capabilities、设置 `PR_SET_NO_NEW_PRIVS`、挂载 Seccomp BPF 过滤器）都可以由父进程先 `fork()` 出子进程，在子进程里一步步给自己「戴上手铐脚镣」，最后调用 `execve()` 加载不可信的 Agent 命令。
一旦 `execve()` 完成，不可信代码就已经运行在不可逆转的牢笼中了。

---

## 3.2 僵尸进程、孤儿进程与 PID 1 问题

在编写长期运行的 Agent 沙箱（如持久化容器）时，进程回收是最容易踩的坑之一。

### 1. 僵尸进程（Zombie，状态 `Z`）
- 子进程调用 `exit()` 结束时，内核会释放它的内存和文件描述符，但**保留它的进程表项与退出码（Exit Status）**，直到父进程调用 `wait()` / `waitpid()` 领取。
- 如果父进程一直不 `wait()`，这个死掉的子进程就会变成**僵尸进程**。
- **Agent 风险**：僵尸进程虽然不占内存，但依然占用一个 PID 槽位。如果沙箱设置了 `pids.max = 128`，几百次短命令后产生大量僵尸进程，整个沙箱就会报 `fork: Resource temporarily unavailable`，彻底卡死！

### 2. 孤儿进程（Orphan）与 PID 1 收养
- 如果父进程比子进程先退出（例如 Agent 运行了 `nohup python server.py &` 然后 shell 退出），子进程变成**孤儿进程**。
- 内核会自动把孤儿进程过继给当前 PID Namespace 里的 **PID 1（init 进程）** 领养。
- **经典容器坑（PID 1 Problem）**：如果你在容器里直接把 `python3 agent_server.py` 当作 PID 1，而你的 Python 脚本没有编写信号转发与循环 `waitpid(-1, WNOHANG)` 回收孤儿进程的逻辑：
  1. 容器内所有后台孤儿进程退出后都会堆积成僵尸进程；
  2. 对 PID 1 发送默认的 `SIGTERM`/`SIGINT` 会被内核**静默忽略**（Linux 规定 PID 1 必须显式注册信号处理器，否则不响应默认致命信号），导致 `docker stop` 每次都要傻等 10 秒超时才被 `SIGKILL` 强杀！

### 3. 工程解法：`tini` / `dumb-init` 与 `PR_SET_CHILD_SUBREAPER`
- **在容器/MicroVM 内部**：使用极轻量的 init 进程（如 `tini`、`dumb-init` 或 `docker run --init`）担任 PID 1，负责收割所有僵尸进程并正确转发 `SIGTERM`。
- **在非 PID Namespace 的本地 Agent Runner 中**：Runner 进程本身不是 PID 1，如何收割 Agent 派生的孙子孤儿进程？调用 `prctl(PR_SET_CHILD_SUBREAPER, 1)`！这会把 Runner 标记为局部「孤儿收养站」，其所有后代孤儿都会过继给 Runner，而不是逃逸到宿主机 PID 1。

---

## 3.3 进程组（PGID）、会话（SID）与彻底杀死超时任务

每个 Linux 进程都有四个关键 ID：
- **PID**：进程自身 ID
- **PPID**：父进程 ID
- **PGID（Process Group ID）**：进程组 ID，一组协同工作的进程（如管道 `cat a.log | grep err | wc -l` 中的三个进程共享同一个 PGID）
- **SID（Session ID）**：会话 ID，通常对应一个登录终端或一次独立的控制会话，包含一个前台进程组和若干后台进程组。

### Agent 沙箱经典血案：「超时了，但我只杀死了外壳 bash！」

假设 Agent 执行了这样一条命令：
```bash
bash -c "python3 -c 'import time; time.sleep(9999)'"
```
你的 Runner 设定了 10 秒超时。10 秒到了，你调用 `proc.kill()`（等价于 `kill(bash_pid, SIGKILL)`）。
结果发生了什么？
1. `bash` 死了，但 `python3` **依然活着**，还在后台疯狂占着 CPU/内存，甚至继续占着 stdout 管道的写端！
2. 你的 Runner 在读 `stdout` 等待 `EOF`，因为子进程 `python3` 还握着管道写端没关，**Runner 自己也被永久挂死！**

### 正确姿势：独立进程组 + 组级信号 + Cgroup `cgroup.kill`

1. **启动命令时创建新进程组（或新会话 `setsid()`）**：让子进程成为新进程组的组长（`PGID == child_pid`）。
2. **优雅终止再强杀整个进程组**（注意负号 `-PGID`）：
   ```bash
   # 先向整个进程组发送 SIGTERM，给程序清理临时文件的机会
   kill -TERM -<PGID>
   # 等待宽限期（如 2 秒）后，发送不可拦截的 SIGKILL
   kill -KILL -<PGID>
   ```
3. **终极防逃逸杀招（防进程自行调用 `setsid()` 逃离进程组）**：
   如果恶意或复杂程序（如守护进程）自己调用了 `setsid()` 另起新进程组，连 `kill -KILL -PGID` 都杀不到它！
   真正的工业级方案有两个：
   - **PID Namespace**：杀死 PID Namespace 内的 PID 1，内核会**原子级地、无条件地向整个命名空间内所有存活进程发送 `SIGKILL`**！
   - **Cgroups v2 `cgroup.kill`**（Linux 5.14+）：直接向该任务专属的 cgroup 写入 `echo 1 > /sys/fs/cgroup/agent-job-42/cgroup.kill`，内核瞬间清剿该 cgroup 下的一切后代进程，零漏网之鱼！

### 必须熟记的核心信号表

| 信号 | 编号 | 默认行为 | 能否被捕获/忽略 | Agent 沙箱中的典型用途 |
| :--- | :---: | :--- | :---: | :--- |
| `SIGINT` | 2 | 终止 | 能 | 对应终端 `Ctrl+C`，中断正在运行的前台命令 |
| `SIGTERM` | 15 | 终止 | 能 | 礼貌请求退出（超时/容器关闭第一步） |
| `SIGKILL` | 9 | 立即终止 | **不能** | 内核直接终结进程，超时强制清理、OOM Killer 触发的信号 |
| `SIGHUP` | 1 | 终止 | 能 | 控制终端（PTY）关闭时内核向会话前台发送 |
| `SIGPIPE` | 13 | 终止 | 能 | 向读端已关闭的管道/Socket 写入数据时触发 |
| `SIGSTOP` / `SIGCONT` | 19 / 18 | 暂停 / 恢复 | `SIGSTOP` 不能 | 临时冻结/恢复进程（或配合 Cgroup Freezer） |
| `SIGSYS` | 31 | 终止+Core | 能（默认杀） | 进程触发 Seccomp `SCMP_ACT_KILL` / `TRAP` 时常表现为收到 `SIGSYS` |

---

## 3.4 管道（Pipe）与输出缓冲陷阱

每个进程启动时默认打开三个标准文件描述符：
- `0`：`stdin`（标准输入）
- `1`：`stdout`（标准输出）
- `2`：`stderr`（标准错误）

当 Agent Runner 通过普通匿名管道（`pipe()`）捕获子进程输出时，有三个高频工程大坑：

### 坑 1：管道缓冲区写满死锁（Pipe Buffer Deadlock）
Linux 匿名管道的默认内核缓冲区通常只有 **64 KiB**。如果你的 Runner 在主线程里先 `wait()` 等子进程退出、再一次性读取 `stdout`/`stderr`，只要 Agent 打印超过 64 KiB 的日志（例如 `npm install` 或 `pytest -vv`），子进程的 `write()` 就会永久阻塞，父进程也在 `wait()` 永久阻塞——**经典双向死锁**！
- **解法**：必须并发/异步持续排空 `stdout` 与 `stderr`（使用 `epoll` / `select` / 独立读协程），并对总输出做字节上限截断（如保留首尾或滚动窗口）。

### 坑 2：C 标准库的缓冲差异（Line Buffered vs Fully Buffered）
- 当 `stdout` 连着**终端（TTY）** 时，`glibc` 和 Python 默认采用**行缓冲（Line Buffered）**——每遇到 `\n` 立刻刷新输出。
- 当 `stdout` 连着**普通管道（Pipe）** 时，默认切换为**全缓冲（Fully Buffered，4 KiB/8 KiB）**！这会导致 Agent 实时流式观测长任务（如训练脚本、长时间测试）时，屏幕半天没输出，最后突然吐出一大坨。
- **解法**：对 Python 注入 `PYTHONUNBUFFERED=1`，或使用 `stdbuf -oL -eL`，或者直接分配 **PTY**。

### 坑 3：退出码与管道掩盖
执行 `cmd1 | cmd2` 时，默认返回的是最后一个命令 `cmd2` 的退出码，即使 `cmd1` 报错了也会返回 0。在沙箱脚本里建议开启 `set -o pipefail`。

---

## 3.5 伪终端（PTY）：交互式 Agent Shell 的心脏

为什么很多命令在普通管道里跑着跑着就报错或罢工了？
- `vim`、`top`、`htop`、`less`、`ssh`、`sudo`、交互式 `python` REPL、带进度条的现代 CLI 工具，会调用 `isatty(0)` / `isatty(1)` 检查自己是否连接在真实终端上；
- 如果不是 TTY，它们要么直接退出，要么关闭交互提示符，要么拒绝读取密码/控制键。

Linux 通过 **伪终端（Pseudo-Terminal, PTY）** 完美模拟了物理终端设备：

```text
┌─────────────────────────┐             ┌──────────────────────────┐
│  Agent Runner (控制端)   │             │  沙箱内 Shell / CLI 程序   │
│  打开 /dev/ptmx          │             │  stdin/stdout/stderr 绑定 │
│  得到 Master FD (fd=5)  │             │  到 Slave (/dev/pts/0)   │
└───────────┬─────────────┘             └────────────▲─────────────┘
            │  写入按键 (如 "ls\r", Ctrl+C=0x03)       │
            │  ◄── 读取终端渲染输出 (含 ANSI 序列)       │
            ▼                                        │
┌──────────────────────────────────────────────────────────────────┐
│                      Linux 内核 PTY 驱动                          │
│    [ PTY Master ] ◄──── Line Discipline (行规程) ────► [ Slave ]  │
│    处理回显(ECHO)、换行转换(\n->\r\n)、Ctrl+C 转 SIGINT、窗口尺寸    │
└──────────────────────────────────────────────────────────────────┘
```

### PTY 的核心要点（Agent 开发者必知）

1. **行规程（Line Discipline）的双向魔法**：
   - 当 Runner 往 Master FD 写入字节 `0x03`（`Ctrl+C`），内核行规程会自动拦截它并向 Slave 侧的前台进程组发送 `SIGINT`；
   - 默认开启 `ECHO`（回显），你发给 Shell 的命令会原样回弹到输出流里，解析 Agent 命令输出时必须考虑这一点；
   - 终端窗口大小（行列数 `TIOCSWINSZ`，例如 120×40）可以通过 `ioctl` 动态设置，防止输出折行错乱。
2. **PTY 带来的安全隐患：`TIOCSTI` 注入漏洞！**
   - 历史上，如果一个低权限进程共享了外部高权限 Shell 的控制终端，它可以调用 `ioctl(fd, TIOCSTI, &char)` 往终端输入队列里**反向塞入键盘按键**，等沙箱退出后让外面的宿主机 Shell 自动执行恶意命令！
   - **防御铁律**：
     1. 沙箱内进程**绝不能继承宿主机的控制终端**，必须通过 `setsid()` 开启全新会话，或为沙箱分配独立新建的 PTY pair；
     2. Linux 6.2+ 引入了 `dev.tty.legacy_tiocsti=0` 内核参数禁用 `TIOCSTI`，Seccomp 也常拦截此 ioctl。
3. **什么时候用 Pipe，什么时候用 PTY？**
   - **一次性结构化命令（非交互、要严格区分 stdout 和 stderr）**：优先用**普通 Pipe**！因为 PTY 会把 `stdout` 和 `stderr` 混在同一个字节流里，且夹杂 ANSI 颜色/光标控制符。
   - **交互式调试器（gdb/pdb）、REPL、持续终端会话、需要 TTY 的 CLI**：使用 **PTY**，并在喂回 LLM 前剥离多余的 ANSI 转义序列（或使用轻量虚拟终端仿真器如 `pyte`/`vt100` 渲染出干净屏幕文本）。

---

## 本章小结

- Linux 通过 `fork` + `execve` 创建进程，两者之间的间隙正是沙箱施加隔离限制的黄金窗口。
- 容器/沙箱必须解决 PID 1 孤儿进程收割与信号响应问题，可用 `tini`/`dumb-init` 或 `PR_SET_CHILD_SUBREAPER`。
- 仅 `kill` 子进程会导致后台孙进程残留甚至管道挂死；务必用进程组（`-PGID`）、PID Namespace 或 Cgroups v2 `cgroup.kill` 彻底清场。
- 管道模式适合区分 `stdout`/`stderr` 的非交互命令（注意防 64 KiB 写满死锁）；PTY 模式支持交互式 CLI，但要注意独立会话隔离与 `TIOCSTI` 风险。

## 自测思考题

1. 为什么在沙箱执行超时后，对 `bash -c "sleep 100 &"` 只杀 `bash` 会导致读取 `stdout` 的父进程依然卡住 100 秒？
2. 为什么普通管道默认会造成 Python `print()` 延迟输出，而终端里不会？有哪些消除方式？
3. 解释什么是 `TIOCSTI` 终端注入风险，以及为什么沙箱启动时调用 `setsid()` 非常关键。

---

上一章：[第 2 章：Linux 操作系统全景：用户态、内核态、系统调用与 VFS](02-linux-architecture-and-syscalls.md) | 下一章：[第 4 章：文件系统、inode、挂载树、DAC 权限与特权边界](04-filesystem-permissions-and-mounts.md)
