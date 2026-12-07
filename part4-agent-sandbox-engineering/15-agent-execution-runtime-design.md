# 第 15 章：Agent 执行环境设计：持久化 Shell、文件同步、超时控制与极速冷启动

## 本章学习目标

- 理解普通「无状态函数执行（FaaS）」与「有状态 AI Agent 沙箱」的本质工程差异
- 掌握沙箱内轻量守护进程（Guest Daemon / `envd`）、结构化 `exec` 与持久化 PTY 会话的工业级设计
- 学会处理 AI Agent 沙箱中的四大高频工程难题：输出防爆与截断、超时连根清理、安全文件同步、无头浏览器沙箱兼容
- 掌握打造「百毫秒内就绪 + 闲时零内存挂起」沙箱的冷启动与快照工程体系

---

## 15.1 为什么 Agent 沙箱不同于传统 Serverless 函数？

很多人第一反应是：「给 Agent 跑代码，我直接调 AWS Lambda 不就行了吗？」
但真正落地 Agent 后，你会迅速撞上四大墙：
1. **多轮有状态协作（Stateful Multi-Turn）**：Agent 第 1 轮 `git clone` 并 `pip install`，第 2 轮改了 3 个文件，第 3 轮在后台起一个测试服务器 `uvicorn app:app &`，第 4 轮用 `curl` 测接口，第 5 轮修 Bug 跑 `pytest`——沙箱必须在多轮对话之间**保持文件系统、后台进程、虚拟环境和内存状态连贯不丢失**！
2. **人机思考间隙极长（Bursty & Idle-Heavy）**：在一场 20 分钟的 Coding 会话中，沙箱实际忙着编译/测试的时间可能只有 40 秒，剩下 95% 的时间都在等 LLM 吐 Token 或等人类回复！如果一直占着 4 GB RAM，云账单会瞬间爆炸。
3. **需要双向流式交互（PTY & 文件增量传输）**：Agent 会遇到交互式提示、长时间构建日志、甚至需要人类中途接入排查。
4. **不可预测的破坏性输出**：Agent 可能不小心执行 `cat /dev/urandom` 或 `find /` 打印出 500 MB 日志，如果不做严密的输出保护，瞬间就能把上游 Agent Orchestrator 内存撑爆或烧光整个 LLM 上下文窗口！

---

## 15.2 沙箱内守护进程（Guest Daemon）架构

不要为 Agent 的每一次工具调用都重新走一遍 `ssh` 或 `docker exec`！现代专业 Agent 沙箱（如 E2B 的 `envd`、Modal、Daytona）普遍在沙箱内部常驻一个极轻量的单二进制守护进程（通常用 Go/Rust 编写，占 <10 MB 内存）：

```text
┌─────────────────────────┐       virtio-vsock / UDS / mTLS       ┌────────────────────────────────────┐
│  Agent Orchestrator     │ ════════════════════════════════════► │  沙箱内 Guest Daemon (envd)         │
│  (LLM 工具调用路由)       │         gRPC / HTTP2 流式协议         │  (PID 1 或受 tini 托管，监听控制通道)  │
└─────────────────────────┘                                       ├────────────────────────────────────┤
                                                                  │ 1. Exec 引擎: 非交互命令 (Pipe分离)  │
                                                                  │ 2. PTY 管理器: 多持久化交互终端会话   │
                                                                  │ 3. 文件服务: 流式上传/下载/Watch变化  │
                                                                  │ 4. 进程观测: 端口探活、状态快照前准备 │
                                                                  └────────────────────────────────────┘
```

### 安全铁律：控制通道必须独立于业务网络！
- 如果沙箱处于「完全断网（`--network=none`）」模式，Orchestrator 怎么给里面的 `envd` 发命令？
- **答案**：
  - 在 **Firecracker / Kata MicroVM** 中：使用 **`virtio-vsock`**！它不经过 TCP/IP 协议栈，即便 Guest 内部一张网卡都没有，宿主机和 `envd` 也能以 GB/s 级别双向通信；
  - 在 **Linux 容器 / bwrap** 中：只把宿主机的一个受控 Unix Domain Socket 挂载给守护进程（注意：如果 Agent 进程本身和 `envd` 同 UID，Agent 可能试图去连 `envd` 提权！因此务必让 `envd` 使用专门权限/认证 Token，或直接由宿主机侧通过 `setns` 进入沙箱命名空间拉起命令，彻底不向沙箱内暴露高权限控制面！）。

---

## 15.3 持久化 Shell、PTY 会话与输出防爆设计

### 1. 非交互 Exec vs 持久化 PTY Session
设计给 LLM 的工具接口时，最好明确区分两种执行模式：
- **模式 A（推荐主力）：结构化 `exec(cmd, cwd, env, timeout)`**
  - 每次执行单独起一个子进程组（新 PGID），精确分离 `stdout` 和 `stderr`，精准拿到 `exit_code`，零 ANSI 脏字符，绝不会因为上一条命令忘了闭合引号把 Shell 状态搞坏；
  - 为了模拟「记住 `cd`」，可由 Runner 维护工作目录参数，或在必要时维护受控环境快照。
- **模式 B（交互增强）：`pty_session`（`create` / `write_stdin` / `resize` / `kill`）**
  - 用于跑交互式 `python` REPL、`gdb`/`pdb`、`ssh`、需要实时响应 `y/N` 确认的 CLI 或持续运行的后台 `dev server`；
  - **避免「持久 Bash 哨兵（Sentinel）解析坑」**：很多初级实现喜欢在一个长活 Bash 里每次发 `cmd; echo __DONE__$?__` 来判断命令结束。这在命令本身报错退出、未闭合引号、进入子 Shell 或输出里刚好包含哨兵字符串时极易永久卡死！优先让单次命令走模式 A，真正交互会话走显式带 `yield_time_ms` 与 `session_id` 的模式 B！

### 2. 输出保护与 Token 预算控制（极易忽略的生产事故点）
假设 Agent 执行 `pytest -vv` 或 `cat giant.csv` 吐出了 50 MB 文本：
- **流式硬截断（Head + Tail 保留策略）**：编译报错和堆栈往往在最开头或最末尾！在内存中采用「头部保留 4 KiB + 尾部环形缓冲保留 12 KiB（或总预算上限，如 32 KiB）」策略，中间提示 `... [omitted 48.2 MB, full log saved to /tmp/cmd-9f2a.log] ...`；
- **UTF-8 安全截断与二进制检测**：切勿按任意字节下标暴力切碎多字节中文字符导致 JSON 序列化崩溃；若检测到大量 NUL (`\x00`) 字节，直接提示为二进制输出而非喂给 LLM；
- **ANSI 颜色控制码清洗**：在喂回 LLM 前剥离 `\x1b\[[0-9;]*[a-zA-Z]` 等无意义的终端配色/进度条覆盖字符（如 `\r` 刷屏的 `pip` 下载进度条能把 100 行变成 50000 字符！），大幅节省 Token 并提升模型准确率！

### 3. 超时与清场的完整状态机
1. 命令运行达到 `timeout_ms`；
2. 若是临时任务：先发 `SIGTERM` 给整个进程组（`-PGID`），给 1–2 秒刷盘/清理锁文件的时间；
3. 宽限期满仍有存活进程：直接发 `SIGKILL` 给 `-PGID`，若使用了单任务子 Cgroup 则写 `1` 到 `cgroup.kill` 彻底清场；
4. **特别排查「后台进程拖住 stdout」**：如果 Agent 故意运行了 `nohup npm run dev >/tmp/dev.log 2>&1 &`，正常情况它应该立刻返回；但如果它忘了重定向，子进程继承了 stdout 管道写端，Runner 在主进程退出后应设置短暂 EOF 宽限（如 200ms），超时即关闭读端并返回，绝不无限死等！

---

## 15.4 工作区文件同步与仓库安全卫生

如何把用户的代码放进沙箱，再把 Agent 改好的代码取出来？四种主流模式对比：

| 同步方式 | 适用场景 | 优点 | 隐藏安全坑 |
| :--- | :--- | :--- | :--- |
| **Bind Mount / `virtio-fs`** | 本地 Coding Agent、单机容器 | 零拷贝、宿主机编辑器实时可见修改 | Agent 可修改 `.git/hooks`、`.env`；若宿主机读沙箱目录要严防符号链接穿越与 TOCTOU |
| **Git Clone / Patch (`git diff`)** | 云端 SWE / PR Agent | 天然版本追踪、审查 diff 清晰干净、绝不污染宿主机 | 必须防恶意仓库中的 `.git/config` 危险项（如 `core.fsmonitor`、`core.sshCommand`），推荐 `git clone -c core.hooksPath=/dev/null` |
| **Tar / Archive 流式上传下载** | 远程云沙箱（API 传文件） | 通用跨网络、适合批量传小文件 | **严防 Zip Slip / Tar 符号链接逃逸！** 宿主机解包从沙箱拿回的归档时，必须拒绝任何 `..` 路径、绝对路径和指向目录外的符号链接 |
| **写时复制克隆（OverlayFS / Reflink）** | 并行探索多个修复方案（Best-of-N） | 1ms 克隆出 10 份独立仓库副本并发试错，挑测试全过的那一份合并！ | 需底层文件系统支持 OverlayFS 或 XFS/Btrfs/APFS `cp --reflink=auto` |

---

## 15.5 极速冷启动与「闲时休眠」架构

在生产级云端 Agent 平台中，用户的核心体验指标之一是 **TTFE（Time To First Execution，从发请求到第一行代码开始跑的时间）**，优秀平台的目标是 **< 200ms**。

四大加速杠杆层层叠加：
1. **基础镜像与缓存预烘焙（Pre-baking）**：
   - 不要每次启动沙箱再 `apt install` 和 `pip install numpy pandas`！把 80% 高频工具链提前固化在只读基础镜像层；
   - 对高频依赖源（如企业内部私有仓库、常用 Python wheels / npm cache）挂载**全局只读缓存层**（OverlayFS 只读 `lowerdir`），做到多沙箱共享 Page Cache。
2. **暖池（Warm Pool）**：
   - 后台常驻一批已经启动完毕、处于空闲待命状态的干净空白沙箱（按模板分类，如 `python-ds`、`node-22`、`browser-chrome`）；
   - 用户请求到来时直接从暖池**原子认领（Claim）**，把冷启动延迟完全隐藏在后台异步补池过程中——认领耗时 **< 20ms**！
3. **快照恢复（Memory + Disk Snapshot）**：
   - **Firecracker MicroVM Snapshot**（见第 13 章）：结合 UFFD 按需缺页加载与块存储 Thin Snapshot，实现带已启动内核和预热进程的 50ms 级复活；
   - **CRIU（Checkpoint/Restore In Userspace）**：在容器场景下把运行中的进程树内存、打开文件、TCP 状态转储到磁盘，用于暂停与热迁移（注意：CRIU 对复杂进程/某些内核特性兼容性不如整机 MicroVM 快照稳定）。
4. **闲时自动暂停与按需唤醒（Auto-Pause & Resume）**：
   - 当一个 Agent 会话连续 2–5 分钟没有新命令时，编排器将沙箱暂停（Firecracker Snapshot 落盘到高速本地 NVMe 或对象存储，或 Cgroup Freeze + Swap-out），**立即释放全部昂贵的 CPU 和物理内存**；
   - 即使 3 小时后用户回来继续追问，系统在几百毫秒内从快照原样唤醒沙箱，之前跑了一半的数据分析变量、打开的本地测试文件和安装包全部原封不动！

---

## 15.6 浏览器与 GUI Agent（Computer Use）的特殊沙箱坑

当 Agent 需要运行 Playwright / Chromium 或完整桌面环境时，有三个经典 Linux 坑：
1. **Chromium 的 `--no-sandbox` 困境**：
   - Chromium 为了防止恶意网页攻破渲染进程，自己内部又开了一套 **User Namespace + Seccomp + SUID 沙箱**；
   - 在普通严格加固的 Docker 容器里，因为禁用了嵌套 User Namespace 和 `CAP_SYS_ADMIN`，Chromium 直接启动报错，很多教程图省事教人加 `--no-sandbox`——**这会让浏览器直接裸奔面对公网恶意网页漏洞！**
   - **正确解法**：把浏览器 Agent 放进 **Firecracker / Kata MicroVM**（Guest 内部拥有完整独立内核，Chromium 自带多层沙箱完美原生运行，无需 `--no-sandbox`！），或使用专门支持嵌套隔离的 gVisor/受控 Seccomp 策略。
2. **`/dev/shm` 过小导致 Chromium 标签页频繁崩溃**：
   - Docker 默认只给 `/dev/shm`（POSIX 共享内存 `tmpfs`）分配 **64 MiB**，现代浏览器打开几个复杂网页瞬间耗尽触发 `Aw, Snap!` 崩溃！记得调大至 `512m`–`1g`（同时计入 `memory.max` 内）。
3. **无头图形栈隔离**：使用 `Xvfb`（虚拟帧缓冲）或无头 Wayland（`weston` / `cage`）渲染桌面，切勿把宿主机真实的 `/tmp/.X11-unix` 挂载进沙箱（X11 协议毫无窗口隔离可言，连上宿主机 X11 即可截屏和键盘记录宿主机全部窗口！）。

---

## 本章小结

- AI Agent 需要有状态、长间隙、低延迟、抗输出爆炸的执行环境，宜采用沙箱内轻量守护进程（Guest Daemon）通过 `vsock`/独立通道提供结构化 `exec` 与按需 PTY 会话。
- 务必做好 `stdout`/`stderr` 首尾截断、ANSI 清洗、UTF-8 安全解码与进程组/Cgroup 超时清场。
- 工作区同步要重点防范 `.git/hooks`、`.git/config`、符号链接穿越与 Tar Zip Slip。
- 通过「基础镜像预烘焙 + 暖池 + MicroVM 快照 + 闲时自动挂起」，可同时兼得百毫秒级冷启动与极低云资源成本。

## 自测思考题

1. 为什么给 AI Agent 做日志截断时，「只保留前 8 KB」通常远不如「保留头部 2 KB + 尾部 6 KB」好用？
2. 在设计持久化 Coding Agent 沙箱时，如果用户 10 分钟没有发消息，你会选择「直接销毁沙箱」「一直保持开机」还是「MicroVM 快照挂起落盘」？从成本与用户体验对比三者。
3. 为什么把宿主机的 `/tmp/.X11-unix` 挂进容器来跑 GUI Agent 是一个灾难级安全漏洞？

---

上一章：[第 14 章：非 Linux 环境怎么做沙箱：macOS 与 Windows 沙箱机制](../part3-sandbox-runtimes/14-cross-platform-sandboxing.md) | 下一章：[第 16 章：网络出口管控、零信任代理与凭据隔离](16-network-egress-and-secret-isolation.md)
