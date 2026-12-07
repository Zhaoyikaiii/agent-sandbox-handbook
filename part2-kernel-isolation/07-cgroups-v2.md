# 第 7 章：Cgroups v2 资源限制与防 DoS

## 本章学习目标

- 理解 Cgroups（Control Groups）的核心职责：资源限额、记账、优先级调度与批量进程管控
- 理解为什么现代沙箱应全面采用 **Cgroups v2** 而非历史遗留的 Cgroups v1
- 掌握 AI Agent 沙箱最核心的五大控制项：`cpu`、`memory`、`pids`、`io` 以及 `cgroup.kill` / `cgroup.freeze`
- 理解 Linux OOM Killer、Page Cache 内存核算，以及如何在 Rootless 环境中安全委托 Cgroup

---

## 7.1 为什么 Agent 沙箱离了 Cgroups 就会被瞬间打垮？

哪怕你把 Agent 锁在最严密的 Namespaces 里，如果没有 Cgroups：
- Agent 写了个 `while True: pass` 开 32 个线程，宿主机 CPU 立刻飙到 100%，监控、SSH、同机其他 Agent 全都卡死；
- Agent 用 Pandas 加载了一个恶意解压炸弹（Zip Bomb）或死循环 `a.append('x' * 10**7)`，几秒钟吃光宿主机全部物理内存，Linux OOM Killer 随机杀掉宿主机上的数据库或网关进程；
- Agent 跑了一行 Fork 炸弹 `:(){ :|:& };:`，瞬间创建几万个进程占满全局 `pid_max`；
- Agent 循环狂写磁盘，把宿主机 NVMe 的 IOPS 打满，其他租户 I/O 延迟暴增百倍。

**Cgroups（Control Groups，控制组）** 就是 Linux 内核用来把一组进程装进「资源计量表 + 限流阀」的机制。而且它是通过前面提到的 VFS 暴露在 **`/sys/fs/cgroup/`** 目录下的——创建目录即创建 cgroup，写文件即配置限额，读文件即拿到精准监控指标！

---

## 7.2 为什么是 Cgroups v2？（告别 v1 的历史包袱）

检查当前系统是否运行在纯净的 Cgroups v2（Unified Hierarchy）：
```bash
stat -fc %T /sys/fs/cgroup/
# 输出 cgroup2fs 表示纯 Cgroups v2（Ubuntu 22.04+ / Debian 11+ / Fedora 31+ 默认）
# 输出 tmpfs 表示仍是 v1 或 hybrid 模式
```

Cgroups v2 相比 v1 的四大关键飞跃：
1. **单一统一层级树（Unified Hierarchy）**：v1 里 `cpu`、`memory`、`blkio` 各自维护一棵独立的目录树，同一个进程可能在三棵树里处于不同位置，导致异步回写磁盘 I/O（Buffered Write）根本算不到对应容器头上！v2 把所有控制器统一到同一棵树，**完美实现了脏页回写（Writeback）与磁盘 I/O 的精准归属**。
2. **无内部进程规则（No Internal Process Constraint）**：在 v2 树里，除了根节点外，**只有叶子节点可以放进程，非叶子节点只能做控制器分发**，彻底消除了父子节点进程竞争配额的语义混乱。
3. **天然支持安全委托（Safe Delegation）**：配合 systemd 与 User Namespace，普通非特权用户也能安全管理自己名下子树的 Cgroup 限额，且不可能突破父级上限。
4. **新增杀手级运维特性**：`cgroup.kill`（原子杀光整组进程）、`memory.high`（柔性内存限流）、`PSI`（压力阻塞信息指标）。

```text
/sys/fs/cgroup/                              (Root Cgroup)
 ├── cgroup.controllers                       (可用控制器: cpu memory io pids)
 ├── cgroup.subtree_control                   (向子目录开启哪些控制器: +cpu +memory +pids +io)
 └── agent-sandboxes.slice/                   (总池限额: 如所有沙箱总内存不超过 32GB)
      ├── cgroup.subtree_control              (+cpu +memory +pids +io)
      ├── sandbox-001/                        (叶子节点: Agent 任务 1)
      │    ├── cgroup.procs                   (放入该沙箱的所有 PID)
      │    ├── cpu.max                        ("100000 100000" = 1 核)
      │    ├── memory.max                     ("1073741824" = 1 GiB 硬上限)
      │    ├── memory.swap.max                ("0" = 禁用 Swap)
      │    ├── pids.max                       ("256" = 最多 256 个进程/线程)
      │    └── cgroup.kill                    (写入 1 瞬间清剿全部进程)
      └── sandbox-002/                        (叶子节点: Agent 任务 2)
```

---

## 7.3 AI Agent 沙箱必配的五大 Cgroups v2 控制项

### 1. CPU 限制（`cpu.max` 与 `cpu.weight`）
- **`cpu.max`（硬限额，CFS Bandwidth Control）**：格式为 `$MAX $PERIOD`（单位微秒）。
  - 例如 `100000 100000` 表示每 100ms 周期最多消耗 100ms CPU 时间（= **1.0 vCPU**）；
  - 例如 `200000 100000` 表示最多 **2.0 vCPU**；
  - 例如 `50000 100000` 表示 **0.5 vCPU**。
- **`cpu.weight`（相对权重，1–10000，默认 100）**：当宿主机 CPU 发生争抢时按权重分配；空闲时可弹性用满至 `cpu.max`。
- **监控指标 `cpu.stat`**：`usage_usec`（累计耗时，可用于 Agent 计费！）、`nr_throttled`（被限流次数，用来判断沙箱是不是 CPU 给太小了）。

### 2. 内存限制与 OOM 治理（`memory.*`）
这是 Agent 沙箱里**最容易踩坑**的维度，核心文件如下：

| 文件 | 含义 | 推荐配置策略 |
| :--- | :--- | :--- |
| `memory.max` | **硬上限**。突破且无法回收时，触发 **Cgroup 级 OOM Killer**（只杀这个沙箱里的进程，绝不连累宿主机！） | 按套餐设置，如 `512M` / `2G` |
| `memory.high` | **柔性节流线**。超过此值不会立刻 OOM，而是内核强制减慢该沙箱的内存分配并积极回收缓存 | 设为 `memory.max` 的 85%–90%，给突发峰值缓冲 |
| `memory.swap.max` | 允许使用的 Swap 上限 | **强烈建议设为 `0`！** 否则沙箱撑爆内存后会狂刷宿主机 Swap 磁盘导致全局 IO 瘫痪 |
| `memory.oom.group` | 设为 `1` 时，一旦该 cgroup 触发 OOM，内核直接杀光该 cgroup 内**全部进程** | **强烈建议设为 `1`！** 避免只杀掉一个子进程留下状态损坏的半残沙箱 |
| `memory.events` | 记录 `high`、`max`、`oom`、`oom_kill` 次数 | Agent Runner 捕获非零退出码（137）后读此文件，即可精准告诉用户「沙箱因超内存被终止」！ |

> **特别注意**：Cgroups v2 的 `memory.current` 包含**匿名内存（进程堆/栈）+ Page Cache（文件读写缓存）+ `tmpfs` 内存 + 内核对象（如 dentry/inode/socket 缓冲区）**。如果 Agent 往 `/tmp`（tmpfs）写入 500MB，它会立刻吃掉 500MB 的 `memory.max` 额度！

### 3. 进程与线程数限制（`pids.max`）— 终结 Fork 炸弹
- Linux 内核里，每个线程在调度层也是一个任务（Task），同样消耗 `pids.max` 配额！
- **注意语言运行时特性**：Go / Java / Node.js（libuv + V8 worker）/ Rust（Tokio）/ Python（OpenBLAS / PyTorch 多线程）启动后往往自己就拉起几十个线程！
  - 如果 `pids.max` 设得太小（比如 `16`），连 JVM 或 `npm install` 都会直接崩溃；
  - 通常通用 Coding Agent 沙箱设为 **`128` ~ `512`**（并配合 `OMP_NUM_THREADS=2` 等环境变量限制科学计算库盲目按宿主机核数开几十个线程）。

### 4. 磁盘 I/O 限流（`io.max`）
按块设备主次设备号（`MAJOR:MINOR`，可通过 `lsblk` 查看）限制读写吞吐与 IOPS：
```bash
# 限制设备 259:0 (如 nvme0n1) 读 50MB/s、写 20MB/s、读写各 1000 IOPS
echo "259:0 rbps=52428800 wbps=20971520 riops=1000 wiops=1000" > /sys/fs/cgroup/agent-sandboxes.slice/sandbox-001/io.max
```

### 5. 原子清场、冻结挂起与压力观测（`cgroup.kill` / `cgroup.freeze` / PSI）
- **`cgroup.kill`（Linux 5.14+）**：写入 `1` 瞬间无条件杀死整个 cgroup 树下所有进程，哪怕进程在疯狂 fork 或自己调了 `setsid()`，彻底消除任务超时残留进程问题。
- **`cgroup.freeze`**：写入 `1` 可以瞬间**冻结**整个沙箱里的全部进程（不再占用任何 CPU 周期，同时保留完整内存现场），写入 `0` 毫秒级解冻恢复！这在「Agent 等待 LLM 思考的 5–30 秒间隙里释放宿主机 CPU」或「制作一致快照（CRIU）」时非常有用。
- **PSI（Pressure Stall Information）**：读取 `cpu.pressure`、`memory.pressure`、`io.pressure` 可量化沙箱因资源竞争被阻塞的时间占比（`some avg10=...`），是调度器决定是否把沙箱迁移到低负载节点的重要信号。

---

## 7.4 实战：30 秒用原生 Cgroups v2 打造一个防 DoS 牢笼

### 方式一：Root 权限直接操作 `/sys/fs/cgroup`（看清本质）
```bash
# 1. 确保父级启用了所需控制器
echo "+cpu +memory +pids" | sudo tee /sys/fs/cgroup/cgroup.subtree_control

# 2. 创建沙箱专属 cgroup
sudo mkdir -p /sys/fs/cgroup/agent-demo

# 3. 写入配额：0.5 核 CPU、128 MiB 内存、禁 Swap、最多 64 个进程/线程、OOM 时整组终止
echo "50000 100000" | sudo tee /sys/fs/cgroup/agent-demo/cpu.max
echo "134217728"    | sudo tee /sys/fs/cgroup/agent-demo/memory.max
echo "0"            | sudo tee /sys/fs/cgroup/agent-demo/memory.swap.max
echo "1"            | sudo tee /sys/fs/cgroup/agent-demo/memory.oom.group
echo "64"           | sudo tee /sys/fs/cgroup/agent-demo/pids.max

# 4. 把当前子 Shell 放进 cgroup 并测试内存超限
sudo bash -c 'echo $$ > /sys/fs/cgroup/agent-demo/cgroup.procs && exec python3 -c "x = bytearray(200*1024*1024)"'
# 结果：立刻被 OOM Killer 终止 (Exit 137 / Killed)，宿主机安然无恙！

# 5. 查看精准的 OOM 事件记录
cat /sys/fs/cgroup/agent-demo/memory.events
# oom 1 / oom_kill 1 / oom_group_kill 1

# 6. 清理空 cgroup
sudo rmdir /sys/fs/cgroup/agent-demo
```

### 方式二：无特权普通用户使用 `systemd-run --user`（Rootless 生产推荐！）
普通本地 Coding Agent 不想用 `sudo`，如何给沙箱套上 Cgroups v2 限制？现代 Linux 桌面/服务器自带用户级 systemd 委托：
```bash
systemd-run --user --scope \
  -p CPUQuota=100% \
  -p MemoryMax=1G \
  -p MemorySwapMax=0 \
  -p TasksMax=256 \
  -- bwrap ... /bin/bash
```
这一条命令无需 root，就能把任意沙箱进程装进受内核强制执行 CPU/内存/PID 限额的独立 cgroup 中。

---

## 7.5 容易忽略的 Cgroups 盲区：磁盘空间限制

读完上面你会发现一个重要事实：**Cgroups v2 限制的是磁盘 I/O 速率（`io.max`），它并不限制磁盘总占用容量（Disk Space Quota）！**

如果 Agent 执行 `dd if=/dev/zero of=/workspace/big.bin bs=1M count=50000`，即使有 `io.max`，它依然可以慢慢把宿主机整块硬盘写爆！
如何彻底解决沙箱的**磁盘空间配额**问题？请参阅 [第 8 章：OverlayFS 与磁盘空间配额](08-unionfs-and-rootfs.md)。

---

## 本章小结

- Cgroups v2 通过统一层级树解决资源限额与防 DoS 问题，是保护宿主机与多租户公平性的刚性底线。
- 每个 Agent 沙箱至少应配置 `cpu.max`、`memory.max`、`memory.swap.max=0`、`memory.oom.group=1`、`pids.max` 与 `io.max`。
- `cgroup.kill` 提供了原子清场能力，`cgroup.freeze` 提供了毫秒级暂停/恢复能力，而 `memory.events` 能准确区分普通崩溃与 OOM 终止。
- Cgroups 不管磁盘总容量限额，必须配合文件系统层配额或独立块设备一起使用。

## 自测思考题

1. 为什么 AI Agent 沙箱几乎总是建议把 `memory.swap.max` 设为 `0`？如果不设为 `0` 在多租户宿主机上会发生什么？
2. 为什么说在沙箱里设置了 `pids.max=32` 可能导致正常的 Node.js 或 Python PyTorch 任务莫名其妙启动失败？
3. 当你监控到 Agent 命令返回退出码 `137` 时，如何判断它是「被 Runner 超时 `SIGKILL`」还是「触发了 Cgroup OOM Killer」？

---

上一章：[第 6 章：Linux Namespaces 全解](06-namespaces.md) | 下一章：[第 8 章：chroot、pivot_root、OverlayFS 与只读根文件系统](08-unionfs-and-rootfs.md)
