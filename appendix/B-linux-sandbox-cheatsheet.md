# 附录 B：Linux 沙箱排障、观测与安全审计命令速查表

遇到沙箱权限报错、资源超限、僵尸进程或网络不通时，直接按场景查阅本表。

---

## 1. 一键体检：沙箱内部安全画像自检脚本

把下面这段纯 POSIX 兼容命令放进任何 Linux 沙箱/容器里运行，3 秒看清它的隔离底裤：

```bash
sh -c '
echo "=== [Identity & Kernel] ==="
id; uname -a
echo "=== [Capabilities / NoNewPrivs / Seccomp] ==="
grep -E "^(Uid|Gid|NSpid|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp)" /proc/self/status
echo "=== [LSM Profile] ==="
cat /proc/self/attr/current 2>/dev/null || echo "(N/A)"
echo "=== [Cgroup] ==="
cat /proc/self/cgroup
echo "=== [Namespaces] ==="
ls -l /proc/self/ns/
echo "=== [Rootfs Mount Options] ==="
awk "\$5 == \"/\" {print}" /proc/self/mountinfo
echo "=== [Open FDs] ==="
ls -l /proc/self/fd/
echo "=== [Network Interfaces] ==="
ip -br addr 2>/dev/null || cat /proc/net/dev
'
```

---

## 2. 按模块高频排障命令速查

### 进程、进程树、FD 与系统调用
| 目的 | 命令 |
| :--- | :--- |
| 查看完整进程树及 PID/PGID/SID/UID | `ps -eo pid,ppid,pgid,sid,uid,stat,cmd --forest` |
| 查找僵尸进程（状态为 `Z`） | `ps -eo pid,ppid,stat,cmd | awk '$3 ~ /^Z/'` |
| 优雅终止并强杀整个进程组 | `kill -TERM -<PGID> && sleep 2 && kill -KILL -<PGID>` |
| 查看进程打开的所有 FD（排查 FD 泄漏） | `ls -la /proc/<PID>/fd/` 或 `lsof -p <PID>` |
| 追踪进程及其子进程的文件与网络系统调用 | `strace -f -e trace=file,network -s 256 <cmd>` |
| 统计命令用到的全部系统调用清单 | `strace -f -c <cmd>` |
| 查看进程环境变量（以空字节分隔） | `tr '\0' '\n' < /proc/<PID>/environ` |

### Namespaces（命名空间）
| 目的 | 命令 |
| :--- | :--- |
| 列出宿主机上当前所有活跃 Namespaces | `sudo lsns` |
| 查看某进程的全部 Namespace 编号 | `ls -la /proc/<PID>/ns/` |
| 查看 User Namespace 的 UID/GID 映射表 | `cat /proc/<PID>/uid_map /proc/<PID>/gid_map` |
| 从宿主机切入某沙箱的全部命名空间排障 | `sudo nsenter -t <HOST_PID> --all -- /bin/sh` |
| 仅切入某沙箱的网络命名空间抓包/查路由 | `sudo nsenter -t <HOST_PID> -n ip addr && sudo nsenter -t <HOST_PID> -n ss -tulnp` |
| 检查系统是否允许无特权 User Namespace | `sysctl kernel.unprivileged_userns_clone kernel.apparmor_restrict_unprivileged_userns 2>/dev/null` |

### Cgroups v2（资源配额与 OOM）
| 目的 | 命令 |
| :--- | :--- |
| 检查是否为纯 Cgroups v2 | `stat -fc %T /sys/fs/cgroup/`（输出 `cgroup2fs` 为纯 v2） |
| 查看当前进程所属 Cgroup 路径 | `cat /proc/self/cgroup` |
| 查看指定 Cgroup 的内存用量与上限 | `cat /sys/fs/cgroup/<path>/memory.current /sys/fs/cgroup/<path>/memory.max` |
| 确认进程是否被 Cgroup OOM Killer 击杀 | `cat /sys/fs/cgroup/<path>/memory.events`（看 `oom_kill` 计数） |
| 查看 CPU 使用微秒数与限流次数 | `cat /sys/fs/cgroup/<path>/cpu.stat` |
| 查看系统/Cgroup 资源压力阻塞指标（PSI） | `cat /sys/fs/cgroup/<path>/cpu.pressure /sys/fs/cgroup/<path>/memory.pressure` |
| 原子清空整个 Cgroup 内所有进程（Linux 5.14+） | `echo 1 | sudo tee /sys/fs/cgroup/<path>/cgroup.kill` |
| 暂停/恢复整个 Cgroup 内所有进程 | `echo 1 > .../cgroup.freeze` / `echo 0 > .../cgroup.freeze` |
| 无特权启动受 Cgroup 限制的命令 | `systemd-run --user --scope -p CPUQuota=100% -p MemoryMax=512M -p MemorySwapMax=0 -p TasksMax=128 -- <cmd>` |

### 文件系统、挂载树与磁盘配额
| 目的 | 命令 |
| :--- | :--- |
| 树状可视化查看当前挂载树与选项 | `findmnt -o TARGET,SOURCE,FSTYPE,OPTIONS,PROPAGATION` |
| 检查挂载传播属性与只读状态 | `cat /proc/self/mountinfo` |
| 查看磁盘空间与 **inode** 使用率（防 inode 耗尽） | `df -h` 与 `df -i` |
| 查看块设备的主次设备号（配 `io.max` 用） | `lsblk -o NAME,MAJ:MIN,SIZE,TYPE,MOUNTPOINT` |
| 查看文件系统的所有扩展属性（含 SELinux / Overlay opaque） | `getfattr -d -m - <path>` |

### Capabilities、Seccomp 与 LSM
| 目的 | 命令 |
| :--- | :--- |
| 解码 `/proc/<pid>/status` 里的 16 进制 Capability 掩码 | `capsh --decode=00000000a80425fb` |
| 查看指定进程的 Capabilities（可读名称） | `getpcaps <PID>` |
| 查看二进制文件是否带危险的 File Capabilities | `getcap /usr/bin/*` |
| 扫描镜像内所有 SUID / SGID 高危文件 | `find / -xdev -perm /6000 -ls 2>/dev/null` |
| 检查 AppArmor 加载状态与拒绝日志 | `sudo aa-status` / `sudo dmesg | grep -i apparmor` |
| 检查 SELinux 状态与拒绝日志 | `sestatus` / `sudo ausearch -m avc -ts recent` |
| 检查内核是否支持 Landlock 及 ABI 版本 | `sudo dmesg | grep -i landlock` |
| 查看内核近期 Seccomp / OOM 拦截记录 | `sudo dmesg -T | grep -E 'seccomp|Out of memory|Killed process'` |

### 网络、Socket 与防火墙
| 目的 | 命令 |
| :--- | :--- |
| 查看所有 TCP/UDP 监听端口及对应进程 | `ss -tulnp` |
| 查看所有 Unix Domain Socket（注意 `@` 开头的抽象 UDS！） | `ss -xlp` |
| 查看宿主机路由表与网卡链路 | `ip route show` / `ip -br link` |
| 查看 Bridge 端口隔离状态（防沙箱间二层互通） | `bridge -d link show` |
| 启用网桥端口隔离 | `sudo ip link set <veth-name> type bridge_slave isolated on` |
| 查看完整 `nftables` 规则集 | `sudo nft list ruleset` |
| 查看 NAT 连接跟踪表条目数与上限 | `sysctl net.netfilter.nf_conntrack_count net.netfilter.nf_conntrack_max` |

---

## 3. 常见报错 -> 根因速查表

| 沙箱内报错信息 | Top 3 常见根因 | 快速排查方向 |
| :--- | :--- | :--- |
| `Operation not permitted` (`EPERM`) | 1. 缺少 Capability；2. 被 Seccomp 拦截；3. macOS Seatbelt 拒绝 | 查 `/proc/self/status` 的 `CapEff` & `Seccomp`；宿主机查 `dmesg` 或 `strace` |
| `Permission denied` (`EACCES`) | 1. UID/GID 文件 DAC 权限不足（UserNS 映射不匹配）；2. Landlock/AppArmor/SELinux 拦截；3. `noexec` 挂载禁止直接执行 | 查 `ls -ln` 与 `id`；查 `findmnt` 是否有 `noexec`；查 `audit.log`/`dmesg` |
| `Read-only file system` (`EROFS`) | 根文件系统为 `--read-only`，程序试图写 `/root`/缓存目录/锁文件 | 给工具设置 `HOME=/tmp`、`XDG_CACHE_HOME=/tmp/.cache`、`PIP_CACHE_DIR=/tmp/pip` |
| `Killed` (Exit code `137`) | 1. 触发 Cgroup OOM Killer；2. 被外层超时 `SIGKILL` | 立刻查 `memory.events` 里的 `oom_kill` 计数 |
| `Bad system call` (Exit code `159`) | 进程触发了 Seccomp `SCMP_ACT_KILL` (`128 + SIGSYS 31 = 159`) | 查 `dmesg` 中的 `audit: type=1326 ... syscall=<NUM>` 反查是哪个系统调用 |
| `Resource temporarily unavailable` (`EAGAIN`) | 命中了 `pids.max`（线程/进程数打满或僵尸堆积） | 查 `pids.current` 与 `pids.max`；排查是否缺少 PID 1 回收僵尸进程 |
| `No space left on device` (`ENOSPC`) | 1. 磁盘/Overlay 配额满；2. `tmpfs` 满；3. **inode 耗尽**（即使 `df -h` 还有空间！） | 同时检查 `df -h` 与 `df -i` |
| `Function not implemented` (`ENOSYS`) | 沙箱 Seccomp 规则优雅屏蔽了该系统调用（如 `io_uring_setup`） | 正常安全拦截现象，确认程序是否具备降级路径 |
| Chromium 报 `Failed to move to new namespace` 或 `Aw, Snap!` | 1. 容器禁了嵌套 UserNS 导致 Chrome 自带沙箱启动失败；2. `/dev/shm` 默认 64MB 太小 | 迁移至 MicroVM 运行浏览器，并将 `/dev/shm` 扩容至 `512m`–`1g` |

---

上一篇：[附录 A：由浅入深的 12 个动手实验](A-hands-on-labs.md) | 下一篇：[附录 C：核心术语表与延伸阅读资料](C-glossary-and-references.md)
