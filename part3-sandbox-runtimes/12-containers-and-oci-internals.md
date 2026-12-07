# 第 12 章：容器到底是什么：Docker、containerd、runc 与 OCI 规范

## 本章学习目标

- 彻底破除「容器是轻量虚拟机」的误解，看清容器底层其实就是**第二篇全部 Linux 内核原语的标准化封装**
- 理解现代容器运行时的完整调用链：`docker CLI -> dockerd -> containerd -> containerd-shim -> runc`
- 读懂 **OCI Runtime Spec (`config.json`)** 与 **OCI Image Spec** 的核心结构
- 学会识别默认 Docker 配置的安全漏洞，并掌握**生产级加固 Docker Agent 沙箱模板**与 **Rootless 容器**原理

---

## 12.1 戳破滤镜：容器在 Linux 内核眼里根本不存在

如果你去翻遍整个 Linux 内核源码，你找不到一个叫 `struct container` 的结构体。

**所谓「容器（Container）」，只是用户态工具用第二篇学过的那些内核原语拼接出来的一个隔离进程**：
- 用 **Namespaces** 隔开视野；
- 用 **Cgroups v2** 锁死资源配额；
- 用 **OverlayFS + `pivot_root`** 把 OCI 镜像层拼成独立根文件系统；
- 用 **Capabilities + `no_new_privs` + Seccomp + AppArmor/SELinux** 压缩权限与攻击面。

因此，容器进程在宿主机上依然是一个**普通的 Linux 进程**——你在宿主机上运行 `ps aux`，就能直接看到容器里的 Python 或 Bash 进程，并且它们与宿主机共享同一个 Linux 内核。

---

## 12.2 现代容器引擎的全链路拆解

当你执行一条 `docker run python:3.12 python3 app.py` 时，幕后并不是一个单体程序包办一切，而是优雅的分层架构：

```text
┌────────────┐  REST API   ┌─────────┐    gRPC     ┌────────────┐
│ docker CLI │────────────►│ dockerd │────────────►│ containerd │
└────────────┘             └─────────┘             └─────┬──────┘
                           (镜像构建/网络/卷管理)          │ 管理镜像拉取、Snapshotter(OverlayFS)
                                                         │ 启动独立守护垫片
                                                         ▼
                                              ┌────────────────────────┐
                                              │ containerd-shim-runc-v2│ ◄── 每个容器一个 Shim
                                              └──────────┬─────────────┘     接管 stdio/PTY、退出码、
                                                         │ 调用一次即退出!    做 Subreaper，升级 dockerd
                                                         ▼                   不影响运行中的沙箱!
                                                   ┌──────────┐
                                                   │   runc   │ (OCI 低级运行时: 调 clone/pivot_root/seccomp)
                                                   └────┬─────┘
                                                        │ execve 后 runc 自己退出
                                                        ▼
                                              ┌────────────────────┐
                                              │  容器内 PID 1 进程   │ (如 tini -> Agent Shell)
                                              └────────────────────┘
```

### 为什么这个分层对 AI Agent 平台工程师很重要？
1. **可插拔的运行时层（Runtime Abstraction）**：因为 `containerd` 与底层之间由 **OCI 标准**解耦，你可以在不动上层调度代码的情况下，把底层的 `runc` 一键替换成 **`runsc`（gVisor）** 或 **`kata-runtime`（Kata MicroVM）**！
2. **跳过 Docker 直接对接 `containerd` / `runc` / `crun`**：在高密度 Agent 沙箱平台中，往往去掉 `dockerd` 这一层，直接用 Go/Rust 调 `containerd` API，或者用 C 语言编写的更轻更快的 OCI 运行时 **`crun`**（比 Go 写的 `runc` 内存占用更低、冷启动快数倍！）。

---

## 12.3 OCI 规范：镜像与 `config.json`

由 Open Container Initiative（OCI）制定的两大核心标准统一了整个容器生态：

1. **OCI Image Spec（镜像规范）**：
   - 镜像本质上是一堆**内容寻址（SHA-256 哈希）的只读 `.tar.gz`/`.tar.zst` 文件系统分层包** + 一个描述各层顺序的 `manifest.json` + 一个描述环境变量/入口命令的 `image config.json`；
   - 启动容器时，Snapshotter 将这些层解压后依次作为 OverlayFS 的 `lowerdir` 叠加，并在最顶层分配该容器独享的可写 `upperdir`。
2. **OCI Runtime Spec（运行时规范，`config.json`）**：
   - `runc` 不懂镜像也不懂网络，它只认一个目录（OCI Bundle）：里面放一个解压好的 `rootfs/` 和一个描述所有 Linux 隔离参数的 `config.json`！
   - 看一眼 `config.json` 的关键字段，你会发现全是老熟人：
     ```json
     {
       "ociVersion": "1.0.2",
       "process": {
         "user": { "uid": 1000, "gid": 1000 },
         "noNewPrivileges": true,
         "capabilities": { "bounding": [], "effective": [], "permitted": [], "inheritable": [] }
       },
       "root": { "path": "rootfs", "readonly": true },
       "linux": {
         "namespaces": [
           { "type": "pid" }, { "type": "network" }, { "type": "ipc" },
           { "type": "uts" }, { "type": "mount" }, { "type": "cgroup" }
         ],
         "resources": {
           "memory": { "limit": 536870912, "swap": 536870912 },
           "pids": { "limit": 128 },
           "cpu": { "quota": 100000, "period": 100000 }
         },
         "maskedPaths": ["/proc/kcore", "/proc/keys", "/proc/sched_debug", "/sys/firmware"],
         "readonlyPaths": ["/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"]
       }
     }
     ```
   - （注意：Docker/OCI 参数里的 `memory.swap` 表示 **Memory + Swap 总和**，所以设为与 `memory.limit` 相等才代表「禁用 Swap」！）

---

## 12.4 为什么「裸 `docker run`」绝不能直接拿来跑不可信 Agent？

很多开发者以为把 Agent 塞进 `docker run -it python:3.12 bash` 就高枕无忧了。让我们逐项给默认 Docker 体检：

| 检查项 | 默认 `docker run` 状态 | 存在的安全风险 |
| :--- | :--- | :--- |
| **运行用户** | `UID 0 (root)` | 若未开 UserNS 映射，与宿主机 UID 0 等同；一旦挂载失误可直接改宿主机 root 文件 |
| **Capabilities** | 保留 **14 项**（含 `CAP_NET_RAW`, `CAP_MKNOD`, `CAP_DAC_OVERRIDE`） | 可伪造网络包嗅探、创建设备节点、增大内核攻击面 |
| **Rootfs 可写性** | **全局可写** | Agent 可篡改系统工具，且默认无 `upperdir` 容量限制可写爆宿主机磁盘 |
| **资源限额** | **CPU / 内存 / PID 全部无限制！** | 一行 Fork 炸弹或死循环分配内存直接拖垮整台宿主机 |
| **网络出口** | 默认接入 `docker0` 桥并 NAT 直通外网与宿主机内网 | 可直接外泄数据、扫描内网数据库、请求云元数据 `169.254.169.254` |
| **PID 1 回收** | 默认无 init 进程 | 后台子进程堆积成僵尸、忽略 `SIGTERM` |
| **隔离内核** | 与宿主机共享内核 | 面对恶意多租户代码，存在内核零日漏洞逃逸风险 |

### 生产级加固后的 Docker Agent 沙箱启动模板

如果在单租户、本地开发或低风险受控环境中使用 Docker 作为 Agent 沙箱，**至少应做到以下加固基线**：

```bash
docker run --rm \
  --init \
  --user 1000:1000 \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --security-opt=seccomp=/etc/agent-sandbox/seccomp-strict.json \
  --network=none \
  --cpus="1.0" \
  --memory="512m" \
  --memory-swap="512m" \
  --pids-limit=128 \
  --ulimit nofile=256:256 \
  --ulimit fsize=67108864:67108864 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m \
  --mount type=bind,src=/srv/agent-jobs/job-42,dst=/workspace,bind-propagation=rprivate \
  -w /workspace \
  my-agent-python:3.12 \
  python3 main.py
```

> **永远不要做的 3 个自杀操作**：
> 1. 绝不加 `--privileged`（等价于给全部 41 项 Capabilities + 宿主机全部 `/dev` 设备 + 关掉 Seccomp/AppArmor，**隔离彻底归零**！）；
> 2. 绝不挂载 `-v /var/run/docker.sock:/var/run/docker.sock`（拿到 Docker Socket 只需一句话启动一个挂载宿主机 `/` 的特权容器，**3 秒彻底接管宿主机 root**！）；
> 3. 绝不加 `--network=host` 或 `--pid=host`。

---

## 12.5 Rootless 容器与 UserNS 重映射

传统 Docker 的一大架构痛点在于 **`dockerd` 守护进程本身以宿主机 root 权限运行**。哪怕容器内用了 `--user 1000`，只要 `dockerd` 或 `runc` 在准备容器时发生路径/符号链接漏洞（如历史上多次出现的容器逃逸 CVE），宿主机 root 就可能失守。

业界对此有三种进阶演进方案：
1. **Rootless Docker / Rootless Podman**：
   - 整个容器引擎（包括守护进程和容器进程）全部运行在宿主机**普通非特权用户**的 User Namespace 中；
   - 结合 `pasta` / `slirp4netns` 处理网络，Linux 5.11+ 已原生支持无特权内核 OverlayFS（无需慢速 `fuse-overlayfs`）；
   - **Podman** 更是采用「无守护进程（Daemonless）」的直接 fork/exec 模型，与 systemd 用户服务无缝融合，非常适合做单机多隔离 Agent 运行器。
2. **Per-Container UserNS 与 ID-Mapped Mounts（Linux 5.12+）**：
   - 早期启用 UserNS 重映射有个极大痛点：宿主机挂载进来的目录文件属主是 `1000`，进到 UserNS 里映射成了 `nobody (65534)` 导致无法读写，不得不把整份目录 `chown -R` 一遍，极其缓慢。
   - Linux 5.12 引入的 **ID-Mapped Mounts** 在内核挂载层零拷贝、零 `chown` 地动态映射文件 UID/GID，彻底扫清了为每个 Agent 容器分配独立 UserNS（互不重叠宿主机 UID 段）的最后一道性能障碍！

---

## 本章小结

- 容器不是虚拟机，而是由 `containerd` + `runc`/`crun` 按 OCI 规范自动编排好的 Namespaces + Cgroups + OverlayFS + 安全策略组合。
- 默认配置的 `docker run` 安全防线极弱；用于 Agent 时必须实施「非 root + `--cap-drop=ALL` + `no-new-privileges` + `--read-only` + `--network=none` + 严格 Cgroups 配额 + `--init`」基线加固。
- 严禁对不可信 Agent 开放 `--privileged`、`docker.sock` 挂载或 `--pid=host`/`--network=host`。
- Rootless 容器与 ID-Mapped Mounts 进一步消除宿主机 root 风险，但仍共享同一个 Linux 内核——若需抵御未知内核漏洞与强多租户隔离，请继续进入第 13 章！

## 自测思考题

1. 为什么 `containerd` 和 `runc` 之间要多设计一个 `containerd-shim` 进程？它解决了哪三个核心问题？
2. 为什么挂载 `/var/run/docker.sock` 给一个非 root 的 Agent 容器，等价于直接把宿主机的 root 权限拱手相让？
3. 在上面给出的加固 `docker run` 命令中，`--memory="512m" --memory-swap="512m"` 代表允许多大 Swap？如果只写 `--memory="512m"` 而不写 `--memory-swap`，Docker 默认会给多大 Swap？

---

上一章：[第 11 章：动手拆解：从零拼装一个 Linux 沙箱](11-diy-linux-sandbox-from-scratch.md) | 下一章：[第 13 章：强隔离架构：gVisor、Firecracker、Kata Containers 与 Wasm/WASI](13-strong-isolation-gvisor-kata-firecracker.md)
