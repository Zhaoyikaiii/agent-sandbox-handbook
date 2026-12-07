# 第 9 章：Linux Capabilities、`PR_SET_NO_NEW_PRIVS` 与最小权限原则

## 本章学习目标

- 理解 Linux 为什么要将传统「全能 root」拆分为 41 项细粒度的 **Capabilities**
- 掌握进程的五大能力集（Effective / Permitted / Inheritable / Bounding / Ambient）及其位图解码方法
- 识别最危险的 10 个高危 Capability，理解为什么 **Docker 默认保留的 14 项能力对 Agent 沙箱仍嫌太多**
- 彻底理解 **`PR_SET_NO_NEW_PRIVS`** 如何永久锁死提权路径，并为 Seccomp / Landlock 铺路

---

## 9.1 拆分全能上帝：什么是 Linux Capabilities？

早期 Unix 的特权模型极其粗暴——只有两种人：`UID = 0`（无所不能的 root）和 `UID != 0`（普通用户）。这带来一个巨大的安全隐患：像 `ping` 这样只需要发 ICMP 包的小工具，为了拿到原始套接字权限，被迫设置 SUID root；一旦它出现缓冲区溢出漏洞，攻击者就直接拿到了整台机器的最高权限。

为了贯彻**最小权限原则（Principle of Least Privilege）**，Linux 把原本属于 root 的全部特权拆分成了 **41 项独立的权限位（Capabilities）**（截至 Linux 6.x，编号 `0` 到 `40`）：
- 想绑定 `< 1024` 特权端口？只需要 `CAP_NET_BIND_SERVICE`；
- 想发 ICMP 包？只需要 `CAP_NET_RAW`；
- 想修改系统时钟？只需要 `CAP_SYS_TIME`；
- 想追踪其他进程？只需要 `CAP_SYS_PTRACE`。

对于运行不可信代码的 **AI Agent 沙箱** 而言，核心结论异常简单粗暴：

> **AI Agent 执行常规代码、测试、编译、数据处理，需要多少项 Capabilities？答案是：0 项！（`--cap-drop=ALL`）**

---

## 9.2 看懂 `/proc/self/status` 里的五大能力集

还记得第 2 章里我们在 `/proc/self/status` 中看到的五条 `Cap*` 十六进制掩码吗？现在你就能彻底看懂它们：

| 缩写 | 全称 | 作用（用「门禁卡」类比） |
| :--- | :--- | :--- |
| **`CapEff`** | **Effective（有效集）** | **当前真正生效的权限**。内核每次做权限检查时，只看这一栏！ |
| **`CapPrm`** | **Permitted（许可集）** | **你能激活的权限上限**。进程可以临时关闭某项 `Eff`，之后从 `Prm` 重新启用；但一旦从 `Prm` 丢弃就永远找不回来了。 |
| **`CapInh`** | **Inheritable（可继承集）** | 跨 `execve()` 传递给具有相应文件能力（File Capabilities）的新程序的能力。 |
| **`CapBnd`** | **Bounding（边界集）** | **全局天花板！** 即使执行了 SUID root 或带 File Capabilities 的二进制，也绝不可能获得超出 `CapBnd` 之外的能力！**沙箱必须清空它！** |
| **`CapAmb`** | **Ambient（环境集）** | 允许普通不带 File Capabilities 的程序跨 `execve()` 继承某些能力（沙箱中必须为空 `0`）。 |

### 实战解码：把 16 进制变成人话

用 `capsh --decode=<hex>` 即可一键解码 `/proc/self/status` 里的能力掩码：
```bash
# 查看当前进程全部能力集
grep ^Cap /proc/self/status

# 示例：解码 Docker 默认容器的 CapEff (00000000a80425fb)
capsh --decode=00000000a80425fb
# 输出：
# 0x00000000a80425fb=cap_chown,cap_dac_override,cap_fowner,cap_fsetid,
# cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,
# cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
```
而一个彻底加固的 AI Agent 沙箱，它应该长这样：
```text
CapInh: 0000000000000000
CapPrm: 0000000000000000
CapEff: 0000000000000000
CapBnd: 0000000000000000   # 连天花板都清空！
CapAmb: 0000000000000000
```

---

## 9.3 高危 Capability 排行榜（为什么绝不能乱给？）

在容器与沙箱逃逸史上，绝大多数「配置失误型逃逸」都源于错误赋予了下面这些高危 Capability：

| Capability | 真实威力 | 典型逃逸或攻击路径 |
| :--- | :--- | :--- |
| **`CAP_SYS_ADMIN`** | **事实上的全能 root（包含上百个杂项内核特权）** | 允许 `mount`（如挂载宿主机块设备或 cgroupfs `release_agent`）、`unshare`、`bpf` 部分功能、修改关键系统配置。**给了它几乎等于没隔离！** |
| **`CAP_SYS_PTRACE`** | 调试/读写任意进程内存 | 若共享 PID Namespace，可直接向宿主机高权限进程注入 Shellcode；即便在容器内也可绕过部分进程隔离。 |
| **`CAP_SYS_MODULE`** | 向宿主机内核加载/卸载内核模块（`.ko`） | 直接把恶意代码载入 Ring 0 内核态，瞬间彻底接管宿主机！ |
| **`CAP_DAC_READ_SEARCH`** | 绕过所有文件读权限与目录搜索权限检查 | 结合 `open_by_handle_at()` 系统调用暴力枚举 inode 句柄，可**直接穿透容器读取宿主机任意文件**（著名 Shocker 逃逸！） |
| **`CAP_DAC_OVERRIDE`** | 绕过所有文件读/写/执行权限检查 | 可修改本不该修改的系统文件，常被用作组合提权跳板。 |
| **`CAP_NET_ADMIN`** | 配置网卡、路由表、防火墙、混杂模式嗅探 | 修改网络路由绕过出口限制、劫持流量、触发大量 `netfilter`/`nftables` 内核漏洞。 |
| **`CAP_NET_RAW`** | 创建 Raw Socket 与 Packet Socket | 伪造 IP/ARP 包发起 ARP 欺骗、嗅探同网段其他沙箱流量（Docker 默认居然给了它！）。 |
| **`CAP_BPF` / `CAP_PERFMON`** | 加载 eBPF 程序 / 性能监控 | 内核 eBPF 验证器历史漏洞频发，且具备窥探内核状态能力。 |
| **`CAP_MKNOD`** | 创建字符/块设备节点 | 配合其他条件可创建指向宿主机硬盘的块设备文件（Docker 默认也给了它！）。 |
| **`CAP_SYS_CHROOT`** | 调用 `chroot` | 可用于辅助逃脱不完整的 chroot 限制或绕过旧路径约束。 |

注意上面的表格：**默认不加参数的 `docker run` 居然给了 `CAP_NET_RAW`、`CAP_MKNOD`、`CAP_DAC_OVERRIDE`、`CAP_SETUID`、`CAP_SETGID`、`CAP_CHOWN` 等整整 14 项能力！**
对于运行不可信代码的 AI Agent 沙箱，务必先执行 **`--cap-drop=ALL`**（清空全部 41 项），再以非零普通用户（`--user 1000:1000`）启动！

---

## 9.4 `PR_SET_NO_NEW_PRIVS`：给权限加上「只减不增」的棘轮锁

假设你已经把沙箱进程的 UID 降成 `1000`，也把所有 Capabilities 清零了，还有一个漏网之鱼怎么办？
如果镜像里恰好遗留了一个带有 **SUID root** 权限位的二进制文件（例如 `/usr/bin/sudo`、`/usr/bin/passwd`、`mount` 或某个带 File Capabilities 的工具），沙箱内的低权限进程调用 `execve()` 运行它时，内核默认会**重新把特权提上去**！

Linux 3.5 引入了一个极其优雅的单向安全锁：**`prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`**。

### 开启 `NoNewPrivs` 后的三大铁律
1. **单向不可逆（Ratchet）**：一旦设为 `1`，当前进程及其未来 `fork`/`execve` 出来的**所有子孙进程**永远无法再将其改回 `0`！
2. **彻底废除 SUID / SGID 与 File Capabilities**：无论执行镜像里的哪个程序，内核都会彻底忽略 SUID/SGID 位和文件能力，进程**绝不可能通过 `execve` 获得比父进程更高的任何权限**。
3. **无特权进程加载 Seccomp / Landlock 的法定前提**：为什么内核强制要求普通用户在装 Seccomp-BPF 过滤器或 Landlock 规则前必须先设置 `PR_SET_NO_NEW_PRIVS`？
   - 防止经典 **「Confused Deputy（糊涂代理人）」攻击**：如果没有这条规定，恶意普通用户可以先装一个 Seccomp 规则让 `setuid()` 静默失败或篡改某个检查，然后再去 `execve` 一个 SUID root 程序（例如 `sendmail` 或 `sudo`），诱使该 SUID 程序在跳过降权的情况下以 root 身份继续执行后续逻辑！
   - 强制先打开 `NO_NEW_PRIVS` 后，SUID 彻底失效，也就彻底堵死了这类攻击。

在 Docker 中开启它极其简单：
```bash
docker run --security-opt=no-new-privileges:true --cap-drop=ALL --user 1000:1000 ...
```
验证是否生效：
```bash
grep NoNewPrivs /proc/self/status
# 输出：NoNewPrivs:     1
```

---

## 本章小结

- Capabilities 将传统全能 root 拆分为 41 项独立权限；AI Agent 沙箱应遵循「全部丢弃（`CAP_DROP_ALL`）+ 非 root 运行」的黄金原则。
- 审计沙箱时应确认 `/proc/self/status` 中的 `CapEff`、`CapPrm`、`CapBnd`、`CapAmb` 均为全零。
- `CAP_SYS_ADMIN`、`CAP_SYS_PTRACE`、`CAP_SYS_MODULE`、`CAP_DAC_READ_SEARCH`、`CAP_NET_ADMIN` 等高危能力绝不能授予不可信 Agent 沙箱。
- 务必开启 `PR_SET_NO_NEW_PRIVS`（`no-new-privileges:true`），彻底废除 SUID/SGID 提权路径，并为加载 Seccomp 与 Landlock 做好前置准备。

## 自测思考题

1. 为什么在沙箱中除了清空 `CapEff` 和 `CapPrm` 外，还必须清空 `CapBnd`（Bounding Set）并开启 `PR_SET_NO_NEW_PRIVS`？
2. 为什么普通无特权用户想给自己的子进程加载 Seccomp-BPF 过滤器时，Linux 内核强制要求先调用 `prctl(PR_SET_NO_NEW_PRIVS, 1)`？
3. 在你的本地 Docker 中运行 `docker run --rm alpine grep ^Cap /proc/self/status` 与 `docker run --rm --cap-drop=ALL --security-opt=no-new-privileges alpine grep -E '^(Cap|NoNewPrivs)' /proc/self/status`，对比两者的输出差异。

---

上一章：[第 8 章：chroot、pivot_root、OverlayFS 与只读根文件系统](08-unionfs-and-rootfs.md) | 下一章：[第 10 章：系统调用过滤与强制访问控制：Seccomp-BPF、Landlock 与 LSM](10-seccomp-and-lsm.md)
