# 第 4 章：文件系统、inode、挂载树、DAC 权限与特权边界

## 本章学习目标

- 理解 Linux 文件系统的核心数据结构：dentry、inode 与数据块，以及硬链接与符号链接的本质区别
- 识别符号链接穿越（Symlink Traversal）与 TOCTOU 竞争条件这两类 Agent 沙箱高频文件漏洞
- 理解挂载树（Mount Tree）、Bind Mount、挂载传播（Mount Propagation）与 `tmpfs` 的内存陷阱
- 掌握 DAC 权限模型、特殊权限位（SUID/SGID/Sticky）、真实/有效 UID 以及文件描述符泄漏（FD Leak）隐患

---

## 4.1 目录项（dentry）、inode 与链接：文件名不是文件本身

在 Linux 里，**文件名**和**文件内容**是分离存储的：

```text
目录项 (dentry)                  索引节点 (inode #84210)             磁盘数据块
┌───────────────────┐          ┌─────────────────────────┐        ┌───────────────┐
│ "app.py"   ───────┼─────────►│ 类型: 普通文件           │───────►│ print("hi")   │
└───────────────────┘          │ 权限: 0644 (rw-r--r--)  │        └───────────────┘
┌───────────────────┐          │ 属主: uid=1000 gid=1000 │
│ "hardlink" ───────┼─────────►│ 链接计数 (nlink): 2      │
└───────────────────┘          │ 大小 / mtime / 块指针    │
                               └─────────────────────────┘
┌───────────────────┐
│ "symlink"  ───────┼─────────► 内容只是一段路径字符串: "/etc/shadow"
└───────────────────┘           (inode #90112, 类型: 符号链接)
```

### 硬链接（Hard Link）与符号链接（Symbolic Link）的安全差异

| 特性 | 硬链接 (`ln a b`) | 符号链接 (`ln -s target link`) |
| :--- | :--- | :--- |
| 本质 | 多个目录项指向**同一个 inode** | 独立 inode，文件内容是目标路径字符串 |
| 能否跨文件系统/挂载点 | **不能**（inode 编号仅在单文件系统内唯一） | **可以**，甚至可以指向不存在的路径 |
| 能否指向目录 | 禁止普通用户创建（防成环） | **可以** |
| 沙箱常见攻击 | 将高权限/只读外层文件硬链接到工作区（受内核 `fs.protected_hardlinks=1` 缓解） | **最常见的沙箱文件越权手法！** |

### Agent 场景高频漏洞：符号链接穿越与 TOCTOU

假设你写了一个「宿主机文件读写工具」，只允许 Agent 读写 `/workspace` 目录，并写了这样一段看似严谨的代码：
```python
# 危险示范！
target = os.path.abspath(os.path.join("/workspace", user_path))
assert target.startswith("/workspace/")
data = open(target).read()
```
这段代码如何被攻破？
1. **纯字符串路径穿越**：如果用 `startswith("/workspace")` 忘了末尾斜杠，`/workspace-secret/key` 直接绕过！
2. **符号链接绕过**：Agent 在沙箱里先执行 `ln -s /etc/passwd /workspace/readme.txt`（或 git 仓库里自带恶意符号链接）。`os.path.abspath` **不会解析符号链接**，于是断言通过，`open()` 直接读出了宿主机敏感文件！
3. **TOCTOU（Time-of-Check to Time-of-Use）竞态攻击**：即便你改用了 `os.path.realpath()` 先检查再 `open()`，在检查完成到真正 `open()` 的几微秒之间，沙箱里的并发后台进程把 `/workspace/doc` 从普通文件瞬间 `rename` 成指向 `/etc/shadow` 的符号链接，依然成功越权！

**正确防御方式**：
- 最根本：**不要依赖用户态路径字符串校验**，而是把进程直接放进独立 Mount Namespace（看不到宿主机其他目录）；
- 若必须在宿主机侧操作不可信目录（如文件同步/提取产物），使用 Linux 5.6+ 的 **`openat2()` 配合 `RESOLVE_BENEATH` / `RESOLVE_NO_SYMLINKS` / `RESOLVE_IN_ROOT`** 标志，由内核在解析路径时原子级阻止逃出根目录，并逐级配合 `O_NOFOLLOW`。

---

## 4.2 挂载树（Mount Tree）、Bind Mount 与挂载传播

Linux 只有一棵从 `/` 开始的统一目录树。其他磁盘分区、网络存储、虚拟文件系统都需要通过 **`mount`** 挂载到这棵树的某个目录节点（挂载点）上。

查看当前进程完整挂载树的权威来源是 `/proc/self/mountinfo`：
```bash
cat /proc/self/mountinfo | head -n 10
```

### 沙箱高频用到的四大挂载类型

1. **Bind Mount（绑定挂载：`mount --bind /src /dst`）**
   - 把目录树里的一个子目录直接「镜像投影」到另一个路径。容器的 `-v /host/repo:/workspace` 底层就是 Bind Mount。
   - **极易踩的只读坑**：`mount --bind -o ro /src /dst` 在旧版/直接 syscall 里**并不会生效**！内核要求必须先执行一次普通 bind mount，再执行一次 remount：`mount -o remount,bind,ro /dst`。
2. **`tmpfs`（基于内存的临时文件系统）**
   - 读写速度极快、销毁后自动消失，非常适合作为沙箱里的 `/tmp` 和 `/run`。
   - **致命陷阱**：`tmpfs` 占用的空间计入**内存（RAM / Page Cache）**！如果挂载 `tmpfs` 时**没有显式设置 `size=64m` 和 `nr_inodes=4096`**（默认是宿主机物理内存的 50%！），Agent 往 `/tmp` 写大文件就能绕过普通磁盘限额，直接把沙箱（甚至未限额的宿主机）内存撑爆触发 OOM！
3. **安全挂载选项三件套：`nosuid,nodev,noexec`**
   - `nosuid`：忽略该挂载点上所有文件的 SUID/SGID 位（防止沙箱里放入提权二进制）；
   - `nodev`：禁止解释该挂载点里的字符/块设备节点（防止通过伪造磁盘设备文件读写裸盘）；
   - `noexec`：禁止直接执行该挂载点里的二进制文件（对纯数据目录或 `/tmp` 非常有效，注意脚本仍可通过 `bash /tmp/a.sh` 或 `python /tmp/a.py` 解释运行）。
4. **挂载传播属性（Mount Propagation）**
   当你在多个 Mount Namespace 之间共享挂载点时，一个命名空间里的 `mount`/`umount` 事件会不会「波及」到另一个命名空间？由传播属性决定：

| 传播类型 | 含义 | 沙箱建议 |
| :--- | :--- | :--- |
| `shared` | 双向同步：你挂我也挂，我挂你也挂（很多发行版 systemd 默认 `/` 是 `shared`！） | **极危险！** 建沙箱前必须改掉 |
| `slave` | 单向同步：宿主机新挂载的能同步进沙箱，沙箱内挂载不会影响宿主机 | 仅在特定需要感知宿主机卷时使用 |
| `private` | 完全双向隔离：各自挂载互不干扰 | **沙箱标准默认值！**（`mount --make-rprivate /`） |
| `unbindable` | 私有且禁止被再次 bind mount | 防递归挂载爆炸 |

> **关键提醒**：systemd 默认将根挂载 `/` 设为 `shared`。如果你新建 Mount Namespace 后没有第一时间执行 `mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)`，你在沙箱里执行的挂载或卸载操作可能会**直接反向污染宿主机挂载树**！

---

## 4.3 传统权限模型（DAC）、特殊权限位与多套 UID

Linux 最基础的访问控制称为 **DAC（Discretionary Access Control，自主访问控制）**，即我们最熟悉的属主（User）、属组（Group）、其他人（Other）和 `r(4) w(2) x(1)`。

### 三个容易在沙箱里引发事故的特殊权限位

| 权限位 | 八进制 | 作用在文件上 | 作用在目录上 | 沙箱视角 |
| :--- | :---: | :--- | :--- | :--- |
| **SUID** | `4000` (`rws`) | 执行时进程的**有效 UID** 临时变成**文件属主**（如 `/usr/bin/passwd`, `sudo` 变成 root） | 无 | **重大提权通道！** 沙箱中必须通过 `nosuid` + `PR_SET_NO_NEW_PRIVS` 彻底封堵 |
| **SGID** | `2000` (`rws`) | 执行时有效 GID 变成文件属组 | 目录内新建文件自动继承目录属组 | 同样被 `nosuid` 与 `NO_NEW_PRIVS` 封堵 |
| **Sticky** | `1000` (`rwt`) | 现代 Linux 上忽略 | 仅文件属主、目录属主或 root 可删除其中的文件（如 `/tmp` 的 `1777`） | 多用户共享 `/tmp` 时的基本保护 |

### 进程的四套 UID（为什么切用户不能草率？）

在 `/proc/self/status` 里，你会看到 `Uid` 一行竟然有 **4 个数字**：
```text
Uid:    1000    1000    1000    1000
        RUID    EUID    SUID    FSUID
```
- **RUID（Real UID）**：真正启动该进程的用户；
- **EUID（Effective UID）**：内核做权限检查时真正看的值（SUID 程序提升的就是它）；
- **Saved set-user-ID（SUID）**：暂存的 UID，允许进程临时降权后还能切回原 UID；
- **FSUID（Filesystem UID）**：专门用于文件系统权限判定，通常跟随 EUID。

**降权坑**：如果一个以 root 运行的沙箱启动器只调用了 `seteuid(1000)` 而没有调用 `setresuid(1000, 1000, 1000)`（并且别忘了先调用 `setgroups(0, NULL)` 清空附加组和 `setresgid`！），Saved UID 仍然是 `0`，沙箱里的恶意代码调用 `setuid(0)` 就能瞬间恢复 root 身份！

### `UID = 0`（root）到底特殊在哪里？
在传统 Unix 里，UID 0 几乎绕过所有 DAC 检查。现代 Linux 已经把 root 的特权细分为 **Capabilities**（第 9 章），但依然有一个重要事实：**很多文件的属主就是 UID 0**！即便你清空了容器内 UID 0 的所有 Capabilities，它作为文件的 Owner 仍然可以修改归属为 `root` 的文件与权限。因此**黄金准则永远是：沙箱内用非零普通用户（Non-root UID，如 `1000` 或 `65532`）运行 Agent 代码**。

---

## 4.4 文件描述符泄漏（FD Leak）：隐秘的沙箱破壁者

前面第 3 章说过，`fork()` 和 `execve()` 默认会把父进程打开的所有文件描述符原样继承给子进程，**除非该 FD 设置了 `FD_CLOEXEC`（`O_CLOEXEC`）标志**。

想象一下这个真实的沙箱漏洞场景：
1. 宿主机上的 Agent Runner 打开了宿主机目录 `/etc` 或日志文件 `/var/log/secrets.log`（得到 `fd = 7`），或者打开了一个连接内部控制面的 Unix Socket（`fd = 8`）；
2. Runner 忘记给它们加 `O_CLOEXEC`，接着 `fork()` -> 切换 Mount Namespace -> `pivot_root` -> 降权 -> `execve("/bin/bash")`；
3. 尽管沙箱里已经完全看不到宿主机文件系统，但 `fd = 7` 和 `fd = 8` **依然挂在子进程的 FD 表里**！
4. Agent 只需执行 `ls -la /proc/self/fd` 或用 `openat(7, "shadow", O_RDONLY)`，就能跨过 Mount Namespace 直接读写宿主机文件，甚至往控制面 Socket 发伪造指令！

### 铁律级防护手段
- 打开任何文件/Socket 时一律带上 `O_CLOEXEC` / `SOCK_CLOEXEC`；
- 在沙箱子进程调用 `execve()` 之前，调用 Linux 5.9+ 提供的系统调用 **`close_range(3, ~0U, CLOSE_RANGE_UNSHARE)`**（或遍历 `/proc/self/fd` 关闭除 0/1/2 及明确允许传入的管道外的一切 FD）。

---

## 本章小结

- 文件名（dentry）与文件实体（inode）分离；符号链接穿越与 TOCTOU 竞争条件会让纯字符串路径校验形同虚设。
- 挂载隔离必须牢记三件事：先将 `/` 设为 `private` 传播属性、`tmpfs` 必须显式限制 `size` 与 `nr_inodes`、可写挂载尽量加上 `nosuid,nodev`（必要时加 `noexec`）。
- 降权时务必清空附加组（`setgroups`）并彻底设置 `setresgid`/`setresuid`，避免保留 Saved UID 0；尽量以非零普通用户运行 Agent。
- 启动不可信进程前务必清理所有多余文件描述符（`O_CLOEXEC` + `close_range`），杜绝跨命名空间 FD 泄漏。

## 自测思考题

1. 如果一个 Agent 沙箱把宿主机 `/tmp/agent-work` bind mount 进容器，且宿主机上的一个脚本会读取 `/tmp/agent-work/result.json` 发送给用户，Agent 在沙箱内可以如何利用符号链接发起攻击？宿主机脚本该如何防范？
2. 为什么挂载 `tmpfs` 到沙箱的 `/tmp` 时如果不加 `size=` 选项，即使禁用了磁盘写入也会导致 DoS？
3. 执行 `ls -la /proc/$$/fd`，观察当前 Shell 打开了哪些文件描述符。

---

上一章：[第 3 章：进程生命周期、进程树、信号、管道与 PTY](03-processes-signals-and-pty.md) | 下一章：[第 5 章：Linux 网络基础：Socket、虚拟网卡、Bridge 与防火墙](05-linux-networking-basics.md)
