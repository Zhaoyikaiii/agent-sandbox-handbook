# 第 8 章：chroot、pivot_root、OverlayFS 与只读根文件系统

## 本章学习目标

- 理解 `chroot` 的原理以及为什么它在安全上**绝不是可靠的隔离边界**
- 掌握 `pivot_root` 切换根文件系统的正确原理与现代无临时目录技巧
- 彻底吃透 **OverlayFS** 的四层结构（`lowerdir`/`upperdir`/`workdir`/`merged`）、写时复制（Copy-Up）与 Whiteout 删除机制
- 掌握沙箱**磁盘空间配额（Disk Quota）** 的四大工业级解法与只读根文件系统（Read-only Rootfs）实践

---

## 8.1 为什么 `chroot` 不是真正的安全沙箱？

`chroot(new_root)` 是 1979 年 Unix 就有的古老系统调用，它所做的事非常简单：**仅仅把当前进程结构体里的根目录指针（`root`）改指向某个子目录**。它不会创建 Mount Namespace，不会卸载宿主机原有文件系统，也不会清理进程已经打开的文件描述符。

### 经典 `chroot` 逃逸原理解析（防御视角）

为什么说在 `chroot` 里一旦进程持有 `CAP_SYS_CHROOT`（或拿到外部目录 FD）就能秒速逃逸？
因为内核解析 `..` 时，只会检查「当前目录是否正好等于进程当前的 `root` 指针」。
1. 进程在旧 chroot 内先打开当前目录得到文件描述符 `dir_fd = open(".", O_RDONLY)`；
2. 进程新建一个更深的子目录 `mkdir("sub")` 并再次调用 `chroot("sub")`——注意此时进程把 `root` 指针移进了 `sub`，但并没有 `chdir` 进去，而之前的 `dir_fd` 此时已经位于**新 `root` 的外面**！
3. 进程调用 `fchdir(dir_fd)` 切到 `sub` 外部，接着连续执行很多次 `chdir("..")`——由于当前目录永远碰不到 `sub`，内核一路放行，直到撞上**宿主机真正的根 `/`**；
4. 最后调用 `chroot(".")`，正式逃出牢笼，重见宿主机全盘！

> **结论**：`chroot` 适合用于系统救援或配合全套降权/只读做轻量视图切换，**现代容器与沙箱切换根文件系统一律使用 `pivot_root`**。

---

## 8.2 `pivot_root`：彻底斩断与宿主机根目录的联系

与 `chroot` 仅仅改一个指针不同，**`pivot_root(new_root, put_old)` 在当前 Mount Namespace 内真正重构了整棵挂载树**：
1. 把原来的根 `/` 移到 `put_old` 挂载点下；
2. 把 `new_root` 提升为整个 Mount Namespace 的真正新根 `/`；
3. 调用 `umount2(put_old, MNT_DETACH)` **彻底卸载宿主机旧根文件系统**！

卸载完成后，在这个 Mount Namespace 里，宿主机的根文件系统从挂载树上彻底消失，哪怕沙箱内进程再怎么 `..`、再怎么 `chroot`，也绝不可能摸到宿主机旧根。

### 现代沙箱的优雅写法：无临时目录 `pivot_root(".", ".")`

传统 `pivot_root` 需要在 `new_root` 里建一个临时目录 `put_old`（如 `/old_root`），如果 `new_root` 本身是只读挂载就不方便。现代容器运行时（如 `runc`、`crun`、`bwrap`）普遍采用这个精妙的 Linux 内核技巧：
1. `mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)`（先确保挂载私有，防污染宿主机）；
2. `mount(new_root, new_root, NULL, MS_BIND | MS_REC, NULL)`（`pivot_root` 要求 `new_root` 自身必须是一个挂载点）；
3. `chdir(new_root)`；
4. **`pivot_root(".", ".")`**：把新根和旧根叠挂在 `.` 上（此时新根压在旧根上方）；
5. **`umount2(".", MNT_DETACH)`**：卸载叠在底下的旧根（因为进程 `cwd` 在新根上，卸载的正是下面的旧根挂载！）；
6. `chdir("/")`。

整个过程不需要在目标根文件系统里写哪怕一个临时目录，干净利落！

---

## 8.3 OverlayFS：毫秒级克隆沙箱文件系统的魔法

假设你要在同一台宿主机上同时为 200 个 AI Agent 启动包含 Ubuntu + Python + Node + Git + 常用数据科学库（总计 4 GB）的沙箱环境。
- 如果每个沙箱复制一份 4 GB 文件，不仅要占 **800 GB 磁盘**，复制一次还要几十秒！
- **OverlayFS（联合文件系统）** 让 200 个沙箱**共享同一份只读的 4 GB 基础镜像**，每个沙箱只占几 MB 增量空间，启动耗时不到 **1 毫秒**！

### OverlayFS 的四个目录结构

```text
┌──────────────────────────────────────────────────────────────────┐
│  merged/   ◄── 沙箱看到的统一目录树 (挂载点，沙箱 pivot_root 到这里)  │
├──────────────────────────────▲───────────────────────────────────┤
│                              │ 合并视图 (上层覆盖下层)              │
│  upperdir/ (可写层，每沙箱独享) │  workdir/ (内核原子重命名用的内部目录)│
│   - 新建的文件写在这里          │  (必须与 upperdir 在同一文件系统)   │
│   - 修改下层文件时先 Copy-Up    │                                   │
│   - 删除下层文件时放 Whiteout   │                                   │
├──────────────────────────────┴───────────────────────────────────┤
│  lowerdir/ (只读基础镜像层，可多层叠加如 layer2:layer1，百个沙箱共享!) │
│   /bin  /usr  /lib  /etc  /opt/venv ...                          │
└──────────────────────────────────────────────────────────────────┘
```

挂载命令示例：
```bash
mount -t overlay overlay \
  -o lowerdir=/images/agent-base,upperdir=/sandboxes/sbx-01/upper,workdir=/sandboxes/sbx-01/work \
  /sandboxes/sbx-01/merged
```

### 必须懂的三大底层语义

1. **读穿透（Read-Through）**：沙箱读 `/usr/bin/python3`，`upperdir` 里没有，内核直接从只读 `lowerdir` 读，**连页缓存（Page Cache）都在 200 个沙箱之间物理共享**，极其省内存！
2. **写时复制（Copy-Up）**：沙箱尝试修改 `lowerdir` 里的 `/etc/hosts`（哪怕只改 1 个字节或 `chmod` 一下权限），内核会先把**整个文件**从 `lowerdir` 完整拷贝到 `upperdir`，再在 `upperdir` 上修改。
   - **性能与空间坑**：如果基础镜像里有一个 2 GB 的 SQLite 数据库或大权重文件，Agent 在沙箱里哪怕 `touch` 或写入 1 字节，都会瞬间触发 **2 GB 整文件 Copy-Up**，导致极高延迟和 `upperdir` 暴涨！
3. **删除与 Whiteout（白化文件）**：由于 `lowerdir` 是绝对只读的，当 Agent 执行 `rm /usr/bin/curl` 时，OverlayFS 会在 `upperdir` 对应位置创建一个特殊的 **`0/0` 字符设备文件（Whiteout）**，告诉内核「在 `merged` 视图里把下层的这个文件藏起来」；如果删除后重建一个同名目录，则会给该目录打上扩展属性 `trusted.overlay.opaque="y"`（不透明目录），屏蔽下层同名目录的所有内容。

> **销毁与重置的极致爽感**：任务结束后，只需卸载 `merged` 并 `rm -rf upperdir workdir`，沙箱内的所有脏改动、病毒、临时文件一秒归零，底层的 `lowerdir` 纹丝不动！

---

## 8.4 沙箱磁盘空间配额（Disk Quota）的四大实战方案

上一章留下的悬念：**OverlayFS 的 `upperdir` 默认没有容量上限**。如果沙箱建在宿主机 `/` 分区，Agent 写满 `upperdir` 就会把整台宿主机写死。

生产级 Agent 沙箱如何严格限制单个沙箱的磁盘容量（例如上限 2 GiB）？业界有四种主流方案：

| 方案 | 原理 | 优点 | 缺点与注意事项 |
| :--- | :--- | :--- | :--- |
| **1. XFS Project Quota (`pquota`)** | 在格式化为 XFS（开启 `pquota` 挂载选项）的宿主机分区上，为每个沙箱的 `upperdir` 目录分配独立 Project ID 与容量上限 | 性能接近原生、无需预分配空间、Docker `overlay2` 原生支持 (`--storage-opt size=2G`) | 仅 XFS（及较新 ext4 project quota）支持；需要宿主机专门格式化分区 |
| **2. 稀疏文件 + Loopback Ext4 镜像** | 为沙箱创建稀疏文件（如 `truncate -s 2G disk.img && mkfs.ext4`）并通过 loop 设备挂载作为 `upperdir` 或 `/workspace` | 任何文件系统都通用；硬隔离容量与 **inode 数量**（防小文件耗尽宿主机 inode！） | 挂载/格式化有几十毫秒开销（可通过暖池预生成空白 ext4 镜像秒级克隆） |
| **3. DeviceMapper Thin-Provisioning / ZFS / Btrfs** | 块级或文件系统级精简配置（Thin Pool）+ 写时复制快照（Snapshot） | 块级 CoW（改 4KB 只拷 4KB，无整文件 Copy-Up 痛点！）；天然支持 MicroVM 根磁盘 | 运维复杂度较高，需监控 Thin Pool 水位防池满崩溃 |
| **4. 纯 `tmpfs` Upperdir（无盘内存沙箱）** | 把 `upperdir` 和 `workdir` 干脆建在限了容量的 `tmpfs` 上 | 极致读写速度、自动受 Cgroups `memory.max` 统一管辖、彻底免除宿主机磁盘 I/O 争抢 | 仅适合磁盘写入量小的短任务（如 Code Interpreter） |

---

## 8.5 只读根文件系统（Read-Only Rootfs）+ 最小可写白名单

无论用哪种运行时，**Read-only Rootfs（只读根文件系统）** 都是性价比特高的安全加固手段：

- 将整个根文件系统 `/` 以只读（`ro`）方式挂载——Agent 无法篡改 `/bin`、`/usr`、`/etc`、`/lib` 下的系统二进制或配置，即便发生入侵也难以做持久化后门替换；
- 只显式开放极少数明确需要的可写路径（并附带安全挂载选项与容量上限）：
  - `/workspace`（项目工作区，可读写，带 `nosuid,nodev`）；
  - `/tmp`（内存 `tmpfs`，设 `size=128m,nr_inodes=4096,nosuid,nodev`，视需加 `noexec`）；
  - `/home/agent/.cache` 或 `/var/tmp`（若工具链如 `pip`/`npm`/`uv` 需要写缓存，挂载受限卷或指向 `/tmp`）。

在 Docker 中，这只需简单加上：`--read-only --tmpfs /tmp:rw,nosuid,nodev,size=128m`。

---

## 本章小结

- `chroot` 仅修改根目录指针，存在逃逸路径；现代沙箱必须配合 Mount Namespace 使用 `pivot_root` 彻底卸载宿主机旧根。
- OverlayFS 通过只读 `lowerdir` 共享基础镜像、独立 `upperdir` 承接写时复制（Copy-Up）与 Whiteout 删除，实现了毫秒级沙箱启动与一键重置。
- 生产环境必须解决 OverlayFS 磁盘配额与 inode 耗尽问题（XFS `pquota`、Loopback Ext4、Thin-Provisioning 或纯 `tmpfs`）。
- 优先采用**只读根文件系统 + 最小受限可写目录**的设计，大幅压缩沙箱内的篡改与持久化面。

## 自测思考题

1. 为什么在 OverlayFS 中修改一个位于 `lowerdir` 里的 1 GB 大文件的一行内容，会突然变得很慢且多占 1 GB 磁盘？有什么块级替代方案可以缓解？
2. 解释 `pivot_root(".", ".")` 紧接 `umount2(".", MNT_DETACH)` 为什么能卸载掉宿主机旧根而不会把自己脚下的新根卸掉？
3. 如果一个只读根文件系统的沙箱里，运行 `pip install` 报错 `Read-only file system`，你应该把整个 `/` 改成可写，还是做更精细的挂载与环境变量调整？具体怎么做？

---

上一章：[第 7 章：Cgroups v2 资源限制与防 DoS](07-cgroups-v2.md) | 下一章：[第 9 章：Linux Capabilities 与最小权限原则](09-capabilities-and-no-new-privs.md)
