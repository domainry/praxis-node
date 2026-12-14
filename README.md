# praxis-node

`praxis-node` 是 Coding Runtime 的节点执行器。一个 Node 可以管理多个用户 Runtime，但每个 Runtime 都必须绑定自己的 Tenant/User/Runtime 身份和资源边界；Node 不是 Secret Broker、Model Gateway 或企业权限决策者。

Node 使用独立 PostgreSQL 数据库和仅属于当前节点的角色，保存 Node Identity、Runtime/Fencing、命令幂等、Snapshot 索引和脱敏出口审计。中央 Control 仍是租户级调度事实的权威。Node 只从 `--database-dsn-file` 读取私有 DSN，生产强制 TLS 主机校验。Runtime HMAC 根密钥按节点加密后写入数据库，解密密钥单独保存在 Node 私有目录。

## 当前安全边界

- Node 不再配置 `praxis-secret` Endpoint、长期 Token 或 Caller ID。
- Node 不调用 Secret Lease/Redeem，不解析 Provider Credential，也不把模型 Secret 写入 Runtime Bootstrap。
- Node 使用正式发布的 `praxis-protocol v9.6.0` Git Revision，与 Control 当前接受的注册版本一致。一次性 Runtime Bootstrap 只包含 Runtime ID、不透明 Runtime Owner Key、Runtime Access Secret 和一次性 Runtime Identity Bootstrap；Model、Repository、Guard、Usage、Code Event、Tenant/User 自报字段均已从 Node 启动链物理删除，不允许换回 path/replace。
- Native Model 必须经 `praxis-llm-gateway`；私有仓库 Credential 必须由 Runtime 侧的专用短期 Git Broker 处理。Node 不接收 Workspace Policy、Model Route、Repository Credential Reference 或 Secret ID。
- Runtime 容器不能取得云厂商 Credential、Secret Service Credential、Provider/LLM Token 或其他用户的数据。
- Enrollment、Node Signing、本地 API 凭据和 Egress Policy 原文统一使用安全文件读取：拒绝符号链接、多硬链接、非普通文件、不安全目录/权限、打开或读取竞态和超限内容；文件、最终路径和父目录在读取完成后再次对账。Unix 使用 `O_NOFOLLOW|O_CLOEXEC`；Windows 使用 `OPEN_REPARSE_POINT` 和 `GetFileInformationByHandle` 对账 Volume/File Index/Link Count/Size/LastWriteTime。私钥编码/解码缓存、Enrollment HMAC Key、本地 API Token 和 Policy 原文使用离开作用域清零的内存类型；Router 只保留本地 API Token 的 SHA-256 摘要。
- Node 已删除 Usage、Guard、Code Event Endpoint 和全部企业长期 Token/Service Credential；Runtime 不再收到价格、额度或企业 Service Capability。Node 只按 Control 的强类型命令一次性交付短期 Identity Bootstrap，不能读取 Runtime 私钥，也不能把该 Bootstrap 写进持久化 Volume、镜像层或环境变量。
- Control 下发的整份 Heartbeat Response 必须使用独立 Ed25519 Command Key 签名，并绑定目标 Node、当前 Heartbeat Sequence、30 秒有效期和完整命令列表。Node 只持有 `praxis-control-command-trust-bundle-v1` 公钥 Bundle，验签失败时不递增序号、不执行命令；Enrollment HMAC 和 Node 自己的 Heartbeat Key 都不能冒充 Control Command Key。
- Enterprise 部署可通过 `--runtime-admission-trust-bundle-file` 或 `PRAXIS_RUNTIME_ADMISSION_TRUST_BUNDLE_FILE` 提供部署系统已经落盘的只读 Admission 公钥 Bundle。Node 只做安全文件检查并以只读 Bind Mount 挂到 `/run/praxis/admission-trust-bundle.json`；它不解析企业策略、不联网取 Key、不持有 Guard Token，也不把 Bundle 塞回 Runtime Bootstrap。Coding-only 不配置该文件。
- `/health` 以外的本地 HTTP 路由统一要求恰好一个 `x-praxis-node-token`；Token 只以 SHA-256 Digest 保存在 Middleware State 并使用常量时间比较，重复 Header、非法 UTF-8、错误 Token 和旧 `x-domainry-node-token` 一律拒绝。
- 本地 API 不向调用方反射 Docker、文件路径、Control 响应正文或其他底层错误，固定只返回低敏错误码；Control 非成功响应也只记录状态码，不把 Body 带入 Node 日志。
- Runtime 不再注入 `host.docker.internal:host-gateway`；临时 Runtime Volume Ownership 和 Snapshot Helper 固定 `--network none`、最小 Capability、只读根文件系统及 CPU/Memory/PID 上限。
- 每个用户使用按不透明 Runtime Owner Key 摘要稳定命名的持久化 Owner Volume，每个物理 Runtime 使用独立 Docker internal bridge Network。Volume 仅以精确 Subpath 分别挂载 `/workspaces`、`/var/lib/praxis` 和 `/home/praxis`；Node 不接触 Tenant/User 明文。Runtime 容器只能连接这一张专属网络；网络中只允许该 Runtime 和固定 Egress Broker，Runtime 被附加第二张网络、出现第三个容器或 Broker 缺失时，Node 会停止 Runtime 并拒绝继续操作。
- `/workspaces` 保存用户的 PostgreSQL 数据。`/run/praxis-runtime/state` 是 `0700` 的容器内私有 tmpfs，用于 Agent 临时状态和 XDG 路径。Node 校验两个 tmpfs 和容器环境，拒绝 `GOOSE_PATH_ROOT` 与 PostgreSQL 连接配置。
- 专属网络关闭 IPv6、没有默认公网路由，但允许 Runtime 与已验证 Broker 通信；Runtime 发布端口只能绑定 Node 回环地址。Docker Desktop 29.10.1 的真实探针已证明 internal network 下回环发布端口仍可由 Node 访问，而 Runtime 直连公网和 `169.254.169.254` 均失败。Node 要求 Docker Engine 28 或更高版本，避免旧版 Docker 的 localhost 发布端口被同一二层网络访问。
- Container Create、Replay、Reconcile、Start、Inspect、Snapshot 和 Control Endpoint 不再只相信同名容器或网络标签；Node 每次都重新读取完整 Docker Inspect，核对固定非 root User、镜像 Digest、Runtime Owner/Runtime Label、镜像基线环境、唯一 Node 注入环境、只读根、私有 PID/IPC/UTS/Cgroup Namespace、Drop ALL、Seccomp、No New Privileges、Init、资源上限、Ulimit、Tmpfs、Restart Policy、唯一回环端口和精确 Mount。任何 Privileged、Host Namespace、Device、Docker Socket、HostPath、Extra Host、额外网络/端口/环境或其他用户 Volume 漂移都会先停止 Runtime，再 fail closed。
- Runtime 强制 `--log-driver none`，避免不可信 Prompt、代码、工具结果、Provider 错误或误输出 Token 被 Docker 默认日志驱动长期持久化到 Node；需要的低敏运行状态必须走独立的类型化 Monitoring 合同，不能恢复容器正文日志采集。
- Node 上报 `supportsEncryptedRelay=true`，只接受 v6 `ConnectRelayCommand`。Control 必须使用 Identity Service Principal 和 Runtime Principal 申请 `relay_node_tunnel` Ticket，并把 Ticket 绑定到 Node 注册的 Ed25519 Holder Key；Node 为每次 WebSocket Upgrade 生成绑定 Method、HTTPS Public URI、Ticket Hash、短时间窗和唯一 JTI 的 DPoP Proof。共享 HMAC、普通 Bearer Tunnel 和 Query Ticket 均不存在。
- Relay 转发正文继续使用 Node 生成的 Runtime 短期访问令牌派生 `praxis-relay-http-v1` AES-256-GCM Key；请求方法、Runtime API 路径、正文、响应头和响应块对 Relay 保持不透明。Node 仅允许 `/praxis/v1/`、固定方法与有界 Body/Frame/并发，拒绝路径穿越、跨 Runtime 消息和上游错误详情反射。

- Runtime Access Secret 使用 32 字节 CSPRNG 生成并以 canonical base64url 保存，不再使用随机位数不足的 UUIDv7；Rust 类型的 `Debug` 固定脱敏，持久化读取拒绝旧/非规范格式，Bootstrap JSON、Activity Token 和 Curl Config 临时缓冲在离开作用域时清零。该 Secret 只属于一个用户 Runtime，不是平台共享凭据；Node 数据目录不会挂入 Runtime，Runtime 只在一次性 Bootstrap 中取得自己的值。

Node 的 Runtime 生命周期、Fencing、Volume、Network 和 Snapshot 使用“一个 Runtime Owner 一个 Runtime、Runtime 内多个 Workspace”的 v6 模型。可信 Tenant/User Runtime Principal、签名 Launch Receipt 和 Relay Node Tunnel 已接入；Egress 授权仍只使用 Node 从 Docker 网络读取的 `runtime_id + source IP`，不把请求字段或手填 Tenant/User 标签伪装成可信身份。

## Linux 宿主机防火墙

生产 Control-managed Docker Node 当前只支持 Linux，并且必须同时运行 root-owned 的 `praxis-runtime-firewall`；macOS/Windows 在交付等价宿主防火墙与 Attestation 前会 fail closed，只保留本地开发二进制。Helper 只拥有宿主网络命名空间中的 `NET_ADMIN`，不挂载 Docker Socket，也不读取 Control、Identity、Guard、Model 或用户凭据。防火墙在自己的 `inet praxis_runtime` nftables Table 中按 Node 固定生成的 `prxrt-<digest>` Bridge Interface 建立两条默认拒绝边界：Runtime Bridge 不能访问宿主 Input，且不能转发到同一专属 Bridge 之外。由 Node 完整验证过的同 Bridge Egress Broker 通信仍然允许。

root helper 每 15 秒重新枚举实际 Runtime Bridge、先读取上一张受控 Table 的 Input/Forward Drop Counter，再事务式替换整张 Table，并原子写入 60 秒有效的 root-owned Attestation。累计 Counter 单独保存在 root-owned、`0600`、单硬链接状态文件中；Attestation v2 同时发布“访问宿主机被拒绝”和“离开专属 Bridge 被拒绝”的单调累计包数。生产 Node 启动、创建网络、启动/检查 Runtime 和读取 Runtime Endpoint 前都会验证 Attestation；证明过期或新 Bridge 尚未被保护时 fail closed。Node 只把 Counter 增量写成节点级聚合安全事件，不记录包头、地址或内容；Counter 回退不会覆盖已有 Cursor，会产生固定低敏持久化错误。后台监视器会持续重试停止所有仍在运行的 Runtime，并清空 Egress Policy，不会把一次 Docker Stop 失败误当作已隔离。

原生 Linux 包先安装宿主防火墙，再安装用户态 Node：

```bash
sudo ./install-host-firewall.sh
./install.sh https://control.example.com ./control-enrollment-key \
  ./control-command-trust-bundle.json ./runtime-admission-trust-bundle.json \
  registry.example/praxis-node@sha256:<digest> \
  api.openai.com,github.com ./node-postgres.dsn
```

Helm 的 Remote Docker 模式使用独立 `praxis-runtime-firewall` DaemonSet 承担同一职责；Node Pod 本身不使用 Host Network，也不取得 `NET_ADMIN`。Kubernetes Runtime Driver 模式不会部署这两个 Docker Host 组件。

## Runtime Egress Broker 数据面

Node 启动时必须接收不可变的 Broker 镜像 ID/摘要和至少一个精确批准 Host。Node 创建一个固定 Broker 容器；Broker 与所有 Runtime internal network 相连，并单独连接只有它能进入的 outbound network。Runtime 只收到无用户名、无密码的固定 `HTTPS_PROXY=http://praxis-egress:32100`，没有 Egress Token 进入环境变量或 `docker inspect`：

Broker 镜像使用 `deploy/Egress.Containerfile` 构建；它复用同一 Rust 二进制的 `egress` 子命令，但最终镜像不包含 Docker CLI 或 curl。Node 镜像和 Broker 镜像必须分别以不可变 Digest 部署。

```bash
praxis-node \
  --runtime-egress-broker-image registry.example/praxis-node@sha256:<digest> \
  --runtime-egress-destination api.openai.com \
  --runtime-egress-destination github.com
```

Broker 只接受 HTTP/1.1 `CONNECT` 到精确批准的公共 DNS Host `:443`。Node 每五分钟以 `0600` 原子替换策略；策略有效十分钟，单隧道最多五分钟、双向总计 256 MiB、单 Runtime 最多 64 条并发连接。每个条目只包含：

- Node 从 Docker Inspect 取得的 `runtimeId` 和该 Runtime 独占私网 `sourceIps`；
- 签发/到期时间、单隧道时长、双向总字节数和单 Runtime 并发上限；
- 无通配符的精确 HTTPS 目的 Host 列表。

授权同时匹配 Source IP、目的 Host、端口和有效时间；任何 `Proxy-Authorization` 都拒绝，避免调用方把凭据塞进代理 URL。DNS 解析后使用固定 IP 建连；任一结果落入 Loopback、私网、Link-local、CGNAT、Metadata、文档/基准/保留网段、IPv6 ULA/Site-local/NAT64/Teredo/6to4 或 Multicast 时整次请求拒绝。策略过期或 Node 停止刷新会 fail closed；已建立隧道也会在策略剩余 TTL、隧道时长或字节上限中最早的边界关闭。

Docker 出口代理只向私有 `egress-security/` 目录投递脱敏事件。Node 校验事件、补写节点摘要、幂等写入 PostgreSQL，再删除已落库文件。节点防火墙计数游标与对应审计事件在同一事务更新。数据库凭据、Node 签名密钥和 Enrollment Key 都只对 Node 可读。Kubernetes 出口代理的拒绝原因由集群日志采集，不访问 Node 数据库。

## 运行职责

- 管理 Docker Runtime、用户 Runtime Volume、Checkpoint 和 Fencing Token。
- 接收 Control 的强类型命令并报告 Runtime Observation。
- Runtime 镜像本地已存在时直接复用，不重复 Pull；不存在时只 Pull 一次。
- 本地 API 固定监听 `127.0.0.1:31888`，只供受控原生客户端使用。

## 本机监控边界

Node 在同一个 `127.0.0.1:31888` 服务发布以下只读端点，不新增管理端口：

- `/metrics`
- `/internal/monitoring/v2/descriptor`
- `/internal/monitoring/v2/snapshot`

三个端点都要求恰好一个本机 `x-praxis-node-token`，无 CORS，并拒绝 Query、Cookie、Origin、Forwarded、Authorization 以及任何 Tenant/User/Principal Header。JSON 端点还要求精确 `Accept: application/json`。它们是宿主机平台级观测面，不是租户接口：Node 当前没有可验证的租户 Principal，因此禁止把整机事实伪装成某租户快照交给中央 Monitoring 拉取。中央接入必须先增加独立的节点工作负载身份或平台采集链，不能把长期 Node Token 保存进租户 Target Registry。

快照遵循 `domainry-monitoring-observation-v2` 的强类型合同，只发布固定低基数的聚合事实：Runtime Slot、CPU/Memory Reservation、Disk、Volume Reservation；Docker、Host Firewall、Control、Relay 依赖；EnsureRuntime、Image Pull、Snapshot、Artifact Upload 和安全模板校验 5 分钟 SLO。输出不包含 Node/Runtime/User/Tenant ID、Container Name、路径、环境变量、错误原文、Prompt、代码、工具结果或任何 Token/Secret。Volume 只有已申请总量而没有权威宿主限额，因此不会伪造 Capacity Limit；无法读取的 Memory/Disk Capacity 以 `unknown` 表示，不伪装成零容量。Egress 拒绝事件不混入这些匿名聚合指标，避免指标标签被滥用为身份或审计载体。

## 开发

```bash
cargo fmt
cargo test
cargo clippy --all-targets -- -D warnings
```

启动不再接受 Secret、Usage、Guard 或 Notification 参数：

```bash
praxis-node \
  --data-dir ~/.praxis-node \
  --control-url https://control.example.com \
  --control-enrollment-key-file ~/.praxis-node/control-enrollment-key \
  --control-command-trust-bundle-file ~/.praxis-node/control-command-trust-bundle.json \
  --runtime-admission-trust-bundle-file ~/.praxis-node/runtime-admission-trust-bundle.json \
  --runtime-egress-broker-image registry.example/praxis-node@sha256:<digest> \
  --runtime-egress-destination api.openai.com
```

Enterprise Node 只额外接收非敏感、只读的 Guard Admission 与 Control Command 公钥 Bundle；文件必须是绝对路径、普通文件、不可被 group/other 写入，父目录也不可被 group/other 写入：

```bash
praxis-node \
  --data-dir /var/lib/praxis-node \
  --control-url https://control.example.com \
  --control-enrollment-key-file /run/secrets/praxis-node-enrollment-key \
  --control-command-trust-bundle-file /etc/praxis/control-command-trust-bundle.json \
  --runtime-admission-trust-bundle-file /etc/praxis/admission-trust-bundle.json \
  --runtime-host-firewall-attestation-file /run/praxis-runtime-firewall/attestation.json \
  --runtime-egress-broker-image registry.example/praxis-node@sha256:<digest> \
  --runtime-egress-destination api.openai.com
```

## 打包

```bash
./package.sh ./target/release/praxis-node linux x86_64
```

macOS/Windows 可以打包本地开发二进制，但制品不包含生产安装器；生产 Control-managed Docker Node 只发布 Linux 安装链。

安装器接收 HTTPS Control URL、Node 自己的 Enrollment Key、两份只读公钥 Bundle、不可变 Broker 镜像和逗号分隔的显式 Egress Host；不接受 Guard、Usage、Secret、Console 或 Code Event Endpoint/Token：

```bash
./install.sh https://control.example.com ./control-enrollment-key \
  ./control-command-trust-bundle.json ./runtime-admission-trust-bundle.json \
  registry.example/praxis-node@sha256:<digest> \
  api.openai.com,github.com ./node-postgres.dsn
```

Linux/macOS 默认数据目录为 `~/.praxis-node`，Windows 为 `%LOCALAPPDATA%\Praxis\Node`。
