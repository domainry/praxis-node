# praxis-node

`praxis-node` 是 Coding Runtime 的节点执行器。一个 Node 可以管理多个用户 Runtime，但每个 Runtime 都必须绑定自己的 Tenant/User/Runtime 身份和资源边界；Node 不是 Secret Broker、Model Gateway 或企业权限决策者。

Node 在私有数据目录中使用 node.sqlite3，保存 Node Identity、Runtime/Fencing、命令幂等、Snapshot 索引和脱敏出口审计。中央 Control 仍是租户级调度事实的权威。SQLite 使用 WAL 和同步提交，禁止将节点目录挂入用户环境。Runtime HMAC 根密钥按节点加密后写入数据库，解密密钥单独保存在 Node 私有目录。

## Linux 资源池的离线镜像

只发布经管理员批准、可向本机所有账号公开全部历史层的单平台 OCI 镜像。管理员应先核对发布者签名和目标架构，从可信发布记录取得清单摘要。工具核验摘要，尚未自动核验发布者签名。暂存目录及父目录必须由 root 持有，组和其他用户不可写。不要使用成员目录或公共临时目录。

在解压的 Linux Node 发布包内运行以下命令，传入 OCI 布局根目录、与 Control 完全相同的镜像引用和批准的清单摘要。

```sh
sudo /usr/bin/python3 -I ./publish-public-image.py /var/lib/praxis-staging/runtime "$REFERENCE" "$MANIFEST_DIGEST"
```

工具将清单、配置和各层复制到 `/var/lib/praxis-public-images/<摘要十六进制值>`，校验通过后原子发布。首次创建时成员 worker 通过本地 OCI 路径导入，按配置 ID 创建容器。公共源和每个成员的解包副本均占用宿主磁盘。删除公共源会阻止后续创建和启动，运行中的实例仍须单独停机。资源池当前仅允许监控接入，镜像就绪不代表工作台会话就绪。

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

原生 Linux 包先安装宿主防火墙，再安装用户态 Node。通过企业控制台接入新主机时，可使用「主机接入」下载的脚本。脚本通过 `PRAXIS_NODE_ID` 传入已登记的主机标识，每台主机使用本机 SQLite 数据库。手动安装示例如下。

```bash
sudo ./install-host-firewall.sh
./install.sh https://control.example.com ./control-enrollment-key \
  ./control-command-trust-bundle.json ./runtime-admission-trust-bundle.json \
  registry.example/praxis-node@sha256:<digest> \
  api.openai.com,github.com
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

Docker 出口代理只向私有 `egress-security/` 目录投递脱敏事件。Node 校验事件、补写节点摘要、幂等写入 SQLite，再删除已落库文件。节点防火墙计数游标与对应审计事件在同一事务更新。节点数据库、Node 签名密钥和 Enrollment Key 都只对 Node 可读。Kubernetes 出口代理的拒绝原因由集群日志采集，不访问 Node 数据库。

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
  api.openai.com,github.com
```

Linux/macOS 默认数据目录为 `~/.praxis-node`，Windows 为 `%LOCALAPPDATA%\Praxis\Node`。

### 成员容器启动凭据与消息验签

从已核验的发布目录运行控制台生成的安装脚本。命令验签文件仅供宿主机使用。用标准输入单独传入 Guard 发布的消息验签公钥包，禁止使用签名私钥或测试夹具。

```sh
sudo ./install-member-gate.sh "$(id -un)" "$PRAXIS_NODE_ID" "$PRAXIS_VOLUME_DATA_DIR" ./control-command-trust-bundle.json < ./runtime-admission-trust-bundle.json
```

安装时检查公钥包标识、字段、编码、长度、摘要及重复项。成员容器仅以只读方式挂载公开文件到 /run/praxis/admission-trust-bundle.json。轮换公钥时，先停止实例，更新宿主机与 Node 的公钥包，再启动实例。启动检查发现挂载内容过期会停止容器。Goose 负责最终解析公钥并验签。

成员进程只在新启动时通过标准输入交付一次性凭据。容器内的 Runtime 应读取并删除 /tmp/praxis-runtime-bootstrap，随后按约定创建回执。没有回执时停止容器。回执不能作为登录成功的依据。

### 资源池成员的写入限制

`/workspaces`、`/home/praxis`、`/var/lib/praxis` 共用本人的 XFS 项目配额。成员进程检查三个目录的项目编号、项目继承标志、块与文件数上限。挂载使用非递归绑定。启动后交付凭据前及后续检查时，成员进程核对容器进程的挂载表和绑定源。根目录、准入公钥和通信目录只读。实际挂载检查失败时尝试停止该容器。

`/tmp` 上限 256 MiB，`/run` 上限 16 MiB，`/var/tmp`、`/dev/shm` 和 `/run/praxis-runtime/state` 各 64 MiB。临时盘按实际使用占用成员内存，仍受总内存限制。这些上限不会额外增加套餐内存。可执行 `python3 -I tests/member-mounts.py -v` 检查挂载规则。真实 XFS 写入检查由一次性测试机的 `TestLinuxApprovedMember` 触发。

双用户压测仅在一次性 Linux 测试机运行。脚本会替换测试信任公钥、安装防火墙并触发组内 OOM，不能在有实际用户的节点执行。沿用单用户 member-gate 环境，另需逻辑 CPU 4、第二个测试成员 approved-owner 和对应的 64 MiB XFS 项目配额。将 dual-members.py、member-pressure.py 和 bootstrap-consumer.sh 放在 gate-test 同一目录后执行以下命令。

```sh
PRAXIS_DISPOSABLE_VM=yes PRAXIS_DUAL_MEMBER=yes bash member-gate.sh /srv/praxis-parent "$HOME/praxis-check-alpine.tar"
```

两份测试租约分别使用逻辑 CPU 3 和 4。脚本检查成员间的文件权限，并发施加 CPU 负载，再依次触发内存组 OOM。第一人的个人盘写满后，检查另一人的读写、两份预留以及第一人的锁定和恢复事件。内存峰值为所属用户组的累计值，OOM 次数取本次增量。

Node 每 2 秒发起一次个人盘和活动成员限额检查。Node 从本地账号、受保护的数据目录和 SQLite 预留确定成员与 CPU 集合，直接读取宿主机用户组的 cgroup v2 控制文件，无需读取仅 root 可见的绑定文件。限额校验失败时撤销代理并请求停机，确认停止后才写入状态。限额异常和恢复按租约代次写入 SQLite，通过签名接口 `/v1/nodes/member-limit` 上报，未收到对应回执时重试。同一代次停止后保留告警，再次运行且巡检通过才报告恢复。确认同一成员有更高代次后，旧的限额事件保留为未送达历史，不再加入重试队列。磁盘告警独立处理。双用户测试最后会临时降低第二人的 CPU 额度，检查自动停机，并恢复及回读原额度。

在同一台一次性测试机上，可在 TestLinuxApprovedMember 的运行环境中设置 `PRAXIS_LIMIT_DRIFT=yes`，沿用上方 dual-members.py 和两个专用账号。此模式测试 Control 签发创建与启动、CPU 降额、Node 自动停机、告警回执丢失重发。随后通过原分配再次启动，检查三处持久目录的随机标记、连接密钥轮换、定时巡检恢复上报和后续独立满盘停机。需同时更新测试机的 approved-member.sh、bootstrap-consumer.sh、Node 和 Control 测试程序。取消该变量后测试原有的磁盘写满流程。

### 资源池成员的 HTTPS 出口

成员容器保持 `--network=none`。Goose 在容器回环地址 127.0.0.1 的 32100 端口接收 HTTPS CONNECT，通过只读挂载的个人目录连接 proxy.sock。Node 在宿主机按内核报告的 UID 和已批准租约校验请求，只允许配置列表内的域名和 443 端口。宿主机要能解析目标域名。身份服务域名单独配置，自动加入列表。模型网关和 Git Broker 的外部域名需显式加入附加列表。连接建立后不解密 TLS，域名白名单只约束 CONNECT 目标，不能验证隧道内的应用请求。

对于 `pool-` 开头的节点，Linux 安装脚本第 5 个参数填 Identity 域名，第 6 个参数填逗号分隔的其他 HTTPS 域名，无附加域名时传空字符串。资源池使用 Node 内置代理，不需要代理镜像。安装前可执行以下检查，无须提权。

```sh
./bin/praxis-node check-member-egress identity.example.com gateway.example.com,git.example.com
```

请将示例域名替换为本次部署的服务。Control 的 `PRAXIS_CONTROL_RUNTIME_IDENTITY_PUBLIC_ORIGIN` 应设为对应的 HTTPS 源，例如 `https://identity.example.com`。Node 启动成员容器前核对域名、443 端口和固定路径 `/praxis/public/runtime-principals/exchange`。附加列表中的其他服务不能作为凭据兑换目标。预检只验证参数，无法确认 DNS、TLS 或服务可达性。仅有内网地址的部署仍受出口地址限制。

可在专用测试机运行联网检查。使用与 Node 一致的 Rust 和 musl 编译配置，保留同级 praxis-code 源码目录，执行 `bash tests/build-member-egress.sh aarch64-unknown-linux-musl`。把 target 下对应架构 debug 目录中的 member-egress 放入 Linux 测试脚本目录。设置 `PRAXIS_GATE_EGRESS=yes` 运行 TestLinuxPoolPressure，会向 example.com 发送不含身份凭据的 HTTPS HEAD 请求。单独运行忽略测试 `egress::member::tests::peer_identity_and_lease_cutoff` 验证身份不匹配和租约到期。测试仅在一次性 Ubuntu 环境中进行，探针仅在测试工作区临时执行，完成后移除。

### 资源池的会话入口

Goose 完成身份兑换并在容器内监听 127.0.0.1 后，通过同一只读目录下的 ingress.sock 向 Node 建立反向连接。Node 逐条核对成员 UID 和随机挑战的 HMAC，再把本机回环客户端的请求交给该连接。新进程启动时轮换密钥。重复启动正在运行的容器时沿用当前密钥。停止、删除、磁盘锁定和租约失效会同时切断两个方向的通道。

Node 需要从运行中的 Podman 实例读取容器 ID、启动时间和网络命名空间。network=none 没有网桥，启动回执中的网络标识采用本次宿主机启动 ID 与网络命名空间标识的 SHA-256 摘要。Node 还会读取带活动令牌的身份、活动和监控接口。回环端口仅供 Node 本机使用，远程客户端仍需要 Relay。临时控制面和模拟身份通过测试后，生产节点仍维持监控模式。

使用上节生成的探针并设置 `PRAXIS_GATE_EGRESS=session` 运行 TestLinuxPoolPressure，可在不依赖外网的情况下验证反向连接、错误证明、活动令牌、监控读取及断开处理。该测试使用真实 Goose 传输模块和测试 HTTP 响应，未接入身份签发服务。
