
# 去中心化频道聊天系统 · 详细设计说明（v1.0 Draft）

> 目标：无账号（私钥即身份）、无中心服务器、Kademlia 类 DHT 节点发现、全程签名+加密、每个节点存储所加入频道的数据、IPv6/公网 v4 直连、NAT 打洞兜底、转发节点不可滥用。
> 本说明给出足够健壮与可靠的实现级蓝图，含数据结构、 wire 协议、状态机、参数、伪码、威胁模型与测试清单。

---

## 0. 设计原则（非妥协项）

1. **身份即密钥**：身份 = Ed25519 长期签名密钥；种子短语为主备份；永不上传私钥。
2. **DHT 只存指针，不存消息**：DHT 存节点/频道/内容 provider 广告，TTL 短、必签名。
3. **事件溯源**：频道 = 由签名事件组成的有向无环日志；消息、资料、权限、删除均为事件。
4. **加密最小暴露**：私聊 PFS（Double Ratchet）；群聊 MLS（RFC 9420）；频道内容用对称群密钥加密后签名。
5. **反滥用内建**：inv/getdata 先问后要 + 动态 PoW + 令牌桶 + 配额 + 订阅制转发，禁止无差别广播。
6. **离线不假装**：不承诺“永远送达”；用在线节点暂存 + 可选 archival relay；UI 显示送达状态。
7. **可替换中心**：bootstrap / relay / archival 节点是“可替换组件”，不是“禁止存在”的组件。
8. **崩溃一致**：本地存储写前日志（WAL）+ atomic commit；任何时刻 kill -9 不损坏库。

---

## 1. 系统分层与组件

```
┌──────────────────────────────────────────────────────┐
│ UI：会话、频道、搜索、设置、备份                            │
├──────────────────────────────────────────────────────┤
│ 应用状态机：channel state、membership、read state        │
├──────────────────────────────────────────────────────┤
│ 事件层：Event 构建/规范化/验签/去重/排序/裁剪              │
├──────────────────────────────────────────────────────┤
│ 加密层：identity、X3DH/DoubleRatchet、MLS、HPKE、AEAD    │
├──────────────────────────────────────────────────────┤
│ 同步层：gossip、anti-entropy(Merkle)、watermark、fetch    │
├──────────────────────────────────────────────────────┤
│ 发现层：Kademlia DHT (find_node/find_value/store/ping)   │
├──────────────────────────────────────────────────────┤
│ 传输层：QUIC/UDP 主，TCP 备；IPv6 直连；STUN/打洞；relay  │
├──────────────────────────────────────────────────────┤
│ 存储层：SQLite(WAL) + 对象存储(blob) + 配置加密             │
└──────────────────────────────────────────────────────┘
```

---

## 2. 身份与密钥（Identity）

### 2.1 密钥派生（主种子 → 多用途）

```
主熵: 32 bytes CSPRNG
  → BIP39 mnemonics(24词) [用户备份这个]
  → master_secret = HKDF-SHA256(entropy, "app-identity-v1")
  → identity_sk: Ed25519 (长期签名，身份公钥 = 账号)
  → identity_x25519: 由 ed25519 转换或独立派生（用于 ECDH 封密）
  → device_id = random 8B；device_sk = HKDF(master, "dev"||device_id)
  → 每设备可独立吊销（发 revocation 事件）
```

- 用户可见身份：`base32(identity_pk || checksum)`，前缀 `npub1...` 风格；私钥显示 `nsec1...` 且需二次确认。
- **禁止**把 ed25519 私钥直接用于 X25519；要么用标准转换，要么双密钥。

### 2.2 身份事件（自描述）

```
kind=0   profile        {name, avatar_blob_ref, about}  // 内容用群密钥/私聊密钥加密或公开
kind=1   revocation      {old_pk, new_pk, reason, sig_old, sig_new}
kind=2   device_add      {device_id, device_pk, expires_at}
kind=3   device_revoke   {device_id}
```

- 首次看到某 pk：TOFU（trust on first use），UI 提示“未验证身份”；可带外比对安全码（pk 前 8 字节 emoji 编码）。
- 吊销：旧 key 签 revocation 指向新 key；同时新 key 也签一份交叉证明。节点收到后：拒旧 key 新事件，留历史。

### 2.3 备份与恢复（解决“丢了只能开新号”）

- 默认：24 词助记词 + 可选密码（passphrase）→ 存档到密码管理器。
- 高级：SLIP-39 / Shamir 3-of-5，分片给好友/多设备/纸质。
- 恢复：仅靠种子重建身份；历史消息依赖“节点仍存有频道数据”+ archival relay。

---

## 3. 事件模型（Event）

### 3.1 事件结构（canonical JSON 或 CBOR）

```json
{
  "v": 1,
  "id": "32B sha256(canonical_bytes_no_sig)",
  "pubkey": "32B ed25519 pk",
  "created_at": 1730000000,          // 秒，客户端声明，不可信但必须
  "recv_at":  1730000001,            // 本地接收时间，不参与签名
  "kind": 1,
  "channel": "32B channel_id",       // 对私聊可省或=会话id
  "tags": [["e","reply_id"],["p","mention_pk"],["exp","3600"],["pow","…"]],
  "content": "base64(AEAD ciphertext)", // 对公开频道可明文+签名；私密频道加密
  "sig": "64B ed25519 signature over canonical(id..content)"
}
```

- 规范化：JSON 按 key 排序、无空白、UTF-8；或直接用 CBOR 确定性编码（推荐 CBOR 省字节）。
- id = hash(一切除 sig 外字段)；签名覆盖 id 内容，验签先重算 id。
- tags：`exp` 相对/绝对秒；`pow` 放 nonce 与难度。

### 3.2 频道创建

```
kind=40 channel_create
content = {
  "name": "xxx",
  "rules": {
     "visibility": "public|invite|private",
     "pow_required": 0..255,        // 发消息所需 PoW 前导零位数
     "ttl_seconds": 2592000,        // 默认消息 TTL 30 天
     "max_msg_bytes": 65536,
     "max_channel_bytes": 536870912 // 单节点为该频道保留上限 512MB
  },
  "admins": ["pk1","pk2"],
  "group_key_epoch": 1,
  "encrypted_group_key_for_each_admin": {...}
}
channel_id = hash(channel_create event)
```

- 私密频道：创建时生成 32B channel_key，用每个成员 X25519 公钥封装（HPKE）放入 invite 事件；后续消息用 channel_key 的当前 epoch 密钥加密。
- 成员变更 → 新 epoch → re-key，旧成员不能解新消息（后向保密），新成员不能解旧消息（若需历史则显式授权）。

### 3.3 排序与冲突

- 不追求全局顺序。每节点按 `(created_at, id)` 拓扑排序；同 created_at 按 id 字典序。
- 引用用 `e` tag 形成 DAG；UI 显示引用树。
- 删除 = kind=5 事件引用目标 id；诚实客户端隐藏，节点可保留原始。

---

## 4. DHT 设计（Kademlia 变体）

### 4.1 基本参数

| 参数 | 值 | 说明 |
|---|---|---|
| ID 空间 | 256-bit (SHA-256) | 与主流兼容 |
| k (bucket size) | 20 | 论文默认 |
| α (并发) | 3 | lookup 并行度 |
| TTL 节点广告 | 30 min | 必须 republish |
| TTL 内容 provider | 1 h | republish 30 min |
| TTL 频道 anchor | 24 h | republish 12 h |
| refresh 桶 | 10 min | 发随机 target FIND_NODE |
| RPC 超时 | 2 s | UDP/QUIC |

### 4.2 NodeId 生成（抗 Sybil 增强）

```
NodeId = SHA256( ed25519_pk || subnet_prefix_hash || pow_nonce )
要求前 LEADING_ZEROS 位为 0（默认 16，可随网络拥堵上调）
```

- 任意两节点互连时交换签名 NodeId 证明，拒绝不合法 ID。
- 同一 /64（IPv6）或同一 /24（IPv4）最多接受 N 个节点入桶（默认 3），增加 Sybil 成本。

### 4.3 RPC（全部走 QUIC stream 或 UDP 包，带签名头）

```
PING(node_id, endpoints, sig, nonce, ts)
FIND_NODE(target, sender_id, sig, nonce, ts)     → k closest contacts
FIND_VALUE(key, sender_id, sig, nonce, ts)       → value(s) or closest contacts
STORE(key, value, publisher_pk, sig, pow, ts)    → 仅当本节点在 k 最近内且 value 合法才存
```

- 所有请求带 `nonce + ts`，防重放（±30s 窗口，nonce 缓存）。
- 所有 response 带 responder 路由信息，顺带更新路由表（Kademlia 标准优势）。

### 4.4 DHT 存储规则

- 每 key 最多 M 个 value（默认 8），超出按“签名合法 + ts 新 + PoW 高”淘汰。
- 单 value ≤ 1024 B（只存指针/端点/签名）；大对象走内容寻址 blob。
- 接收 STORE 必须：① 验签；② 检查 ts；③ 检查 PoW；④ 检查自己确实是 k 最近之一；⑤ 配额未满。否则拒。

---

## 5. 同步层（频道数据怎么传）

### 5.1 发现频道

1. 已知 channel_id → DHT FIND_VALUE(hash(channel_id)) → 拿 anchor 节点列表。
2. 连 anchor → 发 `SYNC_REQ{channel_id, since_watermark, want_max}`。
3. anchor 返回 `inv` 列表（只有 id+created_at+size），本地去重后按优先级 getdata。

### 5.2 反熵（Anti-Entropy）

- 每频道维护 **Merkle tree**（按时间分桶，叶 = 事件 id hash）。
- 两节点定期交换 root；不同则二分找差异区间 → 只拉缺失。
- watermark = (last_created_at, last_id)；新节点先拉最近 7 天，再后台补。

### 5.3 本地存储与裁剪

```
SQLite 表：
  events(id PK, channel, kind, created_at, pubkey, content_blob, sig, seen_at, expired_at)
  channels(id PK, meta_blob, quota_bytes, used_bytes, policy)
  dht_store(key, value, expires_at, publisher)
  peers(node_id, endpoints, last_seen, score)
  watermarks(channel, peer_node, since_id)

裁剪规则（每频道独立）：
  - 事件 exp 到点删除 content_blob，保留 id/签名摘要（可配）
  - used_bytes > quota → 按 (重要性权重, created_at) LRU 淘汰
  - 重要性：pinned/admin/replied_to > 普通消息 > 已读旧消息
```

- 默认 quota：手机 200MB/频道，桌面 1GB/频道，总上限用户可设。
- 附件（blob）单独存，引用 hash；未引用 blob 7 天 GC。

### 5.4 离线消息

- 发送方：目标在线直发；不在线 → 找频道中在线且 score 高的节点“暂存”，或发到用户自配 archival relay。
- 暂存节点：存 ≤ 24h、≤ 1MB/目标、总 quota 内；目标上线来拉。
- UI 三态：已发送（本地）/ 已中继（≥1 节点收）/ 已读（对方回执）。

---

## 6. 传输层（IPv6 / NAT / QUIC）

### 6.1 连接优先级

1. IPv6 全球地址 + QUIC（UDP）直连；同时本地监听，允许入站。
2. 公网 IPv4 + QUIC 直连。
3. STUN 拿映射地址 → 双方同时 UDP punch（IPv4/IPv6 都可用）。
4. UPnP/NAT-PMP 尝试映射（用户可关）。
5. 失败 → 选中继 relay（社区/自建/用户列表）。

### 6.2 握手（Noise 或 QUIC-TLS 双壳）

- 外层：QUIC + TLS 1.3（证书自签，公钥 = node_id 绑定）。
- 内层：每帧仍带事件签名；relay 看不到明文（若内容加密）。
- 连接建立后双向发 `HELLO{node_id, pk, channels[], features, sig}`。

### 6.3 保活与重连

- QUIC idle timeout 30s；应用层 ping 15s。
- 指数退避重连：1s,2s,4s… max 60s + 抖动。

---

## 7. 防滥用（Relay / 转发节点保护）——核心章节

> 原则：**转发必须消耗请求方资源，且放大系数 ≤ 1**。

### 7.1 五层防线

**L1 订阅制**：relay 只转发“接收方明确订阅的 channel”，且只存自己加入的频道。没有订阅关系不转发。

**L2 inv/getdata（先问后要）**：
- 收到事件 → 只发 `INV{ids}`；对方回 `GETDATA{ids}` 才发完整事件。
- 对同一 connection 在途 GETDATA ≤ 32；超了排队或拒。

**L3 动态 PoW**：
- 每事件 meta 含 `nonce`，要求 `leading_zeros(sha256(event||nonce)) >= difficulty`。
- difficulty 由频道 policy 定（默认 0=不启用；滥用时 relay 可在 HELLO 里建议上调）。
- relay 过载时临时 +1..+2，客户端自动重算。

**L4 令牌桶 + 连接配额**：
- 每 IP/前缀：msg/s 上限；每 conn：in-flight 上限；每频道：bytes/s 上限。
- 超频：先降级（只发 inv），再 ban 5min，再 ban 1h。

**L5 信誉与隔离**：
- 每 pubkey/node 本地 score：验签失败 -10，超频 -5，合法 +1。
- score < 0 拒服务；黑名单 gossip 但只作参考（防投毒不自动封）。
- 单 /64 或 /24 最多 N 连接，防 Sybil 占满。

### 7.2 防放大与反射

- 任何请求响应大小 ≤ 请求大小（challenge-response 前不回大数据）。
- 不提供“给我所有频道消息”接口；只按 since/ids 拉。
- FIND_VALUE 最多回 k 个 value，每个 ≤1KB。

---

## 8. 威胁模型与缓解（Checklist）

| 威胁 | 缓解 |
|---|---|
| 私钥丢失 | 种子+Shamir 备份；UI 强制确认已备份 |
| 私钥泄露 | 设备子密钥；吊销事件；PFS 限损 |
| Sybil 造节点 | NodeId PoW + 子网限连 + 多路径 lookup |
| 日蚀攻击 | 多 bootstrap、桶多样性、校验 endpoints 多源 |
| DHT 投毒 | 所有 value 验签 + TTL + 配额 |
| 重放 | ts 窗口 + nonce 缓存 + exp |
| 垃圾消息 | 频道 PoW + 成员限制 + relay 配额 + 本地隐藏 |
| 存储 DoS | quota + LRU + exp + 拒超大 |
| 无 PFS 历史泄露 | Double Ratchet（私聊）+ MLS（群） |
| 元数据泄露 | 固定填充、延迟混合、可选 Tor/SOCKS；文档明示局限 |
| 中间人 | 带外安全码核对；TOFU 提示 |
| 崩溃损坏 | SQLite WAL + atomic rename；写前校验 |

---

## 9. 本地存储可靠性

- SQLite：`PRAGMA journal_mode=WAL; synchronous=NORMAL; foreign_keys=ON;`
- 大 blob 用 content-addressed 文件：`blobs/sha256/ab/cd…`；先写 tmp→fsync→rename。
- 启动时校验：随机抽样 1% 事件重算 hash/sig；损坏隔离到 `quarantine/`。
- 配置与种子：OS keychain（Keychain/DPAPI/secret-service）加密；明文永不落盘。

---

## 10. 测试与验收（必须做）

### 10.1 单元
- 事件规范化/签名/验签 cross-lang（Rust/Go/JS 互验）。
- k-bucket 插入/淘汰/refresh；NodeId PoW 校验。
- 令牌桶、PoW、inv/getdata 状态机。
- Ratchet/MLS 消息乱序/丢失/重放。

### 10.2 集成（模拟网络）
- 100 节点、30% churn、丢包 5%、延迟 50ms：DHT lookup 成功率 > 99%。
- 频道 1000 人，每人 1msg/s，跑 1h：无 OOM，quota 生效，CPU < 30%。
- 攻击者 10 节点狂发垃圾：合法节点不受影响，垃圾不自传播。

### 10.3 混沌
- kill -9 随机节点、拔网线、时钟回拨 1h、磁盘满：恢复后不崩、不丢已 commit 数据。
- NAT 模拟（full-cone/symmetric）：打洞成功率统计，fallback relay 可用。

### 10.4 安全审计
- 第三方密码学审计（尤其密钥派生、Ratchet、MLS 集成）。
- fuzz：wire 协议、CBOR 解析、SQLite 输入。

---

## 11. 推荐参数默认值（起步）

```
K=20, α=3, bucket_refresh=10min, rpc_timeout=2s
node_ad_ttl=30min, content_ttl=1h, channel_anchor_ttl=24h
pow_leading_zero_default=0 (频道可设), sybil_pow=16
msg_rate_per_conn=20/s, in_flight_per_conn=32
max_event_bytes=64KiB, max_value_dht=1KiB
channel_quota_mobile=200MB, desktop=1GB
msg_ttl_default=30d, offline_hold=24h
quic_idle=30s, ping=15s
```

---

## 12. 实现里程碑

- M1 身份+事件+SQLite+签名（单进程可收发）
- M2 Kademlia DHT + bootstrap + 多节点发现
- M3 QUIC/UDP + IPv6 直连 + STUN 打洞 + HELLO
- M4 频道同步（inv/getdata + Merkle 反熵 + quota）
- M5 加密层（X25519+AEAD → Double Ratchet → MLS）
- M6 relay 防滥用（PoW+令牌桶+信誉）
- M7 archival/离线暂存 + 送达状态
- M8 审计/模糊/混沌测试 → 公开测试网

---

## 13. 你原话里需要修正的 3 个隐含假设

1. “每个节点存所有加入频道的所有数据” → 改为“在 quota 内按策略存最近/重要数据，老数据交 archival”。
2. “全程非对称加密” → 实际是“非对称做身份/封密/握手，对称做内容，PFS 做会话”。
3. “无中心服务器” → 改为“无强制中心；bootstrap/relay/archival 可替换、可自建、可多中心”。

做到这三点，系统才真正健壮可靠，而不是 demo 级。

