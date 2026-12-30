# 更新日志

本文件记录 `wist-contracts` 的所有重要变更。格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循[语义化版本](https://semver.org/lang/zh-CN/)。

## [0.27.6] - 2026-12-30

### 新增

- 暴露面扩展事实升到 `wist.extfact.exposure/v4`（`EXTFACT_EXPOSURE_SCHEMA_V4`），把
  调查报告里已有但 v3 事实装不下的内容补进结构化数据：
  - `ExposureExternalReachabilityFact` 新增可选证据字段：`latency_ms`、`started_at` /
    `finished_at`（本目标探测窗口）、`hit_ttl` / `hit_tos`（命中的入站 SYN）、`source_ip` /
    `source_port`（灯塔本地源元组，NAT 前）；
  - 顶层新增 `external_probes[]`（`ExposureExternalProbeFact`：灯塔展示名、模式、任务号、
    探测窗口与 `ExposureCoverageFact` 覆盖计数）、`external_targets[]`
    （`ExposureExternalTargetFact`：地址粒度扫描清单，含 0 开放端口被跳过的地址）、
    `external_claims[]`（`ExposureExternalClaimFact`：证明/证伪/未决的命题与证据）；
  - 新增闭集 `EXTERNAL_PROBE_MODES`（`existing_listener` / `test_listener`）与
    `EXTERNAL_CLAIM_VERDICTS`（`proof` / `disproof` / `undecided`）；`validate()` 逐项校验。
- 新增 `fixtures/extended-fact/exposure-v4.json`；v1/v2/v3 载荷仍可反序列化（消费方兼容），
  但 `validate()` 版本闸门切到 v4。

## [0.27.5] - 2026-12-29

### 新增

- `GovernedSoftware`（DSNAP `governed_software[]`）新增可选 `product_id`（规范产品 id，
  跨平台归一用的键，如 `postgresql`；取不到时为空串）。与 `package_name` 不合并：包名带
  发行版/版本段，补丁与 advisory 按包发。旧生产者不带该字段时反序列化为空串。

## [0.27.4] - 2026-12-29

### 新增

- 暴露面扩展事实 `ExposureExternalReachabilityFact`（`wist.extfact.exposure/v3`）新增可选归属证据字段：
  `inbound_match`（闭集 `EXTERNAL_INBOUND_MATCH_VALUES`: `source_tuple` / `probe_marker` / `legacy`）、
  `marker_ttl` / `marker_tos`（灯塔下发探测信标基准）、`marker_hops`（`1..=64`）、
  `dscp_cleared`、`inbound_ambiguous`；旧事实缺这些字段仍可读。
  `validate()` 对新增闭集/范围做校验。

## [0.27.3] - 2026-12-29

### 新增

- `EXTERNAL_TERMINATED_AT_HOST` 闭集新增 `not_exposed`：
  可达但本机入站观测（观测器可用、时间窗可验证）未匹配到可归属入站 SYN 时，
  判定该目标未到达本机（无暴露面）。

## [0.27.2] - 2026-12-28

### 新增

- `ExternalTargetResult` 新增可选 `source_port`：灯塔外部探测使用的本地源端口，
  供 agentd 将本机入站 SYN 唯一归属到对应外部目标（NAT 改写源端口时消费方应保持 `unconfirmed`）。

## [0.27.1] - 2026-12-28

### 新增

- 外部端口扫描状态闭集 `EXTERNAL_SCAN_STATES` / `ExternalScanState` 新增 `pending`：
  灯塔 claim 只读扫描缓存，缓存缺失/过期时返回 `scan.state=pending`（扫描进行中），
  避免认领被冷扫描阻塞；消费方将 `pending` 视为扫描未完成，不读成「未暴露」。

## [0.27.0] - 2026-12-28

### 新增

- 暴露面扩展事实升级到 `wist.extfact.exposure/v3`（`EXTFACT_EXPOSURE_SCHEMA_V3`）：新增可选
  `external_reachability[]`（`ExposureExternalReachabilityFact`：`vantage_id` / `vantage_kind?` /
  `lighthouse_id?` / `external_ip` / `family` / `kind` / `sharing?` / `proto` / `port` / `outcome` /
  `local_port?` / `terminated_at_host` / `local_inbound?` / `port_source` / `scan_state?` /
  `scan_expires_at?` / `observed_source_ip?`），`validate()` 对 v3 做版本闸门与闭集校验；
  v1/v2 旧载荷仍可在消费方兼容读取。
- 外部目标契约类型 `ExternalTarget` / `ExternalTargetResult` / `ExternalTargetScan` /
  `ExternalPortSource` / `ExternalScanState` / `ExternalTargetOutcome`（`investigation.rs`），
  及闭集常量 `EXTERNAL_PORT_SOURCES` / `EXTERNAL_SCAN_STATES` / `EXTERNAL_TERMINATED_AT_HOST` /
  `EXTERNAL_LOCAL_INBOUND_TOKENS`。
- `ExternalTarget` 新增可选 `port_mappings[]`（仅作本机端口匹配提示）。

## [0.26.0] - 2026-12-28

### 新增

- 客户外部地址快照契约 `wist.external_addresses/v1`（`ExternalAddressSnapshot` /
  `ExternalAddress` / `ExternalAddressKind` / `AddressSharing` / `ExternalAddressFamily` /
  `PortMapping` / `PortMappingProto`）与 `parse_external_address_snapshot` 校验（逐条跳过非法条目并返回
  warning，不因单条坏数据拒绝整份快照）。
- 外部目标策略 `ExternalTargetPolicy`（`external_target_policy`：`scan_ttl_seconds` /
  `max_addresses` / `max_ports_per_address` / `max_external_targets` / `port_scan_enabled`），带默认值与
  serde 缺省回落。

## [0.25.0] - 2026-12-28

### 新增

- 暴露面扩展事实升级到 `wist.extfact.exposure/v2`：逐端口实测新增灯塔侧网段
  `vantage_network` 与方向结论 `direction`；新增逐灯塔 `reachability_directions[]`
  （含认领失败灯塔的 `failure_class`），在 Atlas 中可直接回答「与哪个网络之间可出/可入」。
  旧 `v1` 载荷仍由消费方兼容接收。

## [0.24.5] - 2026-12-27

### 新增

- 暴露面扩展事实 `network_exposure_level` 支持 `0..=4`：新增 `4`（机密网），
  `network_exposure_threat_level(Some(4))` 映射为 `none`。

### 变更

- 网络暴露等级映射调整：`0→high`、`1→medium`、`2→low`、`3→low`、`4→none`，
  `ExposureExtendedFact::validate()` 接受 `0..=4`。

## [0.24.4] - 2026-12-27

### 变更

- `weak-passwords` 题面 summary 口径改为“随独立弱口令字典库下发”（字典不再随 `wist-knowledge` 发布）。

## [0.24.3] - 2026-12-26

### 新增

- 暴露面扩展事实 `wist.extfact.exposure/v1`（`ExposureExtendedFact`）：`exposure` 调查完成时
  由 agentd 产出，供 Atlas 入库并在主机拓扑展示。载荷：`observed_at` / `command_id` / `topic=exposure` /
  `host { host_name, machine_id? }`、`network_exposure_level?`（0..=3）、`threat_level`（与等级声明
  映射一致：`0→high` / `1→medium` / `2→low` / `3→none` / 未设置 `unknown`）、
  `listeners[]`（完整监听集合：`proto/address/port/bind_scope/uid?/pids?/process_names?`）、
  `reachability[]`（vantage 逐端口实测：`outcome` + `observed_source_ip?` + `egress_attribution?` +
  `binding_outcome?`/`binding_port?`）。闭集与 `validate()` 同上；样本：
  `fixtures/extended-fact/exposure-v1.json`。
- 调查题面注册表新增 `weak-passwords`（弱口令，Linux / root）：节 `weak-passwords.accounts` /
  `weak-passwords.dictionary` / `weak-passwords.scan`，参数 `limit` / `max_seconds`，
  `platforms=["linux"]`、`privilege=RequiredRoot`、`sensitivity=secret_metadata`、
  `report_schema=wist.investigation.weak-passwords/v1`。

## [0.24.2] - 2026-12-23

### 修复

- `FileGlob` / `is_file_target` / `is_explicit_path` / `is_glob_path` 接受 Windows 绝对路径：
  盘符（`C:\...` / `C:/...`）、UNC（`\\server\share\...`）以及扩展长度前缀
  （`\\?\C:\...`、`\\?\UNC\...`）。此前只认 Unix 前导 `/`，网关会拒绝所有 Windows 文件日志单元。
- `has_glob_meta` 不再把 `\\?\` / `\\.\` 前缀中的 `?` 当通配符；`**`、相对路径、
  `\\.\` 设备命名空间及服务器/共享名里的通配符仍拒绝。

## [0.24.1] - 2026-12-21

**Windows 事件日志来源的 Event ID 过滤参数。**

### 新增

- `ExporterEventFilter { include_event_ids, exclude_event_ids }`，只允许挂在
  `win-evtx-*` 导出器来源上；`WorkSpecSource` / `WorkSpecSourceV2::Exporter` 均可携带，
  v1/v2/v3 转换时保留；
- 参数 schema 的 `event_filter` 字段与形状校验；
- `collection_reason_kind::AGENT_TOO_NEW`：旧单元不适用于超过其上限的新 agent。
- `TelemetryRecord.host_ip` / `DataFrame.host_ip`：可选的主机 IPv4 信封事实；旧记录/旧帧缺省为空，帧上为空时不序列化。

## [0.24.0] - 2026-12-20

**Windows Sysmon 网络连接 → 流记录（`wist.sysmon_flow/v1`）与 `SysmonFlow` 来源。**

### 新增

- 模块 `sysmon_flow`：记录 `SysmonFlowRecord`（schema `wist.sysmon_flow/v1`），一条 = 一次
  Sysmon Event ID 3 连接事件；`traffic_role=endpoint`、`instigated_by` / `initiated_direction`
  与 `wist.host_flow/v2` 同词表；**不含 `packets` / `bytes`**（Sysmon 没有，不能把未知写成 0）。
  常量：`RECORD_SCHEMA_V1`、`SOURCE_SYSMON`、`CHANNEL_SYSMON_OPERATIONAL`、
  `EVENT_ID_NETWORK_CONNECTION`、`PROTOCOL_TCP` / `PROTOCOL_UDP`。
- `CollectionSourceKind::SysmonFlow`：`target` 只认 `Microsoft-Windows-Sysmon/Operational`
  （大小写不敏感）；内容形态 `FlowRecords`、执行形态 `periodic_export`、目标模式 `curated_exporter`。
- `WorkSpecSourceV2::SysmonFlow { target }`，v1 ↔ v2 互转；`EXECUTABLE_SOURCE_KINDS` 增加
  `SysmonFlow`；`is_executable_source` / `accepts_target` 校验通道名。

### 兼容性

- `CollectionSourceKind::ALL` 由 13 → 14；新增枚举值对穷举 match 的下游是破坏性变更（0.x 次版本）。
- 旧 v1/v2/v3 报文解析不变；未知 `kind` 仍按未知来源拒绝。

## [0.23.1] - 2026-12-20

**采集产物来源必填与敏感度保守默认（P1 收口）。**

### 新增

- `TelemetryRecord` / `DataFrame` 增加 `validate_origin()` / `has_origin()` 与
  `validate_origin_fields()`（D8 配套）：采集产物必须携带非空 `family` / `unit`；
  旧 spool / 旧帧仍按 `#[serde(default)]` 兼容读取。
- `TelemetryRecord::effective_sensitivity()` / `DataFrame::effective_sensitivity()`：产物未携带敏感度时回落到保守默认
  `(organization, high_cost)` → `restricted`（D9）。
- `UnitSensitivity::from_dims()` / `conservative()`：按两维归一化并派生 `policy_tier`；
  `conservative()` 的 `redaction_groups` 留空，由数据面按策略表查。

### 兼容性

- 纯加性 API 与文档；旧报文解析行为不变。

## [0.23.0] - 2026-12-20

**采集敏感度 v3 契约与采集结果/授权模型收尾（D5/D6/D9/D10）。**

### 新增

- `WorkSpec` v3：每单元可携带 `UnitSensitivity`（`impact_scope` / `exploitability` / `policy_tier` / `redaction_groups`）；
  `encode_for_schema("v3")` 与 `parse_any` 支持 v3，旧 v1/v2 报文继续可解析（D9/P6）。
- `TelemetryRecord` / `DataFrame` 增加加性 `sensitivity` 元数据字段（旧帧兼容）。
- `LogsCapabilities` 协商支持 `work_spec_schema_versions` 的 `v3`。

### 变更

- `AgentLocalCollection` 删除旧 `status` / `detail` 字段与 `collection_status` 常量；旧报文反序列化时
  按 `status` 映射到 `(prerequisites, result)`（`ok→ready/success`、`degraded→ready/partial`、
  `failed→ready/failure`、`paused→ready/cancelled`、`unknown→ready/pending`）。
- `StandingWork` 与下发给 agentd 的 `StandingWorkWire` 删除 `proposal_id` 字段（D6）。
- v1 `WorkSpec` wire 格式标记弃用并记录下线窗口（计划 contracts 0.24 / gateway 0.90 / agentd 0.73 删除）。

### 兼容性

- **破坏性**（0.x 次版本）：`AgentLocalCollection` 与 `StandingWork` 的构造/字段访问需按新模型调整；
  旧线报文仍兼容读取。

## [0.22.0] - 2026-12-19

### 新增

- **采集正交化 P1/P2 契约补强**：
  - `SelectionUnitOrigin` 与 `SelectionBasis.selected_unit_origins`（D8 选中来源审计；
    旧快照缺省为空列表，序列化时空列表省略）。
  - 执行形态闭集 `execution_shape` 与目标寻址模式闭集 `target_mode`，并由
    `CollectionSourceKind::execution_shape()` / `target_mode()` 派生（D2）。
  - 来源参数 schema：`SourceParamKind` / `SourceParamSpec` / `source_param_schema(kind)`
    与 `CollectionSourceKind::param_schema()`，与 `WorkSpecSourceV2` 的 kind-tagged 字段对应（D2）。
- `EXECUTABLE_SOURCE_KINDS` 补齐 `InterfaceFlow`，与 `is_executable_source` 的可执行判据一致。

### 兼容性

- 均为加性字段/常量/函数；旧 JSON 缺少 `selected_unit_origins` 可正常解析，
  `SelectionBasis.validate()` 仅校验已提供的 origin 条目。

## [0.21.0] - 2026-12-19

### 新增

- **采集正交化契约（D3–D9）**：
  - 内容形态闭集 `content_kind`（`Logs` / `Metrics` / `FlowRecords`）与 `collect_flows` 能力；
    采集作用域 `collection_scope`（`host` / `container` / `service_instance`）与单元来源
    `unit_origin`（`curated` / `host_config`）。
  - `WorkSpecV2`（显式类型化来源）与 `WorkSpec` schema 版本协商（`v1` / `v2`）；
    `WorkSpec::parse_any` / `encode_for_schema` 兼容新旧两版，`WorkSpecError` 区分 JSON 与 schema 错误。
  - 选中依据 `SelectionBasis` / `SelectionFact` / `SelectionExclusion` / `SelectionTargetExclusion`；
    `StandingWork` 增加 `grant_origin` / `spec_origin`（存储/管理面可见，下发 agentd 经
    `serialize_standing_works_wire` 裁剪，线格式不变）。
  - 采集敏感度两维模型 `sensitivity`：`impact_scope` × `exploitability` 的 3×3 策略档推导、
    混合内容取最严，以及调查/证据旧 6 档的单向兼容映射。
- **`LogsCapabilities` 能力字段**：`content_kinds` / `work_spec_schema_versions` 及 `validate()`。
- **本机采集结果扩展**：`AgentLocalCollectionTarget` 与 `AgentLocalCollection.collection_targets`，
  并补充 `CollectionReason` / `AgentLocalCollection` / `AgentLocalCollectionTarget` 的闭集校验。

### 变更

- 采集来源与状态闭集统一提供 `is_valid()` / `validate()`；`WorkSpecSourceV2` 统一通过
  `source_kind()` 派生线上 kind 名称，消除重复映射。

### 兼容性

- `WorkSpec` 解析/编码错误类型改为 `WorkSpecError`，对错误类型做匹配的消费方需同步。
- 新增结构体字段（如 `StandingWork` / `AgentLocalCollection`），直接构造结构体的消费方需补齐字段。

## [0.20.0] - 2026-12-18

### 新增

- **调查题面注册表**（`investigation`）：7 个 `EvidenceTable` 题面（`disk` / `load` /
  `accounts` / `persistence` / `exposure` / `logins` / `telemetry-health`）的元数据、
  参数校验（按题强类型，拒绝跨题/未知参数）、参数边界常量与 `on_busy` 闭集；
  报告敏感度词表与兼容字段。
- **迁出通道契约**（`agent_channel`）：自检 / 限时观测 / 事实抽取的 kind 映射、
  参数校验与 `WatchFlowParams` / `FactExtractParams` 类型。
- **能力上报加性字段**：`SelfCheckCapabilities` / `WatchFlowCapabilities` /
  `FactExtractionCapabilities`。
- **`command_id` 公共校验**：命令 id 长度与字符集统一口径。

### 变更

- `WatchFlowTargetError::as_message` 统一为中文可读文案（与迁出通道校验一致）。

## [0.19.0] - 2026-12-17

### 变更

- **采集来源 `InternalFlow` 改名为 `WatchFlow`**：`CollectionSourceKind::InternalFlow`
  → `CollectionSourceKind::WatchFlow`，`as_str()` / `EXECUTABLE_SOURCE_KINDS` /
  `is_executable_source` 同步输出 `WatchFlow`；规则 target 语法不变
  （`rule:<id>|cidr:<cidr>[|cidr:...][|port:<n>...][|iface:<name>]`）。
  模块 `internal_flow_rule` → `watch_flow_rule`，类型/函数改名：
  `WatchFlowCidr` / `WatchFlowTarget` / `WatchFlowTargetError` /
  `parse_watch_flow_target`；常量改为 `MAX_WATCH_FLOW_CIDRS` /
  `MAX_WATCH_FLOW_PORTS` / `WATCH_FLOW_RULE_ID_MAX_LEN`。
- 记录 schema `wist.internal_flow/v1`、`InternalFlowRecord` 与查询面名称**保持不变**
  （采集面命名与记录类型解耦）。

### 兼容性

- **破坏性**：`CollectionSourceKind::InternalFlow`、`internal_flow_rule` 模块及其
  `InternalFlow*` 类型不再存在；消费方（agentd / gateway）需同步改名并升级到
  本版本。尚未下发的旧授权若 `kind` 写的是 `InternalFlow`，平台侧需重新下发
  `WatchFlow`。

## [0.18.2] - 2026-12-17

### 新增

- **流来源/角色词表 `flow_origin`**：`traffic_role`（`endpoint` / `forwarded` /
  `unknown`）、`instigated_by`（`local` / `remote` / `unknown`）、
  `initiated_direction`（`in` / `out` / `unknown`）与 `tcp_flags` 证据串
  （`syn` / `syn+ack`）。`forwarded` 只属于 `traffic_role`，用于 routing peer /
  NAT 网关 / k8s Node 等两端均非本机的转发流量；此时 `instigated_by` 保持
  `unknown`，不得因 hook 方向是 egress 就判成 `local`。
- **内网关注流记录 `wist.internal_flow/v1`**（`internal_flow` 模块）：会话级记录
  （`first_seen` / `last_seen` / `bytes` / `packets` + `rule_id` + 来源角色/发起方），
  与 `host_flow/v1` / `nic_flow/v1` 的窗口聚合分开；`validate()` 锁闭集、
  `forwarded/unknown` 的 `instigated_by=unknown` 约束与 `partial_reason` 闭集。
- **内网关注采集来源 `InternalFlow` 与规则 target**（`internal_flow_rule` 模块，
  `work.rs` 重新导出）：新增 `CollectionSourceKind::InternalFlow`，`target` 语法为
  `rule:<id>|cidr:<cidr>[|cidr:...][|port:<n>...][|iface:<name>]`；
  `parse_internal_flow_target` 校验 CIDR 主机位/前缀、端口范围与闭集上限，
  `InternalFlowTarget::matches` 锁定「CIDR 任一端命中 + 端口任一端命中」口径。
- **窗口流记录 v2**：`wist.host_flow/v2` / `wist.nic_flow/v2`（`HostFlowV2Record` /
  `NicFlowV2Record` 别名，`from_v1` 转换 + `validate`）。在 v1 字段集上恒增
  `traffic_role` / `instigated_by` / `initiated_direction`，可选 `tcp_flags`；
  `deny_unknown_fields` 与 v1 版本闸门不变。

### 兼容性

- 纯新增模块与词表常量，未改动既有类型与线上 JSON；旧消费方不受影响。

## [0.18.1] - 2026-12-16

### 新增

- **扩展事实契约 `wist.extfact.process/v1`**（`extended_fact` 模块）：调查任务完成时
  产出的进程扩展事实，用于把 `ppid` / 账号 / `executable` / 真实启动时间合并进 Atlas
  进程视图；与调查报告（`IVSREP` → evidence）分开，不走 discovery 的 `stale_at` 语义。
  - `ProcessExtendedFact::validate()` 校验 `schema` / `topic` 闸门、账号 `kind` 闭集
    （`unix-uid` / `windows-sid`）与必填非空；键集由 `deny_unknown_fields` 锁定。
  - `identity` 必须与 discovery 的进程身份令牌同源且**必填非空**，Atlas 仅按
    `(tenant, host, pid, identity)` 匹配，避免 PID 复用误合并。
  - 首期不包含 `command_line` / `process_state` / `memory_rss`。
- 标准样本 `fixtures/extended-fact/process-v1.json`。

### 兼容性

- 纯新增模块与 fixture，未改动既有类型；旧消费方不受影响。

## [0.18.0] - 2026-12-13

### 新增

- **办公终端三面进发现闭集**：`DISCOVERY_ASPECTS` 由 8 个增至 11 个 ——
  `session`（谁在用这台机器，每会话一条）、`autostart`（开机自启/持久化点）、
  `device`（外设与可移动存储）。
- **软件与补丁不新开面**：复用已有的 `package`（契约里早就有，agentd 侧尚未实现）。
  不为一个已存在的面再发一版契约，也不让网关多一套词表。

### 为什么是三个新面而不是塞进 `host`

一台机器可以同时有控制台会话、RDP 会话、服务会话；自启动项与 USB 设备也都是**多条**。
塞进主机属性表达不了"多条"，而闭集里加面是一次性成本、长期可下发。

### 兼容性

- **破坏性**：`DISCOVERY_ASPECTS` 长度变化会让 `[&str; N]` 的硬编码消费方编译失败
  （这是刻意的：逼调用方跟着改成闭集驱动）。
- 网关与知识库必须**先于** agentd 升级到 0.18.0：否则下发的 `session/autostart/device`
  会被旧闭集判为未知方向，整张策略表校验失败。

## [0.17.11] - 2026-12-13

### 修复

- **`EXECUTABLE_SOURCE_KINDS` / `is_executable_source` 补上 agentd 本来就能采的指标 kind**：
  `KafkaCluster`、`MysqlInstance`、`PostgresInstance`、`DorisCluster`、`KeyProcessMetrics`、
  `ContainerMetrics`。

  以前这 6 个 kind 一律被判成「agentd 不能执行」，后果不是“少一个面”而是**整包装载失败**：
  知识库的 `linux-kafka-metrics` 单元声明 `KafkaCluster` + `auto`，网关装载时报
  `unit linux-kafka-metrics: status = active but no source agentd can collect`，
  一个单元把整份目录顶掉。agentd 侧同样受影响：`WorkSpecUnit::unsupported_sources`
  会把这些来源报成 `unsupported`，即使对应的指标探针一直在采。

  判定一律复用 `CollectionSourceKind::accepts_target`（自探域 `target` 只认空 / `auto`；
  `KeyProcessMetrics` 必须是可解析的签名列表），不另写一份规则。

### 兼容性

- 纯放宽：原本合法的内容不受影响；原本被判非法的自探指标来源现在会被接受。
- 网关不需要改代码，抬 patch 版本即可（知识库与网关的启动失败随之消失）。

## [0.17.10] - 2026-12-12

### 新增（Windows 服务面）

- **`DISCOVERY_ASPECTS` 增加 `"service"`**（7 → 8）：Windows 服务是一个**独立实体面**
  —— 服务有自己的启动类型、账户、可执行路径，和"进程在不在跑"不是一回事。
- **`DISCOVERY_PLATFORMS` 增加 `"windows"`**（2 → 3）：网关按平台过滤策略时，
  闭集里没有 windows 会让 Windows 机器的策略**全部静默落空**（看起来像"没下发"）。

### 兼容性

- 纯追加。策略表（`wist-knowledge/aspect-policies.toml`）需要为 `service` 补一行
  （默认周期/上下限），否则该面只用探针内置默认值。

## [0.17.9] - 2026-12-12

### 新增

- **`CHANNEL_DISABLED`**（`"channel_disabled"`）：通道存在、权限也够，但被管理员关闭。
  与 `channel_missing`（通道不在）、`no_content`（这轮没有）都不同 —— 关着的通道只回空集，
  与"安静"看起来一模一样。
- **`WIN_EVTX_CHANNEL`**（`"win-evtx-channel"`）：附加通道的 exporter id，
  形如 `win-evtx-channel:<通道名>`。单开一个 id 而不是让 `win-evtx-system` 带 arg：
  后者的语义是"那个固定通道"，允许它带别的通道名会让写法合法但不合语义。
  **通道名不允许通配**（`*` / `?`）：一条 `*` 等于把整机所有通道灌进网关。

### 兼容性

- 纯追加；平台过滤仍由 agentd 的 `LogsCapabilities.exporters` 负责。

## [0.17.8] - 2026-12-12

### 新增（Windows 事件日志的 exporter 词表）

- **`WIN_EVTX_SYSTEM` / `WIN_EVTX_APPLICATION`**（`"win-evtx-system"` / `"win-evtx-application"`）：
  Windows 事件日志的两个采集通道，加进 [`EXPORTER_IDS`]。
- **为什么是两个 id 而不是一个**：Security 通道要 `SeSecurityPrivilege` 且依赖审计策略
  （没有策略时"永远不会有事件"），System/Application 谁都能读、噪声也完全不同。
  合成一个 id 就做不到"只派 System"这种最常见的部署形态。

### 兼容性

- 纯追加。平台过滤仍由 agentd 的 `LogsCapabilities.exporters` 负责：Linux/macOS 的 agentd
  不会声明这两个 id，网关据此不下发；`is_executable_source` 本身是按词表判断、不看平台。
- 网关侧要能派这两个 exporter（把对应采集单元开 `active`），见本仓约定的"四侧同改"。

## [0.17.7] - 2026-12-12

### 新增（Windows 采集面：把「为什么没有数据」分开）

新增 4 个 `collection_reason_kind`，**都是既有值的"更精确版本"**，不是新功能面：

- **`audit_policy_off`**：通道读得到、权限也够，但目标事件**根本不会被产生**（Windows
  Security 通道在默认审计策略下就是这样）。与 `no_content` 的分界是「永远不会有」vs「这轮没有」——
  混用会让现场得出"这台机器很干净"的相反结论。
- **`channel_missing`**：通道不存在（角色未安装 / 镜像裁剪 / 名字拼错）。与 `no_content`、
  `permission` 是三个不同结论，混成一个值排障第一步就走错方向。
- **`protected_process`**：PPL 进程（Defender、LSA 等）连 LocalSystem 也打不开。
  与 `permission` 的分界是「永远读不到」vs「提权就能读」。
- **`sharing_violation`**：文件被写方独占打开（`ERROR_SHARING_VIOLATION` = 32）。
  与 `permission`（`ERROR_ACCESS_DENIED` = 5）是**不同错误码**，处理方向相反（请对方放开共享
  vs 提权）。

### 版本号说明

按**补丁**号发布（0.17.6 → 0.17.7），尽管这是「新增公开常量」。原因不是语义化版本写错，而是
Cargo 的兼容规则：`wist-api` / `wist-metrics` / `wist-validate` 都声明 `wist-contracts = "0.17"`
（`^0.17` = `>=0.17.0, <0.18.0`）。发 0.18.0 会让这条链**解析失败**，被迫同时发四个 crate
才能开始用这四个字符串常量；发 0.17.7 则整条链直接可解析。

这与本仓既有做法一致（0.17.5 新增 `CollectionSourceKind::InterfaceFlow` 也是补丁位）。
真要做**破坏性**契约变更时再升 0.18 / 1.0，并走协调发布。


### 兼容性

- **纯追加**：只新增常量与 `ALL` 中的条目，不改任何既有结构或取值。
- ⚠️ **网关/页面若对 `kind` 做闭集校验，必须与 agentd 同版本升级**；否则收到新值时
  要么丢弃、要么把整条采集状态判成非法。发布顺序：contracts → 网关 → agentd。
- 旧版消费者不认识新值时的行为由各自决定；agentd 侧在 contracts 升级前用
  `detail` 前缀（`audit_policy_off: ...`）过渡。

## [0.17.6] - 2026-12-11

### 新增（网卡名由**平台按主机**指定）

- **`INTERFACE_FLOW_PLATFORM_TARGET`（`"platform"`）**：`InterfaceFlow` 的 target 可以写它，
  意思不是“一张叫 platform 的卡”，而是一条**声明**——「网卡由平台按主机落实」。
  背景：采集目录是全网一份，而网卡名是每台主机的局部事实（NetBird 的覆盖网接口可能是
  `wt0` / `wt1` / `enp1s0`），目录写死一个名字就等于把某台机器的局部事实当成全网事实。
- **`is_dispatchable_source(kind, target)`**：网关视角的「能不能派下去」。
  与 [`is_executable_source`] 只差一条：`InterfaceFlow:platform` **可派发**（网关派活前
  换成 `iface:<name>`），但 **agentd 不可执行**（它拿不到网卡名，也不该猜）。
- 配套：`is_platform_interface_flow_target(target)`（大小写不敏感，与 `auto` 同口径）。

### 兼容性

- 纯追加：没有改任何已有结构的字段，报文形状零变化。
- **`accepts_target` / `is_executable_source` 保持严格**：`platform` 仍不算“本机可执行”——
  这是故意的：agentd 收到未替换的 `platform` 必须报 `unsupported`（那是网关漏了替换的 bug 信号），
  而不是自己猜一张卡。网关侧请用 `is_dispatchable_source`。

## [0.17.5] - 2026-12-10

### 新增（第二个采集面：网卡全流量）

- **`CollectionSourceKind::InterfaceFlow`**：按网卡采「不做地址过滤」的全量流记录。
  target 语法 `iface:<name>`（1..15 字节，`[A-Za-z0-9_.@-]`），**拒绝 `auto` 与空** ——
  「按名字采」就是它的全部意义，接受 `auto` 会让平台无法预期拿到哪张卡。
  解析失败的错误文案直接告诉调用方该改什么（`InterfaceFlowTargetError::as_message`）。
- **`nic_flow` 模块**：`RECORD_SCHEMA_NIC_V1 = "wist.nic_flow/v1"` 与 `NicFlowRecord`
  （与 `HostFlowRecord` **同一类型**的别名，不是第二份形状）。两个面靠 `record_schema` 分，
  所以形状漂移在这里是编译错误而不是两份文档对不上。
- `is_executable_source` 认 `InterfaceFlow`（网关/管理面据此判定「这台机器能不能采」，
  不认就会出现「授权了但永远 `unsupported`」）。

### 兼容性

- 报文结构**零变化**：新 kind 是枚举取值，新记录 schema 是字符串常量，没改任何已有类型。
- 旧 agentd 不认识新 kind → 必须如实报 `unsupported`（不是静默忽略）。
- 消费方若有**穷尽匹配** `CollectionSourceKind` 的 `match`，升到本版后需要补分支（编译期提示，
  不会漏到运行期）。网关只需透传字符串，**零代码改动**。

## [0.17.4] - 2026-12-07

### 新增（凭据身份的唯一一份推导）

- **`credential` 模块**：`CredentialIdentity` / `CredentialSource` / `resolve_credential_key`，
  按 **k8s pod → 容器名 → 容器 ID（降级）→ 宿主端口** 推 `secrets/<engine>/<key>/` 目录名；
  什么都推不出来时返回 `None`（调用方跳过，**不**编 `addr-<ip>-<port>`）。
  背景：网关（审批计划 / 观测 join）与 agentd（自探读密码文件 / 投放匹配）各自抄过一份规则，
  漂移一次就是「已开通但读不到密码文件」+「采集中却永远未采」，两边都不报错。
- **容器名与「容器探针开没开」解耦**：名字拿不到时先按容器 ID 读运行时元数据，仍拿不到才退
  容器 ID；降级会在 agentd 侧打 `DbCredentialIdentityDegraded`（容器重建会换 ID，需重新投放）。
- **安全化逐层进行**：名字安全化后为空（纯标点）的那一层不算数，继续下一层 —— 否则多个
  容器会塌进同一个 `container` 目录。
- **关键服务证据新增 `k8s=<namespace>/<pod>`**：容器锚点若在同一次快照里有 pod 归属就写入
  （缺任一项不写）。网关据此把凭据身份算成 `pod-<ns>-<pod>`，与 agentd 自探同一口径；
  之前 k8s 上两边永远对不上。

### 兼容性

- 纯追加：新模块 + `evidence` 多一行字符串，**没有**任何报文结构 / 字段变化；
  旧读取方读到旧/新报文都不受影响。

## [0.17.3] - 2026-12-06

### 新增（采集结果落到具体实例）

- **`AgentLocalCollection.targets[]`**：agentd 上报采集结果时，除面级结论外再带上**每个采集目标**的
  成败 —— `target_ref`（`postgres:127.0.0.1:55432` / `postgres:container-<name>`）、`resource_ref`、
  `status`、`last_error`。管理面据此把「采集中 / 采集失败（原因）」显示到**具体实例**上，
  不再只能看到「这个采集面有几个目标失败」。
- **向后兼容**：字段缺省为空且空时不序列化 —— 旧 agentd 不发、旧网关读到旧报文都不受影响；
  新增结构体是 `deny_unknown_fields`，避免拼错字段名被静默忽略。

## [0.17.2] - 2026-12-04

### 修复（没有宿主发布端口的容器塔成一条）

- **定位符加一档「容器名」**：`locator = 端口 | 容器名 | unit/bundle | 镜像 repo`。
  容器只在容器内网监听（`-p 5432` 没发布到宿主）时，`endpoints` 为空，之前只能拿镜像 repo
  当定位符 —— 同镜像的多个副本会塔成同一条 key。现在用部署者命名的容器名
  （`docker compose` 服务名，重建不变）区分。
- 名字从 `snapshot.resources` 的 `container.name` 取，**不往 `GovernedSoftware` 加字段**：
  DSNAP 是 `deny_unknown_fields`，加字段会让旧读取方整帧拒收。
- 有宿主端口时**仍按端口**定位（现场 key 不变）。
- `evidence` 多一行 `container=<name>`，方便从页面反查是哪个容器。

## [0.17.1] - 2026-12-04

### 新增（关键服务判定 `key_service`）

- **`key_service::extract(host_id, &DiscoverySnapshot) -> Vec<KeyService>`**：从发现快照里
  提取「值得采集的服务实例」，按稳定键去重。网关用它决定开哪几面采集，atlas 用它画服务拓扑 ——
  **两侧共用这一份判据**（与 `fact_summary` 同一条纪律）。
- **稳定键** `host_id::service_type::locator`：locator 取稳定监听端口（< 32768、非回环优先）、
  镜像 repo 或 unit/bundle 名。容器 ID / PID / 容器 IP / revision **不进 key**：
  容器滚动重建时它们会变，但服务没变。
- **身份优先级**：镜像 repo（`source = image_tag`）> 包名 > 可执行名。
  `argv0` 锚点是完整路径，**不**参与类型匹配（避免 `/opt/postgres-backup/runner` 被误判）。
- **闭集 `service_type`**：postgres / mysql / mongodb / redis / kafka / rabbitmq / nats /
  pulsar / rocketmq / clickhouse / doris / oracle / memcached / nginx / httpd / caddy /
  haproxy / traefik / envoy / varnish。规则与 agentd 的治理分类同源。
- **排除**：`roles` 含 `agent` 的平台自身组件；认不出来路的业务进程不产生关键服务
  （避免每次换个名字猜一遍，交给人工标记）。
- **运行时形状闸**：非镜像身份（包名 / 可执行名 / unit 名）需要至少一个监听，
  或 `systemd_unit` / `container` / `app_bundle` 锚点。否则 `redis-cli` / `psql` /
  `mysql` 这类**客户端与工具**会仅凭名字被当成服务。镜像身份豁免（镜像本身是服务定义）。
- **确定性与兼容**：同一个 key 去重时优先「镜像身份 > 端点数 > 有版本」，同分用身份值
  字典序 tie-break；`extract` 输出按 key 升序。`version` / `endpoints` / `container_id` /
  `evidence` / `last_seen` 带 `serde(default)`，旧状态文件（`agents.json` / `registry.json`）
  在新版新增字段后仍可反序列化。
- `KeyService` 带 `evidence`（判定证据链）与 `last_seen`，供人工复核与页面展示。

### 兼容性

- 纯新增模块，不改既有类型；`0.17.x` 的使用方升级无行为变化，也不需要连带发版。
- 按 `0.17.x` 补丁版发：与 `0.16.1`（容器指标来源）同一处理方式 —— 新增面不破旧使用方，
  就能让已经被 `^0.17` 钉住的 api / metrics / validate / control / shared 直接受益，
  不必跑一遍连锁发版。

## [0.17.0] - 2026-11-30

### 新增（自定义采集目录：`ApplicationLog` 面 + 文件名后缀筛选）

- **`WorkSpecSource.suffixes`**（默认空，不序列化）：只采文件名命中这些**字面后缀**的文件。
  只对 `FileGlob` 有意义：`target` 是目录时（`/data/logs/myproj`），目录里往往混着归档 / 锁文件 /
  socket；`exclude_globs` 是减法（列不全），后缀是**加法**。
  - 匹配口径固定：大小写敏感、必须整段结尾（`app.log.1` 不命中 `log`）；`log` 与 `.log` 等价。
  - 只影响**文件族**（目录 / glob）发现，显式单文件目标不按后缀筛。
  - **非普通文件永不采**（子目录 / FIFO / socket / 断链 symlink），与后缀无关。
- **`validate_suffixes` / `file_name_matches_suffixes`**：形状与匹配语义的**唯一来源**
  （网关装载期、agentd 配置校验、管理 API 三处共用）。
- **`LogsCapabilities.suffixes`**（默认空，目前只有 `literal`）：agent 能承接的后缀筛选方式。
- **`CUSTOM_LOG_FAMILY = "ApplicationLog"` / `CUSTOM_LOG_UNIT_ID = "application-log"`**：
  自定义目录由网关**按主机配置**物化成这一条固定单元（不在知识库目录里），
  面与单元 id 需要一个稳定名字供帧、checkpoint 与排障文案对照。

### 兼容性

- 只增字段：老网关发来的 spec 没有 `suffixes`，`#[serde(default)]` 解成空。
- ⚠ 反方向不兼容：旧 agentd 收到非空 `suffixes` 会 `deny_unknown_fields` 整份拒收。
  所以网关派活时按 `LogsCapabilities.suffixes` **裁源**（不是去掉字段降级 —— 去掉后缀
  等于“整个目录都采”，是放大采集面，不能替策展做这个决定）。
- 发版顺序：本包先发 → api / metrics / validate → **gateway 必须先于 agentd**。
  ⚠ 新 agentd 会在状态报文里带上 `logs_capabilities.suffixes`，而 `AgentStatusReport` 是
  `deny_unknown_fields` 的：旧网关（< 0.61.0）收到会**整份拒收**，表现是「机器在线但显示离线」。
  `wist-api/src/status/v1.rs` 文件头已写明同一条部署纪律。

## [0.16.2] - 2026-11-29

### 新增（DSNAP 软件资产块 `governed_software[]`）

- `DiscoverySnapshot` 新增 `governed_software: Vec<GovernedSoftware>`（`#[serde(default)]`），
  记录 **agent 侧筛过的**「值得管的软件」，不是全量包清单。
- 新增 `GovernedSoftware` / `SoftwareListener`：按**部署位**聚合（`systemd_unit` / `container` /
  `app_bundle` / `argv0` / `install_root` / `socket`），带主可执行文件、稳定监听端口、
  包名与**声称版本**，以及 `roles` / `reasons` 两个筛选依据字段。
- 与 `executables[]`（`ExecutableEvidence`，hash 指纹）**刻意分成两份**：前者回答「哪些软件
  值得管、什么版本」，后者回答「这个二进制是不是官方制品」；可信度语义不同，不合并、
  字段不复制，关联靠 `(host, anchor_kind, anchor_value)`。

### 兼容性

- 新 agentd 会**始终**序列化该键（为空也带空数组），因此读取方必须容错。atlas 适配层已按
  `Option<Vec<_>>` 容错解析：键缺席 = 旧 agentd / 未采，不触发清扫；空数组 = 确实没有，触发清扫。

## [0.16.1] - 2026-11-28

### 新增（采集来源 kind `ContainerMetrics`）

- `CollectionSourceKind::ContainerMetrics`：容器运行指标（每个容器一条序列）。`target` **只认空或 `auto`** ——
  采哪些容器是本机发现的事实（与 `KeyProcessMetrics` / 自探域同一条纪律）。载体差异（Linux 的
  宿主 `/proc` + cgroup / macOS 的 Docker Engine API）**不换 kind**：两种载体观测的是同一个对象、
  同一套指标名，差异落在 agentd 的探针模式与缺失项上。
- `CollectionSourceKind::metric_domain()`：来源 kind → agentd 采集域的**唯一映射**。
  `KeyProcessMetrics → process_metrics`、`ContainerMetrics → container_metrics`、
  四个自探域 → 各自的 `*_metrics`，其余 `None`。

  为什么要有它：以前 agentd 按**面名**查表得到域，于是「面里藏着一个域」（主机指标面带着容器域）
  这种策展错配会被放大成假故障（零目标 → 待就绪）。域归属现在**只看来源**，面改名 / 拆面不再牵动运行时。
- `MetricInterval` 刻意返回 `None`：它是**周期载体**，出现在主机 / 进程 / 容器每个指标单元里；
  「无域声明的纯周期单元 = 主机指标」这条特例由 agentd 显式成文，不在这里偷懒。

### 兼容性

- `CollectionSourceKind` 新增变体：下游若对该枚举写了**穷尽** `match`，编译期会要求补齐；
  用 `matches!` / `accepts_target` / `metric_domain()` 的调用点不需要改。`EXECUTABLE_SOURCE_KINDS` 追加式增加。
- 按补丁版发：仓内 `wist-api` / `wist-metrics` / `wist-validate` 都不引用该枚举，`^0.16` 仍可解析，
  **无需重发这三个 crate**。发布顺序仍是**读者先发**：agentd / 网关先能认这个 kind，知识库再把对应单元翻 `active`。

## [0.16.0] - 2026-11-27

### 新增（主机流记录契约 `host_flow`）

- 新模块 `wist_contracts::host_flow`：`HostFlowRecord` —— ` FLOW: ` 帧的正文形状
  （`wist.host_flow/v1`）。字段与 `wist-agentd` 的设计文档 §6 一一对应。
- 词表常量（闭集）：`DIRECTIONS`（`in`/`out`，与云侧口径一致，不用 `ingress`/`egress`）、
  `CAPTURES`（`tc_ingress`/`tc_egress`）、`PARTIAL_REASONS`（`agent_start`/`paused`/
  `interface_changed`/`shutdown`/`clock_changed`）、`WIRE_BYTES_SOURCES`
  （`wire_len`/`unavailable`）。
- 三个消费者共用这一份形状：agentd **产出**、数据面只搬 `body` 原文不建模、
  平台负责富化与判决。云侧身份（`instance-id`/`vpc-id`/…）与推断字段（`action`/
  `needs_enrichment`）**不在**记录里 —— 有测试按**键名**锁死。
- `#[serde(deny_unknown_fields)]` 是**故意的**：v1 的键集就是这一份，多一个键要么是拼错，
  要么是没升 `record_schema` 就加字段，两种都该在消费端当场失败。
- `Option` 字段用 `skip_serializing_if` **省略**而不是写 `null`：下游能区分
  「这个版本/这条记录没有这个字段」与「有值但为空」。

### 兼容性

- **纯新增模块**，不改动任何既有类型：不升依赖、不改现有调用点。
- 记录形状自身靠 `record_schema` 做版本闸门：加字段 = 升 `wist.host_flow/vN`，
  不悄悄改 v1。

## [0.15.0] - 2026-11-26

### 新增（采集来源 kind `HostFlow`）

- `CollectionSourceKind::HostFlow`：主机侧流记录（对外网卡的 TCP/UDP/ICMP 五元组窗口聚合）。
  载体是 tc + eBPF，设计见 `wist-agentd/docs/design/host-ebpf-flow-collection.md`。
- `target` **只认空或 `auto`**：观测哪张网卡是**本机事实**，平台指定不出来。写死接口名
  （`eth0`）一律不可执行 —— 与自探域共用 `accepts_target`，不在 `is_executable_source`
  里另写一份判定。
- `EXECUTABLE_SOURCE_KINDS` 追加 `HostFlow`。换载体（XDP / pod veth / conntrack）应新增
  kind，不复用本值：不同载体的覆盖边界与计数口径不同，混在一起会让数据无法解释。

### 兼容性

- `CollectionSourceKind` 新增变体：下游若对该枚举写了**穷尽** `match`，编译期会要求补齐；
  用 `matches!` / `accepts_target` 的调用点不需要改。`EXECUTABLE_SOURCE_KINDS` 是追加式增加。
- 发布顺序仍是**读者先发**：agentd / 网关先能认这个 kind，知识库再把对应单元从 `draft`
  翻 `active`。旧 agentd 遇到 `HostFlow` 的 `active` 单元会如实报 `unsupported`，不会静默。

## [0.14.0] - 2026-11-22

### 新增（执行计划的**签发证明** `ActionPlanAttestation`）

- `ActionPlan` 新增 `attestation: Option<ActionPlanAttestation>`（`#[serde(default, skip_serializing_if)]`）。
  它回答「谁批的、批的是不是这一份」；`None` = 未签发（E2 的直发路径）。
- `plan_digest(&ActionPlan) -> String`：`plan-v1:sha256:<hex>`。规范化靠「序列化成 Value →
  递归排序对象键 → 紧凑输出」，**不另写镜像结构体** —— 后者一旦忘同步新字段，新字段就
  不在摘要范围内，那是静默的安全洞。`attestation` 自身被显式排除（它是签名载体）。
- `canonical_json(&Value) -> String`：签 / 转发 / 验三端必须算出**同一串字节**。
- `ActionPlanAttestation`：`plan_digest` + `approval` + `risk_level` + `issued_by` + `key_id`
  + `algorithm` + `signed_at` + `expires_at` + `signature`；`signing_payload()` = 去掉
  `signature` 后的规范 JSON（新加字段自动进签名范围）。
- `ActionPlanApproval { approval_id, approvers, required_approvers, approved_at }`：
  **在签名覆盖范围内**，所以执行侧不必回头问中心也能判断「够不够人」。

### 兼容性

- `attestation` 是加性可选字段，旧计划仍可解析；
- 但 `ActionPlan` 是 `deny_unknown_fields`，**旧读取方会整份拒收**带 attestation 的计划 →
  发布序仍是「读者先发」：agentd 先能解，网关 / 中心再签；
- 摘要前缀是 `plan-v1`：形状变了要升前缀，不要悄悄改（黄金向量在测试里）。
- `plan_digest` 对 `args: null` 与「没有 args」**归一到同一个摘要**：两者在执行侧等价
  （`unwrap_or(&null)`），否则一次 JSON 往返就能让同一份计划被判“内容被改过”。
  对不带 `null` args 的计划摘要不变（黄金向量未动）。

## [0.13.0] - 2026-11-22

### 新增（`ActionPlanStep.args`：执行计划带参数）

- `ActionPlanStep` 新增 `args: Option<serde_json::Value>`（`#[serde(default, skip_serializing_if)]`）：
  `kind = invoke` 的参数，缺省 = 无参数。形状由各 opcode 在**执行侧**校验，
  契约只约束「JSON 对象或 `null`」（`wist-validate` 的 `invalid_step_args`）。
- 为什么用 `Value` 而不是强类型：`disk.cleanup.*` 与 `process.list` 没有共同字段，
  强类型会逼出一堆互不相干的入参 struct；契约层保持中性，参数 schema 归 opcode 注册表。

### 新增（`ActionPlanConstraints.allow`：路径白名单）

- 新增 `ActionPlanAllow { paths: Vec<String> }` 与 `constraints.allow`（`#[serde(default)]`）。
  需要调用方指定路径的 op（`file.stat` / `file.read_range` …）必须先过这一层。
- **默认拒绝**：`None` / 空列表 = 什么都不许读 —— 不是“什么都可以”。
- 路径比较在**执行侧**做（canonicalize + 前缀匹配），契约只存字符串。

### 兼容性

- 加性字段 + `default`：旧计划（无 `args`）仍可解析。
- 但 `ActionPlanProgram` / `ActionPlanStep` 是 `deny_unknown_fields`，**旧读取方会整份拒收**
  带 `args` 的新计划 → 发布序必须是「读者先发」：agentd 先能解，中心再产出。
- 新增公共字段会破坏下游的结构体字面量，需要补 `args: None`（本批已同步 agentd / validate）。

## [0.12.0] - 2026-11-21

### 新增（关键进程指标的采集来源）

- `CollectionSourceKind::KeyProcessMetrics`（第 9 类来源）：`target` 是**匹配签名列表**，
  形如 `unit:kafka|port:9092|exe:kafka`。具体选哪些进程由 agentd 本机判定 ——
  与 Kafka / MySQL / PG / Doris「端点/目标只来自自探」同一条纪律：授权只说**采不采**，
  不指定主机上的具体对象。
- `parse_key_process_target()` + `KeyProcessSignature` / `KeyProcessSignaturePrefix` /
  `KeyProcessTargetError`，以及闭集 `KEY_PROCESS_SIGNATURE_PREFIXES`（`unit` / `exe` / `port` / `cmdline`）。
- `CollectionSourceKind::accepts_target()` 对 `KeyProcessMetrics` 走**签名校验**：
  未知前缀 / 空值 / 值里带空白 / `port` 越界一律拒；`auto` 在这里**不合法**
  （它只说“自己找”，没说采什么进程）。
- 两条在评审时补充的限制（都是“能构造出来但永远不会命中”的形态）：
  - `exe` 的值**不得含 `/`** —— 匹配按 basename 做，`exe:/usr/bin/nginx` 永远不命中；
  - `port` 必须是**纯十进制数字**且 1..=65535 —— `+9092` / `0x2384` 不接受
    （`u16::from_str` 会接受前导 `+`，所以不能只靠它）。
- `KeyProcessSignaturePrefix::ALL` 是前缀的**事实源**；`KEY_PROCESS_SIGNATURE_PREFIXES`
  降为展示用常量，两者由单测钉住（本仓不允许两份手抄清单）。
- 空前缀（`:kafka`）按**缺前缀**报错，不报“未知前缀”：报错要能告诉人该补什么。
- `parse_key_process_target` 带文档示例（doctest 跑在 `cargo test` 里）。

### 为什么

- 逐进程指标在 0.35.0 被停采（无授权来源 + 只能上报 3 条随机样本）。要恢复就必须先能
  “可解释地选”：由知识库枚举每类关键进程的签名，agentd 只做机械匹配。
- 匹配面（kafka 的 exe 其实是 `java`、裸跑 JVM 只能看 cmdline）是**策展知识**，
  写进知识库、走审定，不进代码、不进用户视野。
- 未知前缀必须拒：一份配错的授权如果被“跳过”，现场看到的是“授权了但没数据”，
  分不清是没装、配错、还是 agent 不支持。

### 兼容性

- 新增枚举变体，**下游对 `CollectionSourceKind` 做穷举 `match` 的代码需要补分支**
  （本仓以 0.12.0 发布，不再向后兼容）。
- 旧网关 / 旧 agentd 看到 `KeyProcessMetrics` 会当未知 kind 处理（`parse` 返回 `None`），
  不会误采；新来源真正生效需 gateway 与 agentd 同步升级。

## [0.11.0] - 2026-11-10

### 变更（采集结果改多字段正交模型）

- **`AgentLocalCollection` 不再用单一 `status` 表达采集结果**，拆成三个正交字段：
  - `prerequisites`：`ready` / `blocked` —— 前置条件（工具 / 依赖 / 来源 / 目标）是否具备；
  - `result`：`success` / `partial` / `failure` / `cancelled` / `pending` —— 执行结果；
  - `reasons`：`[{kind, subject, detail}]` —— 为什么不是成功；不参与状态判定。
- 新增 `CollectionReason`，以及三个闭集模块 `collection_prerequisites` / `collection_result` /
  `collection_reason_kind`（`missing_tool` / `missing_dependency` / `source_not_ready` /
  `target_not_ready` / `permission` / `missing_input` / `run_failed` / `unsupported` /
  `truncated` / `invalid_spec` / `no_units` / `no_content` / `incomplete_data` / `paused` /
  `standby` / `metric_partial`）。

### 为什么

- 单一 `status` 把三件事挤在一个词里：**该不该采**、**能不能采**、**采成没采成**。
  结果是 `smartctl: 工具缺失（装上后自动恢复）` 被报成采集失败（页面红色），
  而它其实是前置条件不满足 —— 装上工具就自动恢复。

### 兼容性

- 旧字段 `status` / `detail` 保留（`serde(default)`），由新字段派生后继续输出，
  供未升级的网关 / 中心 / 页面使用；只报旧字段的报文读取时新字段为空。
- **新 agentd 的输出含新字段，旧网关（`deny_unknown_fields`）会拒收整份上报**：
  升级顺序必须是 gateway / center → agentd。
- 用结构体字面量构造 `AgentLocalCollection` 的下游需补字段。

## [0.10.4] - 2026-11-08

### 新增

- **采集面采集结果上报**：`AgentLocalStandingWork.collection`（`AgentLocalCollection`）——
  agentd 把每个采集面的本 tick 采集结果（`ok` / `degraded` / `failed` / `unknown` / `paused`
  + 原因 + 观测时间）随本机工作视图上报，网关透传，管理面「Agent 工作」卡上可直接看到
  「这个面到底采成没采成」。字段可选：旧 agentd 不报时不出现在报文里。
- `collection_status` 常量闭集，避免两侧各写一遍字符串。

## [0.10.3] - 2026-11-07

### 新增

- **外部系统的采集来源 kind 收进契约**：新增 `CollectionSourceKind`
  （`FileGlob` / `Exporter` / `UnifiedLogPredicate` / `MetricInterval`，
  以及 `KafkaCluster` / `MysqlInstance` / `PostgresInstance` / `DorisCluster`），
  配套 `capability::{COLLECT_LOGS, COLLECT_METRICS}` 与 `AUTO_TARGET`。
  后四个域的端点**只来自 agent 本机自探**：`accepts_target` 只认 `auto`（空也兼容旧网关），
  写具体地址一律不支持（不扩大 SSRF 面）。此前这些字符串只存在 agentd 内部，
  网关与 agentd 各写一份，存在漂移风险。

## [0.10.2] - 2026-11-06

### 新增

- **数据帧信封新增可选 `command_id`**（`DataFrame.command_id` / `DataFrame::with_command_id`）：
  调查报告（` IVSREP: ` 帧）把命令 id 同时放进**信封**。数据面（WPL/OML）解不了正文里的
  JSON，计算区证据服务又需要它做幂等键 —— 只写在正文里等于没给数据面。
  空值不出现在帧里，其它信号（日志 / 事实 / 快照）与旧帧的字节不变。

## [0.10.1] - 2026-11-05

### 新增

- **`PodLogRef` + 信封平铺身份**（`TelemetryRecord.pod_log`）：k8s 容器日志的来源身份
  从**日志路径**还原，不再只有一串容器 id。信封新增 `node_name` / `namespace` /
  `pod_name` / `pod_uid` / `service` / `log_path`（`container` 沿用同一个三元组，
  `image` 查不到时为空串）。`service` 取**容器名**：同一个 pod 可以有多个容器，用 pod 名分不出是谁。
  全部是加性字段且空则不出现在帧里 —— Docker 记录与旧帧的字节不变。
- **`MULTILINE_MODES` 增 `container_cri`**：按**应用自己的头部**（行首时间戳 /
  glog / `RuntimeLogger`）切记录，不拿 CRI 的 `F` 当边界（一次事务状态输出会被拆成很多条 `F` 行）。

## [0.10.0] - 2026-11-03

### 变更（不兼容）

- **`FactContent` 纳入高置信度证据**：新增 `service_units`（服务管理器单元，已归一）与
  `container_names`（容器名，k8s 下即 pod spec 的容器名）。它们是选择类 label `app` 的
  推断输入，**决定指标序列带不带 `app`**，所以必须进内容摘要 —— 证据变了而摘要不变，
  会让指标永远带着旧用途，且没有任何一层能发现。
- `FACT_DIGEST_VERSION`：`fact-v3` → **`fact-v4`**。升级后每台 agent 会强制重报一次
  （这正是版本前缀要的语义），两侧版本不一致时只会记一条 `FactDigestMismatch` 告警，不拒收。

### 新增

- `FactEvidence`：证据的独立结构体；`FactContent::new` 签名不变，
  需要证据时用 `with_evidence(...)` 链式补上（7 个位置参数再加两个就没人记得住顺序了）。

## [0.9.9] - 2026-10-30

### 新增

- **`capability_report::InvestigationCapabilities`**（调查能力）：`surfaces`（本机真实现的调查面）
  + `privileged`（是否 root/系统服务运行，决定同一道题给“完整答案”还是“部分答案”）。
  与 `LogsCapabilities` 同一条纪律：网关据此**在入队前**判断能不能做，而不是发下去换一个
  `unsupported`。

### 文档 / 测试

- 说明**为什么单开一个桶**而不并进 `LogsCapabilities`：调查面与采集面是两条授权轴
  （见 `doc/design/center/investigation-surfaces.md`），“能不能采这类事件”与“能不能查这个
  问题”不能互相冒充。
- 新增测试：空对象可解（旧 agent / 最小报文）、往返稳定、字段拼错要响。

## [0.9.8] - 2026-10-24

### 新增

- **`work::is_container_log_target(target)`**：容器日志来源的**形状判据**（k8s 与 Docker 共用）。
  判据只要求路径里有一个 `containers` 段 —— Docker 可以改 `--data-root`，写死 `/var/lib/docker`
  会误拒现场；同时接受目录形态（`…/containers`），不再把显式目录来源错拒。
  网关装载校验与 agentd 本机配置校验共用这一份，避免两处口径漂移。

### 文档 / 测试

- `ContainerFilters` 补上**组合语义**：维度内 OR、维度间 AND，`*_not_in` 命中即不收，
  同值同时出现在 `name_in` / `name_not_in` 时排除优先。
- 订正 `name_not_in` 的注释：排除式**不**要求“证明确实是它”（之前写反了）。
- `CONTAINER_FILTERS` 的措辞从“agentd 能承接的全部”改为“协议定义的词表” ——
  上报方必须**显式**列维度，不能直接抄这个常量（否则“契约加了一维”会自动变成“我也支持”）。
- 新增表驱动测试：只填一维时，`is_empty` / 序列化键名 / `used_dimensions()` 三者必须同时
  只反映该维；四维全空时整体不序列化。`validate` 改用 `FILTER_*` 常量，不再手抄字段名。

## [0.9.7] - 2026-10-24

### 新增（容器名过滤）

- **`ContainerFilters.name_in` / `name_not_in`**：按**容器名**选源 / 排除。

  两类载体上的含义：
  - k8s（`<pod>_<ns>_<container>-<id>.log`）：文件名里的 `<container>` 段；
  - 纯 Docker（`<root>/containers/<id>/<id>-json.log`）：文件名里**没有名字**，
    由采集端从同目录的 `config.v2.json` 取（与帧上的 `container.name` 同源）。

  能力轴自动扩展为 `filters:name_in` / `filters:name_not_in`：旧 agentd 不声明时，
  网关**裁掉带该过滤的来源**（而不是整份拒收）。

  语义细节（两端同一口径）：**包含式**过滤要求“证明确实是它”——取不到身份就不命中；
  **排除式**相反——取不到身份就**保留**（宁可多采，不静默丢）。

## [0.9.6] - 2026-10-24

### 新增（容器身份进帧）

- **`ContainerRef { name, image, id }`**，以及 `TelemetryRecord.container` /
  `DataFrame.container`（可选；**空则不出现在帧里**）。

  为什么需要：纯 Docker 主机的容器日志在文件名里只有容器 id，名字与镜像只存在于同目录的
  `config.v2.json`。不带它，数据面只能看到一串十六进制，无法把记录分派到具体的
  业务 / 网关 / 数据库容器（k8s 侧这个信息编码在文件名里，Docker 侧没有）。

  加性字段：旧 spool / 旧帧没有它 → `None`；本机手工输入也没有。不改既有字段语义，
  也不需要新能力轴（网关不下发它；数据面读不到就按“不知道哪个容器”处理）。

### 验证

- 真实数据面（`wparse` + `agent_uplink` 模型）实测：帧信封多出 `container` 键时仍正常解析
  （正文完整落盘，不落 miss）—— 加字段不会伤害旧数据面的解析。

## [0.9.5] - 2026-10-24

### 新增（G1 能力轴 + G3 记录边界）

- **`LogsCapabilities.filters`**（默认空）：agent 能承接的容器过滤**维度**
  （`namespace_in` / `pod_not_in`，取值来自 `CONTAINER_FILTERS`）。
  为什么必须单列一轴：`WorkSpecSource` 是 `deny_unknown_fields` 的，带 `filters` 的 spec 落到
  不认识的 agentd 会被**整份拒收**（不是少采一条，是全停）。
- **`LogsCapabilities.drop_if_contains`**（默认空，目前只有 `substring`）：能承接的噪音行
  丢弃方式。与 `filters` 同一条纪律（新字段 = 新能力）。
- **`WorkSpecSource.drop_if_contains`**（默认空，不序列化）：含这些**精确子串**的记录整条丢弃。
  配套 `validate_drop_if_contains`（条数 / 长度 / 空串 / 控制字符 / 重复），网关、agentd、
  页面共用同一口径。
- **`MULTILINE_MODES` 增 `mysql_slow` / `postgres_csv`**：MySQL slow log（`# Time:` 起块）
  与 PostgreSQL csvlog（**引号外**的换行才切记录）。
- **`missing_log_capabilities` 改为收整条来源**（`&WorkSpecSource`）：每加一个选源 / 读法字段
  都要重新讨论“要不要传”，而“忘了传”的后果是整份 spec 被拒收。收整条来源后，新增字段时
  编译器会把所有调用点指出来。
- 常量 `FILTER_NAMESPACE_IN` / `FILTER_POD_NOT_IN` / `CONTAINER_FILTERS` /
  `DROP_IF_CONTAINS_SUBSTRING` / `DROP_IF_CONTAINS_MODES`；`ContainerFilters::used_dimensions`
  与能力词表同源。

### 变更（事实摘要升 `fact-v3`）

- **`FACT_DIGEST_VERSION` → `fact-v3`**：内容摘要的字段集变了，前缀必须跟着换，否则新旧两侧
  对同一台机器会**静默**给出不同的「没变」。代价是升级后全网重新上报一次事实
  （预期行为，不是故障）。
- **`listen_ports` 只报稳定服务端口**：形如 `tcp:5432`，滤掉内核临时端口区间
  （`>= EPHEMERAL_PORT_START`）。实测一台机器 246 个监听里 220 个是客户端 socket、端口复用池
  与转发的副产物 —— 它们随无关进程生灭换号，等于让幂等键失效。
- 新增常量 `EPHEMERAL_PORT_START`（32768）：agentd 用它决定哪些监听不上报，网关用它把
  「没监听」×「这个区间没采」分开 —— 两侧共用一份，否则同一条事实会得出不同的三态结论。

### 兼容性

- **`fact-v3` 会触发一次全网重报**：摘要前缀变了，缓存里的旧摘要全部失效。
- 只增字段 / 词表项，老数据仍能解析；但**反方向需要发布顺序**：
  `AgentStatusReport` 与 `WorkSpecSource` 都是 `deny_unknown_fields` 的 —— 老网关收到新
  `logs_capabilities` 会拒收整份状态上报，老 agentd 收到新 `spec` 字段会拒收整份工作。
  现场滚动顺序是：**contracts → 网关（先能收）→ agentd → web → 目录包**；
  编译上的依赖顺序仍是 contracts 先于其余所有仓。网关对 `drop_if_contains` 做了**降级**
  （agent 不支持/未上报时去掉字段继续采），所以新的减法字段不再会导致整份工作拒收。

## [0.9.4] - 2026-10-23

### 新增（D7 能力协商）

- **`LogsCapabilities` 增 `exporters`**（默认空）：agent 能跑的导出器 ID，取值是
  `EXPORTER_IDS` 的子集。为什么单独一个桶而不并进 `file_inputs`：导出器是**具名命令**，
  不是路径形态 —— 新增一个导出器（如 W3 的 `journalctl-kernel`）不需要新形态，
  但需要 agent 真的认识它。
- **`missing_log_capabilities(kind, target, multiline, declared)`**：一条来源还缺哪些能力
  （`file_inputs:*` / `multiline_modes:*` / `exporters:*`；空 = 齐了）。
  `None` = 这个 kind 不归 logs 能力管（指标；不可执行的形态由 `is_executable_source` 说）。
  网关（派活时）与 agentd（上报时）用**同一份**判定，避免两侧各写一份名单而漂。
- 常量 `FILE_INPUT_ABSOLUTE_PATH` / `FILE_INPUT_GLOB` / `MULTILINE_MODES`：与
  `is_file_target` / `WorkSpecSource::multiline` 同源。

### 兼容性

- 只增字段（`#[serde(default)]`）：老网关发的 / 老 agent 收的报告少 `exporters` 仍能解析。
- ⚠ 反方向不兼容：`AgentStatusReport` 是 `deny_unknown_fields` 的，所以**网关必须先升级**
  （先能收），agentd 才能开始上报能力；这是 D7 的两阶段发布纪律。

## [0.9.3] - 2026-10-23

### 新增

- **`EXPORTER_IDS` 增 `journalctl-kernel`**（`KERNEL_LOG_EXPORTER` 常量）：内核日志的
  「定时导出器」来源，`journalctl -k -p 4 -o json`，**靠游标续读**。
  它是词表里第一个**有状态**的导出器 —— 契约只承诺「这个 ID 可执行」，
  游标落在哪、失效（被 journal vacuum）怎么回退由采集端负责。
  为什么需要一个具名常量：agentd 的 argv 与状态处理要按这个 ID 分支，
  字面量散在两侧迟早会漂（改名后一处还在按旧名特判，表现就是「游标不生效、每轮重读」）。

### 兼容性

- 只增词表项，未改任何字段：消费方仍用 `version = "0.9"` 解析到 0.9.3。
- ⚠ **旧 agentd 会把这个 ID 当未知导出器**并如实报 `unsupported`（不当没看见）：
  所以知识库把内核单元改成这个来源之前，**必须先把 agentd 升上去**；
  否则该面在旧机队上会从「能采」变成「报不支持」。
- ⚠ **旧网关更严**：它不认识这个 ID 时，`active` 单元会被装载期校验拦下（整份目录加载失败），
  所以发布顺序是 contracts → agentd → 网关 → 知识库。

## [0.9.2] - 2026-10-23

### 新增

- **`WorkSpecSource` 增 `filters: ContainerFilters`**（默认空，只对 `FileGlob` 有意义）：
  容器选源的**结构化过滤器**（W2），`namespace_in`（白名单）/ `pod_not_in`（黑名单）。
  与 `exclude_globs` 的分工：排除项是按**展开后的完整路径**匹配的 glob，会随集群里
  pod 名字的形态漂移；过滤器只依赖 `\<pod>_\<ns>_\<container>-\<id>.log` 这个文件名约定，
  由采集端在**发现阶段**求值（读取器不参与）。
  两个列表都空时**整字段不序列化**（与 `exclude_globs` 同一条纪律：旧 agent 的
  `WorkSpecSource` 是 `deny_unknown_fields` 的）。
- `ContainerFilters::is_empty()` / `ContainerFilters::validate()`：后者把“一定匹配不上”的形状
  （空串 / 首尾空白 / 通配符 / >253）拒在最早的入口，网关、web、agentd 三处共用一份。
- `CONTAINER_LOG_ROOT = "/var/log/containers"`：选源根写死（D4）。`/var/log/pods` 下
  有 `0.log` / `1.log` 与重启序号歧义，而这里每个活容器恰好一条 symlink、文件名带
  pod / ns / container。

### 兼容性

- 只增字段：老网关发来的 spec 没有 `filters`，`#[serde(default)]` 解成空过滤器；
  消费方仍可用 `version = "0.9"` 解析到 0.9.2。
- ⚠ **反方向不兼容**：`filters` 非空时要求 agent 支持（D7 能力上报未落地前，
  目录里带 filters 的容器单元保持 `draft`，机队升级验证后再单独翻 `active`）。

## [0.9.1] - 2026-10-22

### 新增

- **文件族 glob 成为可执行的 `FileGlob` 目标**：判据从「显式绝对路径」放宽为
  「绝对路径，允许通配、不允许 `**`」。新增 `is_glob_path()` / `is_file_target()`；
  `is_executable_source("FileGlob", …)` 改用后者，`is_explicit_path()` 保留给单文件语义
  （存在性裁剪只能对显式路径做）。`**` 被拒是有意的：采集端只扫 pattern 的固定前缀目录、
  `*` 不跨目录，递归展开既没实现也给不出上限。
- **`WorkSpecSource` 增 `exclude_globs`**（默认空，只对 `FileGlob` 有意义，按展开后的完整路径匹配）：
  容器日志的 v1 选源靠它 —— `/var/log/containers/*.log` 再排除不该采的容器。
  空数组**不序列化**：旧 agent 的 `WorkSpecSource` 是 `deny_unknown_fields` 的，
  发一个空字段过去只会给旧机队添一种没必要的解析失败。

> 兼容性：只增字段 + 放宽判据，不改既有线上 JSON；消费方仍可用 `version = "0.9"` 解析到 0.9.1。
> 但**新能力要秩序**：glob 单元只有在机队上报了对应能力后才应翻 `active`（D7）。

## [0.9.0] - 2026-10-18

### 新增

- **事实摘要支持路径存在性**：`FactContent` 增加 `probed_paths` / `present_paths`，
  规范化与摘要版本升到 **`fact-v2`**（字段集变了，升级后强制重报一次）。
  两列必须成对：只有「探测过」与「存在」分开，`path_exists` 的三态求值才成立
  （没探测 = 无法判定，探测过但不存在 = 不命中）。
- **发现策略表增加 `probe_paths`**：网关从采集目录的 `path_exists:` 条件推导后下发，
  agentd 按白名单逐条探存在性。空 = 不探测（旧网关 / 目录无路径条件）。

## [0.8.0] - 2026-10-11

### 变更（不兼容）

- **`agent_config` 模块移出到 `wist-agentd`**：agent 的**本地运行配置**（`agentd.toml` 的 `AgentConfig`
  及各段）不属于「edge ↔ center 交换的契约」，已迁入**唯一生产消费者** `wist-agentd`
  （`wist_agentd::config::agent_config`）。`wist-contracts` 不再提供 `agent_config` 模块。
- **配置校验 `validate_config` 随之归位**到 `wist-agentd::config::validate`；`wist-validate` 不再提供
  `config` 模块（其 config fixture 测试也一并迁入 `wist-agentd`）。
- **线上 JSON 不变**：本次只搬位置、未改字段，但**引用该模块的消费方需一起升级**。
  `wist-agentd` / `wist-gateway` 已同步。

## [0.7.0] - 2026-10-06

### 变更（不兼容）

- **`gateway_control` 模块删除**：网关面「注册 / 凭据」报文体本就属于 Control 域
  （模型 `Control.Gateway.{Security,Supervision}`），因 `jumo-code generate` 当时对该模块 Blocked 才手写在本 crate。
  现按模型生成到 **`wist-control`**，请改用：
  `RegisterGateway` / `RenewGatewayCredential` / `VerifyGatewayCredential` / `GatewayEnrollmentResult` /
  `GatewayCredentialBundle` / `GatewayClientCertificate(+Status)` / `GatewayCredentialVerificationResult`
  （**`wist_control`**）。
  - **线上 JSON 不变**，但两处字段口径变化：`requested_at` / `issued_at` / `not_before` / `not_after`
    由 `String` 改为 `wist_control::DateTime`（同为 RFC3339 串），且生成类型**默认容忍未知字段**（不再 `deny_unknown_fields`）。
  - 消费方 `wist-center` / `wist-gwlinkd` 已同步切到 `wist-control`，且不再依赖本 crate。

## [0.6.0] - 2026-10-05

### 变更（不兼容）

- **`work` / `agent_uplink` 的 seam 报文移出到 `wist-api`**：`PollWork` / `WorkGrant` / `AckWork` /
  `WorkAccepted` / `ReportWorkResult` / `WorkResultAccepted`（+ kind 常量）改用 **`wist-api::work`**；
  `PollAgentUplink` / `AgentUplinkGrant` 改用 **`wist-api::agent_uplink`**（线上 JSON 不变）。
  **领域 / 状态**类（`WorkSpec*` / `WorkKind` / `StandingWork` / `OneShotWork` / 状态常量 /
  可执行性判定 / `AgentUplinkState`）仍留本 crate。

## [0.5.0] - 2026-10-05

### 变更（不兼容）

- **`gateway` 模块整体移出到 `wist-api`**：agent 面其余 seam 报文
  （action-plan / action-results / facts / discovery-policies）改用 **`wist-api::gateway`**
  （线上 JSON 不变，纯位置迁移）。`wist-contracts` 不再提供 `gateway` 模块。

## [0.4.0] - 2026-10-05

### 变更（不兼容）

- **`gateway` 模块里的 agent 面 seam 报文移出到 `wist-api`**：`AgentStatusReport`、`AgentStatusAck`、
  `AgentWorkState`、`AgentWorkStateChange`、`AgentCertificateStatus`、`AgentCredentialRenewal`
  请改用 **`wist-api::agent_status`**（线上 JSON 不变，纯位置迁移）。`wist_contracts::gateway`
  继续保留 action-plan / action-results / facts / discovery-policies 等其余报文。

## [0.3.0] - 2026-10-05

### 变更（不兼容）

- **agent 注册/续期 seam 报文迁到独立 crate `wist-api`**：`wist_contracts::enrollment` 不再提供
  `EnrollmentRequest` / `EnrollmentEnvelope` / `EnrollmentOutcome` / `EnrollmentStatus` /
  `CredentialRenewal` / `CredentialRenewed` 及 kind 常量 —— 请改用 `wist-api::enrollment`。
  这是「同一条 seam 两侧共用一份报文定义」的收口，避免两侧各留一份而静默漂移。
- `wist_contracts::enrollment` **保留**被多条 seam 复用的领域类型：`HostProfile`、`AgentIdentity`、
  `AgentIdentityStatus`、`CredentialBundle`、`InitialConfig`、`PolicyBinding`。

## [0.2.0] - 2026-10-04

### 变更（不兼容）

- **网关 ↔ 中心注册/凭据契约改为客户端证书（mTLS）**：
  - `GatewayCredentialBundle` 去掉 `auth_scheme` / `bearer_token` / `expires_at`，
    改为只能携带**客户端证书**：新增必填 `certificate`，以及可选 `ca_bundle` / `not_before` / `not_after`；
    `instance_id` 变为可选。
  - `RegisterGateway`：`csr_pem` → `certificate_signing_request`（**必填**）——mTLS 是唯一凭据路径。
  - `RenewGatewayCredential`：改为**证书轮换**（`current_certificate_serial` + `certificate_signing_request`）。
  - `VerifyGatewayCredential`：改为 `certificate_serial`。

### 新增

- **`GatewayClientCertificate` / `GatewayClientCertificateStatus`**：中心用 CA-G 签发的
  「每网关一张」客户端证书实体（绑定 `gateway_id`、可轮换、可单点吊销）。
- **`GatewayCredentialVerificationResult`**：以 `certificate_serial` 取代 `credential_id`。

## [0.1.14] - 2026-10-03

### 新增

- **Agent 状态上报新增可选字段 `machine_profile`**（机器名 / `node_id` / `machine_id` / 网卡地址）：
  管理面据此在注册表里显示「这是哪台机器」。旧 agent 不带该字段仍可解码。

## [0.1.13] - 2026-10-03

### 新增

- **`Exporter`（定时导出器）来源进入「可执行」判定**：采集内容目录里的 `Exporter` 来源不再一律
  被当成「接不了」。新增词表 `EXPORTER_IDS`（已实现的导出器：`journalctl-unit` /
  `journalctl-shutdown` / `last-reboot` / `nft-ruleset` / `iptables-save` / `smartctl` / `dmesg` /
  `auditd-execve`），以及 `parse_exporter_target`（`id:arg` 归一）与 `is_known_exporter`。
- **`is_executable_source` 认 `Exporter`**：目标是**已知导出器 ID**（可带 `:arg`）即可采；
  未知 ID 一律不可采。`EXECUTABLE_SOURCE_KINDS` 随之加入 `Exporter`。

### 说明

- 这次只改「**能不能采**」这一轴：采集就绪度（单元 `status`）与解析就绪度（单元 `rule_ref`）
  的口径不变。导出器只解决「采得到」。
- 这个判据被**网关与 agentd 共用**（`is_executable_source`）：消费方要一起升级，
  否则会出现「网关说可采、agent 拿到后报 unsupported」的不一致。

## [0.1.12] - 2026-09-30

### 移除

- **`CredentialBundle` 去掉 `bearer_token` / `auth_scheme`**：agent 与网关之间只剩客户端证书
  一种凭据，注册回包不再下发 bearer token。
- **`ControlPlaneSection` / `AgentRuntimeState` 去掉 `bearer_token`**：agent 侧不再保存 bearer 凭据。

### 变更

- **`CredentialBundle.certificate` 由可选改为必填**：注册/续期都必须换回一张客户端证书。
- **`EnrollmentRequest` / `CredentialRenewal` 的 `certificate_signing_request` 由可选改为必填**：
  注册与续期都必须带 CSR（私钥仍不上送，主体由网关填）。

**破坏性**：带旧字段（`bearer_token` / `auth_scheme`）或不带 `certificate` / CSR 的报文将**无法解析**；
消费方需同步升级。
