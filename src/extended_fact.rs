//! 扩展事实（ExtendedFact）：调查任务产出的结构化资产事实。
//!
//! 设计见 `wist-design/doc/design/center/investigation-surfaces.md` §8，
//! 暴露面见 `exposure-reachability-lighthouse.md` §14。
//! 目前包含两类：
//! * 进程扩展事实 `wist.extfact.process/v1`（`process` 调查题）；
//! * 暴露面扩展事实 `wist.extfact.exposure/v1`（`exposure` 调查题：主机监听 + 网络可访问性）；
//!   当前版本为 v4（在 v3 `external_reachability[]` 基础上补齐探测会话元信息、
//!   全量外部地址扫描清单与命题列表，见 §18.5）。
//!
//! * **产出方**：agentd 调查任务完成时，与调查报告（`IVSREP` → evidence）分开；
//!   调查报告不因扩展事实改变。
//! * **消费方**：数据面路由 → Atlas 合并进资产视图（enrich），不参与 discovery 的
//!   presence / `stale_at` 清扫。
//! * **不是 discovery**：仅承载调查拿得到的结构化字段。
//!
//! `schema` 是**版本闸门**：加字段 = 升 `wist.extfact.<topic>/vN`，不悄悄改 v1。
//! `#[serde(deny_unknown_fields)]` 是故意的：多一个键要么拼错，要么没升版本就加字段，
//! 消费端应当场拒绍而不是继续读（与 [`crate::host_flow`] 同一条纪律）。

use serde::{Deserialize, Serialize};

/// 进程扩展事实 v1 版本闸门。
pub const EXTFACT_PROCESS_SCHEMA_V1: &str = "wist.extfact.process/v1";

/// 调查题 id：与 `InvestigationSurface` 的 `process` 面同名。
pub const TOPIC_PROCESS: &str = "process";

/// 暴露面扩展事实 v1 版本闸门（旧版；保留供消费方兼容解析）。
pub const EXTFACT_EXPOSURE_SCHEMA_V1: &str = "wist.extfact.exposure/v1";

/// 暴露面扩展事实 v2 版本闸门（新增灯塔侧网段、方向结论与逐灯塔方向事实）。
pub const EXTFACT_EXPOSURE_SCHEMA_V2: &str = "wist.extfact.exposure/v2";

/// 暴露面扩展事实 v3 版本闸门（新增客户外部地址可访问性 `external_reachability`）。
pub const EXTFACT_EXPOSURE_SCHEMA_V3: &str = "wist.extfact.exposure/v3";

/// 暴露面扩展事实 v4 版本闸门（外部地址实测补给：探测会话元信息、
/// 全量外部地址扫描清单、逐目标证据字段与命题列表）。
pub const EXTFACT_EXPOSURE_SCHEMA_V4: &str = "wist.extfact.exposure/v4";

/// 外部地址实测命题的判定分类（见 [`ExposureExternalClaimFact::verdict`]）。
pub const EXTERNAL_CLAIM_VERDICTS: &[&str] = &["proof", "disproof", "undecided"];

/// 灯塔外部地址探测模式闭集（与灯塔 `ProbeResult.mode` 同口径）。
pub const EXTERNAL_PROBE_MODES: &[&str] = &["existing_listener", "test_listener"];

/// 调查题 id：与 `InvestigationSurface` 的 `exposure` 面同名。
pub const TOPIC_EXPOSURE: &str = "exposure";

/// 威胁等级闭集（与调查报告 `threat_level` / 网关声明映射同口径）。
pub const THREAT_LEVEL_HIGH: &str = "high";
pub const THREAT_LEVEL_MEDIUM: &str = "medium";
pub const THREAT_LEVEL_LOW: &str = "low";
pub const THREAT_LEVEL_NONE: &str = "none";
pub const THREAT_LEVEL_UNKNOWN: &str = "unknown";
pub const THREAT_LEVELS: &[&str] = &[
    THREAT_LEVEL_HIGH,
    THREAT_LEVEL_MEDIUM,
    THREAT_LEVEL_LOW,
    THREAT_LEVEL_NONE,
    THREAT_LEVEL_UNKNOWN,
];

/// 网关声明的网络暴露等级 → 威胁等级（声明映射，不是实测危险判定）。
///
/// 等级：0 互联网暴露 / 1 办公网暴露 / 2 开发网 / 3 生产网 / 4 机密网。
pub fn network_exposure_threat_level(level: Option<u8>) -> &'static str {
    match level {
        Some(0) => THREAT_LEVEL_HIGH,
        Some(1) => THREAT_LEVEL_MEDIUM,
        Some(2) | Some(3) => THREAT_LEVEL_LOW,
        Some(4) => THREAT_LEVEL_NONE,
        _ => THREAT_LEVEL_UNKNOWN,
    }
}

/// 监听 `bind_scope` 闭集。
pub const BIND_SCOPES: &[&str] = &["all", "specific", "loopback"];

/// 可访问性测量结果闭集。
pub const REACHABILITY_OUTCOMES: &[&str] =
    &["reachable", "refused", "timeout", "unreachable", "unknown"];

/// 出口归属判定闭集（与 `classify_attribution` 同口径）。
pub const EGRESS_ATTRIBUTIONS: &[&str] = &[
    "direct_interface",
    "verified_path",
    "reachable_but_unauthenticated",
    "egress_only",
];

/// 路径绑定结果闭集。
pub const BINDING_OUTCOMES: &[&str] = &[
    "verified",
    "unauthenticated",
    "unreachable",
    "timeout",
    "unsupported",
];

/// 与灯塔所在网络的方向结论闭集（`exposure.reachability` 报告首行的稳定 token）。
pub const DIRECTION_BIDIRECTIONAL: &str = "bidirectional";
pub const DIRECTION_OUTBOUND_ONLY: &str = "outbound_only";
pub const DIRECTION_OUTBOUND_PARTIAL_INBOUND: &str = "outbound_partial_inbound";
pub const DIRECTION_OUTBOUND_INBOUND_UNCONFIRMED: &str = "outbound_inbound_unconfirmed";
pub const DIRECTION_OUTBOUND_INBOUND_UNMEASURED: &str = "outbound_inbound_unmeasured";
pub const DIRECTION_OUTBOUND_BLOCKED: &str = "outbound_blocked";
pub const DIRECTION_OUTBOUND_TLS_FAILED: &str = "outbound_tls_failed";
pub const DIRECTION_UNKNOWN: &str = "unknown";
pub const DIRECTION_VERDICTS: &[&str] = &[
    DIRECTION_BIDIRECTIONAL,
    DIRECTION_OUTBOUND_ONLY,
    DIRECTION_OUTBOUND_PARTIAL_INBOUND,
    DIRECTION_OUTBOUND_INBOUND_UNCONFIRMED,
    DIRECTION_OUTBOUND_INBOUND_UNMEASURED,
    DIRECTION_OUTBOUND_BLOCKED,
    DIRECTION_OUTBOUND_TLS_FAILED,
    DIRECTION_UNKNOWN,
];

/// 灯塔认领失败分类闭集（与报告 detail 的 `class=` 同口径）。
pub const FAILURE_CLASS_CONFIG: &str = "config";
pub const FAILURE_CLASS_DNS: &str = "dns";
pub const FAILURE_CLASS_CONNECT: &str = "connect";
pub const FAILURE_CLASS_TIMEOUT: &str = "timeout";
pub const FAILURE_CLASS_TLS: &str = "tls";
pub const FAILURE_CLASS_HTTP_REJECTED: &str = "http_rejected";
pub const FAILURE_CLASS_RESPONSE: &str = "response";
pub const FAILURE_CLASS_OTHER: &str = "other";
pub const FAILURE_CLASSES: &[&str] = &[
    FAILURE_CLASS_CONFIG,
    FAILURE_CLASS_DNS,
    FAILURE_CLASS_CONNECT,
    FAILURE_CLASS_TIMEOUT,
    FAILURE_CLASS_TLS,
    FAILURE_CLASS_HTTP_REJECTED,
    FAILURE_CLASS_RESPONSE,
    FAILURE_CLASS_OTHER,
];

/// Unix 账号：`account.id` 是十进制 uid，`name` 是 `/etc/passwd` 等查到的用户名。
pub const ACCOUNT_KIND_UNIX_UID: &str = "unix-uid";
/// Windows 账号：`account.id` 是 SID。
pub const ACCOUNT_KIND_WINDOWS_SID: &str = "windows-sid";
/// 账号 kind 闭集（与设计稿的 `account { kind, id, name }` 同口径）。
pub const ACCOUNT_KINDS: &[&str] = &[ACCOUNT_KIND_UNIX_UID, ACCOUNT_KIND_WINDOWS_SID];

/// 一份进程扩展事实（调查任务完成时的产物）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessExtendedFact {
    /// 固定 `wist.extfact.process/v1`（见 [`EXTFACT_PROCESS_SCHEMA_V1`]）。
    pub schema: String,
    /// 调查观测时刻（RFC3339，UTC）。Atlas 按它做新旧/字段合并判断。
    pub observed_at: String,
    /// 触发本次调查的命令 id：用于回溯 evidence 里的调查报告原文。
    pub command_id: String,
    /// 产出这份扩展事实的调查题 id（首期为 [`TOPIC_PROCESS`]）。
    pub topic: String,
    /// 主机定位：Atlas 用它找对应主机（优先 `machine_id`，退回 `host_name`）。
    pub host: ExtendedFactHost,
    /// 本次调查看到的进程事实；空列表也可能是合法结果，由消费方按任务语义处理。
    pub processes: Vec<ExtendedFactProcess>,
}

impl ProcessExtendedFact {
    /// 版本闸门与闭集校验（schema / topic / 账号 kind / 必填非空）。
    ///
    /// 反序列化只保证形状与键集（`deny_unknown_fields`）；值域必须由消费方调用本方法
    /// 拦下来，否则 `schema` 拼错或账号 `kind` 越界会带着一份“看起来合法”的事实进 Atlas。
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != EXTFACT_PROCESS_SCHEMA_V1 {
            return Err(format!(
                "schema 必须是 {EXTFACT_PROCESS_SCHEMA_V1}，实际是 {:?}",
                self.schema
            ));
        }
        if self.topic != TOPIC_PROCESS {
            return Err(format!(
                "topic 必须是 {TOPIC_PROCESS}，实际是 {:?}",
                self.topic
            ));
        }
        for (field, value) in [
            ("observed_at", &self.observed_at),
            ("command_id", &self.command_id),
            ("host.host_name", &self.host.host_name),
        ] {
            if value.trim().is_empty() {
                return Err(format!("{field} 不能为空"));
            }
        }
        for (index, process) in self.processes.iter().enumerate() {
            if process.pid <= 0 {
                return Err(format!("processes[{index}].pid 必须为正数"));
            }
            if process.identity.trim().is_empty() {
                return Err(format!("processes[{index}].identity 不能为空"));
            }
            if process.executable.trim().is_empty() {
                return Err(format!("processes[{index}].executable 不能为空"));
            }
            if let Some(account) = &process.account {
                if !ACCOUNT_KINDS.contains(&account.kind.as_str()) {
                    return Err(format!(
                        "processes[{index}].account.kind 未知: {:?}",
                        account.kind
                    ));
                }
                if account.id.trim().is_empty() {
                    return Err(format!("processes[{index}].account.id 不能为空"));
                }
            }
        }
        Ok(())
    }
}

/// 主机定位（与 discovery 的主机标识同口径）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtendedFactHost {
    /// 主机名（discovery 里的 `host_name` / 进程候选的 `host_ref`）。
    pub host_name: String,
    /// 主机稳定标识（discovery 的 `machine_id`，如 `hostname:node-02`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
}

/// 一条进程的扩展事实。
///
/// `identity` 必填且非空，必须与 discovery 的进程身份令牌同源：Linux
/// `linux_proc_start:<ticks>`、macOS `ps_lstart:...`、Windows `windows_create_time:<100ns>`。
/// 它是 Atlas 合并时唯一的进程身份键：取不到 identity 的进程不产出扩展事实条目，
/// 不允许退化到仅按 `(host, pid)` 匹配（PID 复用会把调查事实挂到另一个进程上）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtendedFactProcess {
    /// 进程 id（与 discovery 的 `pid` 同值）。
    pub pid: i32,
    /// 进程稳定身份令牌（必填非空）；取不到的进程不产出条目。
    pub identity: String,
    /// 可执行文件路径（非空；取不到 exe 的进程不产出扩展事实条目）。
    pub executable: String,
    /// 父进程 pid；采集不到（如权限 / 已退出）时省略，不伪造 0。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<i32>,
    /// 执行账号：Unix 为 `unix-uid` + uid + 用户名；Windows 为 `windows-sid` + SID。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<ExtendedFactAccount>,
    /// 进程真实启动时间（Unix 秒，UTC）。不是调查观测时间，也不参与身份匹配。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time: Option<u64>,
}

/// 执行账号。`kind` 取值见 [`ACCOUNT_KINDS`]。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtendedFactAccount {
    /// `unix-uid` / `windows-sid`。
    pub kind: String,
    /// uid（十进制字符串）或 Windows SID。
    pub id: String,
    /// 用户名 / 域账号名；查不到时省略（不编造）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// 一份暴露面扩展事实（`exposure` 调查任务完成时的产物）。
///
/// 与 `ProcessExtendedFact` 同一通道：` DSNAP: ` 信封 `schema=atlas.in.extfact.v1`，
/// 正文为 `wist.extfact.exposure/v1`；Atlas 按 host 独立存储并与主机视图合并。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureExtendedFact {
    /// 固定 `wist.extfact.exposure/v4`（见 [`EXTFACT_EXPOSURE_SCHEMA_V4`]）。
    pub schema: String,
    /// 调查观测时刻（RFC3339，UTC）。Atlas 按它做新旧判定。
    pub observed_at: String,
    /// 触发本次调查的命令 id：用于回溯 evidence 里的调查报告原文。
    pub command_id: String,
    /// 产出这份扩展事实的调查题 id（[`TOPIC_EXPOSURE`]）。
    pub topic: String,
    /// 主机定位：Atlas 用它找对应主机（优先 `machine_id`，退回 `host_name`）。
    pub host: ExtendedFactHost,
    /// 网关管理面声明的网络暴露等级（0 互联网 / 1 办公网 / 2 开发网 / 3 生产网 / 4 机密网）；未设置时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_exposure_level: Option<u8>,
    /// 声明映射的威胁等级（[`THREAT_LEVELS`]）；未设置/未测时为 `unknown`。
    pub threat_level: String,
    /// 主机暴露：本机监听列表（本次扫描的完整集合，不受报告 `rows` 截断影响）。
    pub listeners: Vec<ExposureListenerFact>,
    /// 网络暴露：灯塔 vantage 逐端口回连实测结果；未执行/失败时为空。
    pub reachability: Vec<ExposureReachabilityFact>,
    /// 逐灯塔的方向结论（含认领失败/无可测目标等无逐端口行的灯塔）；空时省略。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reachability_directions: Vec<ExposureReachabilityDirectionFact>,
    /// 外部地址可访问性：客户外部 IP 经灯塔实测的结果（v3 新增）；无外部目标时省略。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_reachability: Vec<ExposureExternalReachabilityFact>,
    /// 外部地址实测的探测会话元信息（v4 新增；每台灯塔一条）；未执行时省略。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_probes: Vec<ExposureExternalProbeFact>,
    /// 外部地址清单（v4 新增；地址粒度，含 0 开放端口被跳过的地址）；未执行时省略。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_targets: Vec<ExposureExternalTargetFact>,
    /// 外部地址实测的报告命题与证据（v4 新增；证明/证伪/未决）；未执行时省略。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_claims: Vec<ExposureExternalClaimFact>,
}

impl ExposureExtendedFact {
    /// 版本闸门与闭集校验（schema / topic / 必填非空 / 等级与威胁映射一致）。
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != EXTFACT_EXPOSURE_SCHEMA_V4 {
            return Err(format!(
                "schema 必须是 {EXTFACT_EXPOSURE_SCHEMA_V4}，实际是 {:?}",
                self.schema
            ));
        }
        if self.topic != TOPIC_EXPOSURE {
            return Err(format!(
                "topic 必须是 {TOPIC_EXPOSURE}，实际是 {:?}",
                self.topic
            ));
        }
        for (field, value) in [
            ("observed_at", &self.observed_at),
            ("command_id", &self.command_id),
            ("host.host_name", &self.host.host_name),
        ] {
            if value.trim().is_empty() {
                return Err(format!("{field} 不能为空"));
            }
        }
        if let Some(level) = self.network_exposure_level
            && level > 4
        {
            return Err(format!(
                "network_exposure_level 必须是 0..=4，实际是 {level}"
            ));
        }
        if !THREAT_LEVELS.contains(&self.threat_level.as_str()) {
            return Err(format!("threat_level 未知: {:?}", self.threat_level));
        }
        let expected_threat = network_exposure_threat_level(self.network_exposure_level);
        if self.threat_level != expected_threat {
            return Err(format!(
                "threat_level {:?} 与 network_exposure_level {:?} 不一致（应为 {expected_threat:?}）",
                self.threat_level, self.network_exposure_level
            ));
        }
        for (index, listener) in self.listeners.iter().enumerate() {
            if listener.proto.trim().is_empty() {
                return Err(format!("listeners[{index}].proto 不能为空"));
            }
            if listener.address.trim().is_empty() {
                return Err(format!("listeners[{index}].address 不能为空"));
            }
            if listener.port == 0 {
                return Err(format!("listeners[{index}].port 必须大于 0"));
            }
            if !BIND_SCOPES.contains(&listener.bind_scope.as_str()) {
                return Err(format!(
                    "listeners[{index}].bind_scope 未知: {:?}",
                    listener.bind_scope
                ));
            }
        }
        for (index, reachability) in self.reachability.iter().enumerate() {
            if reachability.vantage_id.trim().is_empty() {
                return Err(format!("reachability[{index}].vantage_id 不能为空"));
            }
            if reachability.proto.trim().is_empty() {
                return Err(format!("reachability[{index}].proto 不能为空"));
            }
            if reachability.family.trim().is_empty() {
                return Err(format!("reachability[{index}].family 不能为空"));
            }
            if reachability.port == 0 {
                return Err(format!("reachability[{index}].port 必须大于 0"));
            }
            if !REACHABILITY_OUTCOMES.contains(&reachability.outcome.as_str()) {
                return Err(format!(
                    "reachability[{index}].outcome 未知: {:?}",
                    reachability.outcome
                ));
            }
            if let Some(attribution) = reachability.egress_attribution.as_deref()
                && !EGRESS_ATTRIBUTIONS.contains(&attribution)
            {
                return Err(format!(
                    "reachability[{index}].egress_attribution 未知: {attribution:?}"
                ));
            }
            if let Some(binding) = reachability.binding_outcome.as_deref()
                && !BINDING_OUTCOMES.contains(&binding)
            {
                return Err(format!(
                    "reachability[{index}].binding_outcome 未知: {binding:?}"
                ));
            }
            if let Some(network) = reachability.vantage_network.as_deref()
                && network.trim().is_empty()
            {
                return Err(format!("reachability[{index}].vantage_network 不能为空"));
            }
            if let Some(direction) = reachability.direction.as_deref()
                && !DIRECTION_VERDICTS.contains(&direction)
            {
                return Err(format!(
                    "reachability[{index}].direction 未知: {direction:?}"
                ));
            }
        }
        for (index, direction) in self.reachability_directions.iter().enumerate() {
            if direction.vantage_id.trim().is_empty() {
                return Err(format!(
                    "reachability_directions[{index}].vantage_id 不能为空"
                ));
            }
            if !DIRECTION_VERDICTS.contains(&direction.direction.as_str()) {
                return Err(format!(
                    "reachability_directions[{index}].direction 未知: {:?}",
                    direction.direction
                ));
            }
            if let Some(network) = direction.vantage_network.as_deref()
                && network.trim().is_empty()
            {
                return Err(format!(
                    "reachability_directions[{index}].vantage_network 不能为空"
                ));
            }
            if let Some(binding) = direction.binding_outcome.as_deref()
                && !BINDING_OUTCOMES.contains(&binding)
            {
                return Err(format!(
                    "reachability_directions[{index}].binding_outcome 未知: {binding:?}"
                ));
            }
            if direction.binding_port == Some(0) {
                return Err(format!(
                    "reachability_directions[{index}].binding_port 必须大于 0"
                ));
            }
            if let Some(failure_class) = direction.failure_class.as_deref()
                && !FAILURE_CLASSES.contains(&failure_class)
            {
                return Err(format!(
                    "reachability_directions[{index}].failure_class 未知: {failure_class:?}"
                ));
            }
        }
        for (index, external) in self.external_reachability.iter().enumerate() {
            validate_external_reachability_fact(index, external)?;
        }
        for (index, probe) in self.external_probes.iter().enumerate() {
            validate_external_probe_fact(index, probe)?;
        }
        for (index, target) in self.external_targets.iter().enumerate() {
            validate_external_target_fact(index, target)?;
        }
        for (index, claim) in self.external_claims.iter().enumerate() {
            validate_external_claim_fact(index, claim)?;
        }
        Ok(())
    }
}

fn validate_external_probe_fact(
    index: usize,
    probe: &ExposureExternalProbeFact,
) -> Result<(), String> {
    if probe.vantage_id.trim().is_empty() {
        return Err(format!("external_probes[{index}].vantage_id 不能为空"));
    }
    for (field, value) in [
        ("vantage_network", probe.vantage_network.as_deref()),
        ("lighthouse_label", probe.lighthouse_label.as_deref()),
        ("observed_source_ip", probe.observed_source_ip.as_deref()),
        ("probe_id", probe.probe_id.as_deref()),
        ("started_at", probe.started_at.as_deref()),
        ("finished_at", probe.finished_at.as_deref()),
    ] {
        if let Some(text) = value
            && text.trim().is_empty()
        {
            return Err(format!("external_probes[{index}].{field} 不能为空"));
        }
    }
    if let Some(mode) = probe.mode.as_deref()
        && !EXTERNAL_PROBE_MODES.contains(&mode)
    {
        return Err(format!("external_probes[{index}].mode 未知: {mode:?}"));
    }
    Ok(())
}

fn validate_external_target_fact(
    index: usize,
    target: &ExposureExternalTargetFact,
) -> Result<(), String> {
    use crate::investigation::{
        ADDRESS_SHARING_VALUES, EXTERNAL_ADDRESS_FAMILIES, EXTERNAL_ADDRESS_KINDS,
        EXTERNAL_PORT_SOURCES, EXTERNAL_SCAN_STATES,
    };
    let ip = target.external_ip.trim();
    if ip.parse::<std::net::Ipv4Addr>().is_err() {
        return Err(format!(
            "external_targets[{index}].external_ip 必须是 IPv4: {:?}",
            target.external_ip
        ));
    }
    if !EXTERNAL_ADDRESS_FAMILIES.contains(&target.family.as_str()) {
        return Err(format!(
            "external_targets[{index}].family 未知: {:?}",
            target.family
        ));
    }
    if !EXTERNAL_ADDRESS_KINDS.contains(&target.kind.as_str()) {
        return Err(format!(
            "external_targets[{index}].kind 未知: {:?}",
            target.kind
        ));
    }
    if let Some(sharing) = target.sharing.as_deref()
        && !ADDRESS_SHARING_VALUES.contains(&sharing)
    {
        return Err(format!(
            "external_targets[{index}].sharing 未知: {sharing:?}"
        ));
    }
    if !EXTERNAL_PORT_SOURCES.contains(&target.port_source.as_str()) {
        return Err(format!(
            "external_targets[{index}].port_source 未知: {:?}",
            target.port_source
        ));
    }
    if let Some(state) = target.scan_state.as_deref()
        && !EXTERNAL_SCAN_STATES.contains(&state)
    {
        return Err(format!(
            "external_targets[{index}].scan_state 未知: {state:?}"
        ));
    }
    for (field, value) in [
        ("scan_scanned_at", target.scan_scanned_at.as_deref()),
        ("scan_expires_at", target.scan_expires_at.as_deref()),
    ] {
        if let Some(text) = value
            && text.trim().is_empty()
        {
            return Err(format!("external_targets[{index}].{field} 不能为空"));
        }
    }
    Ok(())
}

fn validate_external_claim_fact(
    index: usize,
    claim: &ExposureExternalClaimFact,
) -> Result<(), String> {
    if !EXTERNAL_CLAIM_VERDICTS.contains(&claim.verdict.as_str()) {
        return Err(format!(
            "external_claims[{index}].verdict 未知: {:?}",
            claim.verdict
        ));
    }
    if claim.claim.trim().is_empty() {
        return Err(format!("external_claims[{index}].claim 不能为空"));
    }
    if claim.evidence.trim().is_empty() {
        return Err(format!("external_claims[{index}].evidence 不能为空"));
    }
    Ok(())
}

fn validate_external_reachability_fact(
    index: usize,
    external: &ExposureExternalReachabilityFact,
) -> Result<(), String> {
    use crate::investigation::{
        ADDRESS_SHARING_VALUES, EXTERNAL_ADDRESS_FAMILIES, EXTERNAL_ADDRESS_KINDS,
        EXTERNAL_INBOUND_MATCH_VALUES, EXTERNAL_LOCAL_INBOUND_SYN_PREFIX,
        EXTERNAL_LOCAL_INBOUND_TOKENS, EXTERNAL_PORT_SOURCES, EXTERNAL_SCAN_STATES,
        EXTERNAL_TERMINATED_AT_HOST,
    };
    if external.vantage_id.trim().is_empty() {
        return Err(format!(
            "external_reachability[{index}].vantage_id 不能为空"
        ));
    }
    let ip = external.external_ip.trim();
    if ip.parse::<std::net::Ipv4Addr>().is_err() {
        return Err(format!(
            "external_reachability[{index}].external_ip 必须是 IPv4: {:?}",
            external.external_ip
        ));
    }
    if !EXTERNAL_ADDRESS_FAMILIES.contains(&external.family.as_str()) {
        return Err(format!(
            "external_reachability[{index}].family 未知: {:?}",
            external.family
        ));
    }
    if !EXTERNAL_ADDRESS_KINDS.contains(&external.kind.as_str()) {
        return Err(format!(
            "external_reachability[{index}].kind 未知: {:?}",
            external.kind
        ));
    }
    if let Some(sharing) = external.sharing.as_deref()
        && !ADDRESS_SHARING_VALUES.contains(&sharing)
    {
        return Err(format!(
            "external_reachability[{index}].sharing 未知: {sharing:?}"
        ));
    }
    if external.proto.trim().is_empty() {
        return Err(format!("external_reachability[{index}].proto 不能为空"));
    }
    if external.port == 0 {
        return Err(format!("external_reachability[{index}].port 必须大于 0"));
    }
    if !REACHABILITY_OUTCOMES.contains(&external.outcome.as_str()) {
        return Err(format!(
            "external_reachability[{index}].outcome 未知: {:?}",
            external.outcome
        ));
    }
    if external.local_port == Some(0) {
        return Err(format!(
            "external_reachability[{index}].local_port 必须大于 0"
        ));
    }
    if !EXTERNAL_TERMINATED_AT_HOST.contains(&external.terminated_at_host.as_str()) {
        return Err(format!(
            "external_reachability[{index}].terminated_at_host 未知: {:?}",
            external.terminated_at_host
        ));
    }
    if let Some(local_inbound) = external.local_inbound.as_deref() {
        let syn_hit = local_inbound
            .strip_prefix(EXTERNAL_LOCAL_INBOUND_SYN_PREFIX)
            .is_some_and(|rest| !rest.trim().is_empty());
        if !syn_hit && !EXTERNAL_LOCAL_INBOUND_TOKENS.contains(&local_inbound) {
            return Err(format!(
                "external_reachability[{index}].local_inbound 未知: {local_inbound:?}"
            ));
        }
    }
    if !EXTERNAL_PORT_SOURCES.contains(&external.port_source.as_str()) {
        return Err(format!(
            "external_reachability[{index}].port_source 未知: {:?}",
            external.port_source
        ));
    }
    if let Some(scan_state) = external.scan_state.as_deref()
        && !EXTERNAL_SCAN_STATES.contains(&scan_state)
    {
        return Err(format!(
            "external_reachability[{index}].scan_state 未知: {scan_state:?}"
        ));
    }
    if let Some(expires) = external.scan_expires_at.as_deref()
        && expires.trim().is_empty()
    {
        return Err(format!(
            "external_reachability[{index}].scan_expires_at 不能为空"
        ));
    }
    if let Some(source) = external.observed_source_ip.as_deref()
        && source.trim().is_empty()
    {
        return Err(format!(
            "external_reachability[{index}].observed_source_ip 不能为空"
        ));
    }
    if let Some(inbound_match) = external.inbound_match.as_deref()
        && !EXTERNAL_INBOUND_MATCH_VALUES.contains(&inbound_match)
    {
        return Err(format!(
            "external_reachability[{index}].inbound_match 未知: {inbound_match:?}"
        ));
    }
    if let Some(hops) = external.marker_hops
        && !(1..=64).contains(&hops)
    {
        return Err(format!(
            "external_reachability[{index}].marker_hops 必须在 1..=64，实际是 {hops}"
        ));
    }
    if let Some(ttl) = external.hit_ttl
        && ttl == 0
    {
        return Err(format!("external_reachability[{index}].hit_ttl 必须大于 0"));
    }
    for (field, value) in [
        ("started_at", external.started_at.as_deref()),
        ("finished_at", external.finished_at.as_deref()),
    ] {
        if let Some(text) = value
            && text.trim().is_empty()
        {
            return Err(format!("external_reachability[{index}].{field} 不能为空"));
        }
    }
    if let Some(source_ip) = external.source_ip.as_deref()
        && source_ip.trim().parse::<std::net::IpAddr>().is_err()
    {
        return Err(format!(
            "external_reachability[{index}].source_ip 必须是 IP 地址: {source_ip:?}"
        ));
    }
    if external.source_port == Some(0) {
        return Err(format!(
            "external_reachability[{index}].source_port 必须大于 0"
        ));
    }
    Ok(())
}

/// 主机暴露的一条监听事实。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureListenerFact {
    /// `tcp` / `tcp6` / `udp` / `udp6`（平台原生协议名）。
    pub proto: String,
    /// 绑定地址（`0.0.0.0` / `::` / 具体 IP）。
    pub address: String,
    pub port: u16,
    /// `all` / `specific` / `loopback`。
    pub bind_scope: String,
    /// Unix uid（Windows / 读不到属主时省略）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// 关联进程 pid（已知时列出）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pids: Vec<u32>,
    /// 关联进程名（已知时列出）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_names: Vec<String>,
}

/// 网络暴露的一条可访问性实测事实（vantage × 协议/地址族/端口）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureReachabilityFact {
    /// 灯塔 vantage 标识（`internet` / `internal-<gateway_id>`）。
    pub vantage_id: String,
    /// `internet` / `internal`（灯塔 kind）；旧单灯塔形态可省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vantage_kind: Option<String>,
    /// 灯塔节点 id；旧单灯塔形态可省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lighthouse_id: Option<String>,
    /// 被测协议（v1 固定 `tcp`）。
    pub proto: String,
    /// 地址族（v1 固定 `v4`）。
    pub family: String,
    pub port: u16,
    /// `reachable` / `refused` / `timeout` / `unreachable` / `unknown`。
    pub outcome: String,
    /// 灯塔观测到的认证会话源 IP。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_source_ip: Option<String>,
    /// 出口归属判定（见 [`EGRESS_ATTRIBUTIONS`]）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_attribution: Option<String>,
    /// 路径绑定结果（见 [`BINDING_OUTCOMES`]）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_outcome: Option<String>,
    /// 路径绑定验证端口。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_port: Option<u16>,
    /// 灯塔侧所在网段（如 `10.168.0.0/24`）；灯塔未上报时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vantage_network: Option<String>,
    /// 与灯塔所在网络的方向结论稳定 token（见 [`DIRECTION_VERDICTS`]）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
}

/// 逐灯塔的方向结论（包括认领失败 / 无目标等没有逐端口实测行的灯塔）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureReachabilityDirectionFact {
    pub vantage_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vantage_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lighthouse_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vantage_network: Option<String>,
    /// 方向结论 token（见 [`DIRECTION_VERDICTS`]）。
    pub direction: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_source_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_port: Option<u16>,
    /// 认领失败分类（见 [`FAILURE_CLASSES`]）；认领成功时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_class: Option<String>,
}

/// 外部地址可访问性事实（v3 新增；vantage × 外部 IP:端口）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureExternalReachabilityFact {
    /// 灯塔 vantage 标识。
    pub vantage_id: String,
    /// `internet` / `internal`（灯塔 kind）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vantage_kind: Option<String>,
    /// 灯塔节点 id。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lighthouse_id: Option<String>,
    /// 客户外部 IP（IPv4）。
    pub external_ip: String,
    /// 地址族（本期固定 `v4`）。
    pub family: String,
    /// 外部地址类型（见 `EXTERNAL_ADDRESS_KINDS`）。
    pub kind: String,
    /// 共享属性（见 `ADDRESS_SHARING_VALUES`）；未知时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sharing: Option<String>,
    /// 被测协议（固定 `tcp`）。
    pub proto: String,
    /// 外部端口。
    pub port: u16,
    /// `reachable` / `refused` / `timeout` / `unreachable` / `unknown`。
    pub outcome: String,
    /// 本机实际目的端口（命中入站 SYN，或来自端口映射提示）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_port: Option<u16>,
    /// `confirmed` / `unconfirmed` / `not_exposed`。
    pub terminated_at_host: String,
    /// `syn_from_<src_ip>:<src_port>` / `not_observed` / `unavailable`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_inbound: Option<String>,
    /// 端口来源（见 `EXTERNAL_PORT_SOURCES`）。
    pub port_source: String,
    /// 扫描状态（见 `EXTERNAL_SCAN_STATES`）；`port_source=atlas_hint` 时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_state: Option<String>,
    /// 扫描缓存过期时刻（RFC3339 UTC）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_expires_at: Option<String>,
    /// 灯塔观测到的认证会话源 IP。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_source_ip: Option<String>,
    /// 本机入站 SYN 的归属依据（见 `EXTERNAL_INBOUND_MATCH_VALUES`）；未确认/未命中时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_match: Option<String>,
    /// 探测信标基准 TTL（灯塔下发）；旧灯塔省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker_ttl: Option<u8>,
    /// 探测信标基准 TOS 字节（DSCP 位于高 6 位）；旧灯塔省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker_tos: Option<u8>,
    /// 命中的入站 SYN 与信标 TTL 的跳数差（1..=64）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker_hops: Option<u8>,
    /// DSCP 被中间设备清零、退回 TTL 信标归属。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dscp_cleared: Option<bool>,
    /// 存在多条候选或与其它外部目标共享入站 SYN，无法唯一归属。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_ambiguous: Option<bool>,
    /// 本次探测耗时（毫秒）；灯塔未返回时省略（v4 新增）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    /// 本目标探测窗口开始（RFC3339 UTC）；灯塔未返回时省略（v4 新增）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    /// 本目标探测窗口结束（RFC3339 UTC）；灯塔未返回时省略（v4 新增）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    /// 命中的入站 SYN 的 TTL（v4 新增）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hit_ttl: Option<u8>,
    /// 命中的入站 SYN 的 TOS 字节（DSCP 位于高 6 位；v4 新增）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hit_tos: Option<u8>,
    /// 灯塔本地源 IP（NAT 前；v4 新增）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    /// 灯塔本地源端口（NAT 前；v4 新增）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_port: Option<u16>,
}

/// 外部地址实测的探测会话元信息（v4 新增；每台灯塔一条）。
///
/// 对应调查报告的「观测：灯塔 …（模式：…，任务号 …）；窗口 … .. …」与「覆盖：读到/被拒/跳过」。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureExternalProbeFact {
    /// 灯塔 vantage 标识。
    pub vantage_id: String,
    /// `internet` / `internal`（灯塔 kind）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vantage_kind: Option<String>,
    /// 灯塔节点 id。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lighthouse_id: Option<String>,
    /// 灯塔侧所在网段（如 `10.168.0.0/24`）；旧版/未上报时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vantage_network: Option<String>,
    /// 灯塔展示名（`host:port`）；配置缺失时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lighthouse_label: Option<String>,
    /// 灯塔观测到的认证会话源 IP。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_source_ip: Option<String>,
    /// 灯塔侧探测任务号（`prb_...`）；旧灯塔不返回时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_id: Option<String>,
    /// 探测模式（见 [`EXTERNAL_PROBE_MODES`]）；未知时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// 本次探测窗口开始（RFC3339 UTC）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    /// 本次探测窗口结束（RFC3339 UTC）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    /// 外部地址实测的覆盖（读到 / 被拒 / 跳过）。
    pub coverage: ExposureCoverageFact,
}

/// 外部地址实测的覆盖计数（读到 / 被拒 / 跳过）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureCoverageFact {
    /// 读到并参与判定的结果数。
    pub read: u32,
    /// 被灯塔拒绝/未授权的目标数。
    pub rejected: u32,
    /// 被跳过的目标数（如扫描已完成且无开放端口）。
    pub skipped: u32,
}

/// 外部地址清单的一项（v4 新增；地址粒度）。
///
/// 含 0 开放端口而被跳过探测的地址——它们在 `external_reachability[]` 里没有任何结果行，
/// 但仍属于已扫描集合，不能因此被读成「未暴露」。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureExternalTargetFact {
    /// 客户外部 IP（IPv4）。
    pub external_ip: String,
    /// 地址族（本期固定 `v4`）。
    pub family: String,
    /// 外部地址类型（见 `EXTERNAL_ADDRESS_KINDS`）。
    pub kind: String,
    /// 共享属性（见 `ADDRESS_SHARING_VALUES`）；未知时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sharing: Option<String>,
    /// 端口来源（见 `EXTERNAL_PORT_SOURCES`）。
    pub port_source: String,
    /// 扫描状态（见 `EXTERNAL_SCAN_STATES`）；无扫描时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_state: Option<String>,
    /// 扫描开始时刻（RFC3339 UTC）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_scanned_at: Option<String>,
    /// 扫描缓存过期时刻（RFC3339 UTC）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_expires_at: Option<String>,
    /// 扫描命中的开放端口数（可为 0）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_open_ports_count: Option<u32>,
    /// 扫描结果是否被截断；截断时不得读成「无暴露」。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_truncated: Option<bool>,
}

/// 外部地址实测的一条命题（v4 新增；与调查报告「证明 / 证伪 / 未决」同口径）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureExternalClaimFact {
    /// `proof` / `disproof` / `undecided`（见 [`EXTERNAL_CLAIM_VERDICTS`]）。
    pub verdict: String,
    /// 命题。
    pub claim: String,
    /// 证据。
    pub evidence: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// 校验 schema 字面量与账号 kind 闭集：跨语言消费方按字面量解释，不能静默改值。
    #[test]
    fn wire_vocabulary_literals_are_stable() {
        assert_eq!(EXTFACT_PROCESS_SCHEMA_V1, "wist.extfact.process/v1");
        assert_eq!(EXTFACT_EXPOSURE_SCHEMA_V1, "wist.extfact.exposure/v1");
        assert_eq!(EXTFACT_EXPOSURE_SCHEMA_V2, "wist.extfact.exposure/v2");
        assert_eq!(EXTFACT_EXPOSURE_SCHEMA_V3, "wist.extfact.exposure/v3");
        assert_eq!(EXTFACT_EXPOSURE_SCHEMA_V4, "wist.extfact.exposure/v4");
        assert_eq!(TOPIC_PROCESS, "process");
        assert_eq!(
            EXTERNAL_PROBE_MODES,
            ["existing_listener", "test_listener"].as_slice()
        );
        assert_eq!(
            EXTERNAL_CLAIM_VERDICTS,
            ["proof", "disproof", "undecided"].as_slice()
        );
        assert_eq!(ACCOUNT_KIND_UNIX_UID, "unix-uid");
        assert_eq!(ACCOUNT_KIND_WINDOWS_SID, "windows-sid");
        assert_eq!(ACCOUNT_KINDS, ["unix-uid", "windows-sid"].as_slice());
    }

    /// 必填字段的最小样本：可选键全部省略时不出现。
    fn minimal_wire_json() -> serde_json::Value {
        serde_json::json!({
            "schema": EXTFACT_PROCESS_SCHEMA_V1,
            "observed_at": "2026-12-16T15:40:00Z",
            "command_id": "cmd-process-1",
            "topic": TOPIC_PROCESS,
            "host": { "host_name": "node-02" },
            "processes": [
                {
                    "pid": 1234,
                    "identity": "linux_proc_start:123456789",
                    "executable": "/usr/bin/nginx"
                }
            ]
        })
    }

    /// 全部可选字段都给值的样本。
    fn full_wire_json() -> serde_json::Value {
        serde_json::json!({
            "schema": EXTFACT_PROCESS_SCHEMA_V1,
            "observed_at": "2026-12-16T15:40:00Z",
            "command_id": "cmd-process-1",
            "topic": TOPIC_PROCESS,
            "host": {
                "host_name": "node-02",
                "machine_id": "hostname:node-02"
            },
            "processes": [
                {
                    "pid": 1234,
                    "identity": "linux_proc_start:123456789",
                    "executable": "/usr/bin/nginx",
                    "ppid": 1,
                    "account": {
                        "kind": ACCOUNT_KIND_UNIX_UID,
                        "id": "0",
                        "name": "root"
                    },
                    "start_time": 1765790000
                }
            ]
        })
    }

    fn roundtrip(value: &serde_json::Value) -> ProcessExtendedFact {
        let fact: ProcessExtendedFact = serde_json::from_value(value.clone()).expect("decode");
        let encoded = serde_json::to_value(&fact).expect("encode");
        let back: ProcessExtendedFact = serde_json::from_value(encoded).expect("roundtrip");
        assert_eq!(back, fact);
        back
    }

    /// 两级键集都要锁：最小样本看不到可选字段，完整样本看不到省略形态，两者合起来
    /// 才是 v1 的完整线上字段集。序列化输出也要按键比对，证明 `skip_serializing_if`
    /// 真的把可选键省略掉了（只检查输入数字段测不出这一点）。
    #[test]
    fn wire_field_sets_are_exactly_the_documented_ones() {
        let minimal = minimal_wire_json();
        let fact = roundtrip(&minimal);
        assert_eq!(fact.schema, EXTFACT_PROCESS_SCHEMA_V1);
        assert_eq!(fact.host.host_name, "node-02");
        assert_eq!(fact.processes.len(), 1);
        assert_eq!(fact.processes[0].pid, 1234);
        assert_eq!(fact.processes[0].identity, "linux_proc_start:123456789");
        assert_eq!(fact.processes[0].executable, "/usr/bin/nginx");
        assert!(fact.processes[0].ppid.is_none());
        assert!(fact.processes[0].account.is_none());
        assert!(fact.processes[0].start_time.is_none());
        assert!(fact.host.machine_id.is_none());

        let minimal_keys: BTreeSet<&str> = minimal
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            minimal_keys,
            [
                "schema",
                "observed_at",
                "command_id",
                "topic",
                "host",
                "processes"
            ]
            .into_iter()
            .collect::<BTreeSet<_>>()
        );

        let minimal_encoded = serde_json::to_value(&fact).expect("encode minimal");
        let minimal_encoded_keys: BTreeSet<&str> = minimal_encoded
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(minimal_encoded_keys, minimal_keys);
        let minimal_host = minimal_encoded["host"]
            .as_object()
            .expect("host object")
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        assert_eq!(minimal_host, ["host_name"].into_iter().collect());
        let minimal_process = minimal_encoded["processes"][0]
            .as_object()
            .expect("process object")
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        assert_eq!(
            minimal_process,
            ["pid", "identity", "executable"].into_iter().collect()
        );

        let full = full_wire_json();
        let encoded = serde_json::to_value(roundtrip(&full)).expect("encode");
        let full_keys: BTreeSet<&str> = full
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        let encoded_keys: BTreeSet<&str> = encoded
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(full_keys, encoded_keys);

        let process = encoded["processes"][0].as_object().expect("process object");
        let process_keys: BTreeSet<&str> = process.keys().map(String::as_str).collect();
        assert_eq!(
            process_keys,
            [
                "pid",
                "identity",
                "executable",
                "ppid",
                "account",
                "start_time"
            ]
            .into_iter()
            .collect::<BTreeSet<_>>()
        );
        let account = process["account"].as_object().expect("account object");
        let account_keys: BTreeSet<&str> = account.keys().map(String::as_str).collect();
        assert_eq!(
            account_keys,
            ["kind", "id", "name"].into_iter().collect::<BTreeSet<_>>()
        );

        // 首期边界：命令行 / 状态 / 内存不进扩展事实。
        let serialized = encoded.to_string();
        for forbidden in [
            "command_line",
            "process_state",
            "memory_rss",
            "state",
            "rss",
        ] {
            assert!(
                !serialized.contains(&format!("\"{forbidden}\"")),
                "unexpected field `{forbidden}` in extended fact: {serialized}"
            );
        }
    }

    /// 未知键（拼错或未升版本加字段）必须整份拒绝。
    #[test]
    fn unknown_keys_are_rejected_at_every_level() {
        let mut cases = Vec::new();

        let mut top = full_wire_json();
        top.as_object_mut()
            .expect("object")
            .insert("command_line".to_string(), "nginx".into());
        cases.push(top);

        let mut host = full_wire_json();
        host["host"]
            .as_object_mut()
            .expect("host")
            .insert("ip".to_string(), "10.0.0.1".into());
        cases.push(host);

        let mut process = full_wire_json();
        process["processes"][0]
            .as_object_mut()
            .expect("process")
            .insert("command_line".to_string(), "nginx".into());
        cases.push(process);

        let mut account = full_wire_json();
        account["processes"][0]["account"]
            .as_object_mut()
            .expect("account")
            .insert("domain".to_string(), "corp".into());
        cases.push(account);

        for case in cases {
            let err = serde_json::from_value::<ProcessExtendedFact>(case)
                .expect_err("unknown key must be rejected");
            assert!(err.to_string().contains("unknown field"), "{err}");
        }
    }

    /// 身份令牌是必填项：缺失或空串的条目不能反序列化/通过校验。
    #[test]
    fn missing_or_blank_identity_is_rejected() {
        let mut missing = minimal_wire_json();
        missing["processes"][0]
            .as_object_mut()
            .expect("process")
            .remove("identity");
        let err = serde_json::from_value::<ProcessExtendedFact>(missing)
            .expect_err("missing identity must fail");
        assert!(err.to_string().contains("identity"), "{err}");

        let mut blank = full_wire_json();
        blank["processes"][0]["identity"] = "  ".into();
        let fact: ProcessExtendedFact = serde_json::from_value(blank).expect("shape ok");
        assert!(fact.validate().is_err());
    }

    /// 值域校验：schema / topic 闸门、账号 kind 闭集、必填非空。
    #[test]
    fn validate_rejects_out_of_domain_values() {
        let full = full_wire_json();
        let fact: ProcessExtendedFact = serde_json::from_value(full.clone()).expect("decode");
        fact.validate().expect("full sample valid");

        let cases: Vec<(&str, serde_json::Value)> = vec![
            ("schema", {
                let mut v = full.clone();
                v["schema"] = "wist.extfact.process/v2".into();
                v
            }),
            ("topic", {
                let mut v = full.clone();
                v["topic"] = "network".into();
                v
            }),
            ("empty observed_at", {
                let mut v = full.clone();
                v["observed_at"] = " ".into();
                v
            }),
            ("empty command_id", {
                let mut v = full.clone();
                v["command_id"] = String::new().into();
                v
            }),
            ("empty host_name", {
                let mut v = full.clone();
                v["host"]["host_name"] = String::new().into();
                v
            }),
            ("non-positive pid", {
                let mut v = full.clone();
                v["processes"][0]["pid"] = 0.into();
                v
            }),
            ("empty executable", {
                let mut v = full.clone();
                v["processes"][0]["executable"] = "".into();
                v
            }),
            ("unknown account kind", {
                let mut v = full.clone();
                v["processes"][0]["account"]["kind"] = "unix-name".into();
                v
            }),
            ("empty account id", {
                let mut v = full.clone();
                v["processes"][0]["account"]["id"] = "".into();
                v
            }),
        ];
        for (name, value) in cases {
            let fact: ProcessExtendedFact = serde_json::from_value(value)
                .unwrap_or_else(|err| panic!("{name}: shape should decode first: {err}"));
            assert!(fact.validate().is_err(), "{name} must be rejected");
        }
    }

    /// 仓库里的标准样本必须能被 v1 契约解析并通过值域校验（供 wparse / Atlas 测试复制使用）。
    #[test]
    fn sample_fixture_decodes_as_v1() {
        let sample = include_str!("../fixtures/extended-fact/process-v1.json");
        let fact: ProcessExtendedFact = serde_json::from_str(sample).expect("sample fixture");
        fact.validate().expect("sample fixture valid");
        assert_eq!(fact.schema, EXTFACT_PROCESS_SCHEMA_V1);
        assert_eq!(fact.topic, TOPIC_PROCESS);
        assert!(!fact.processes.is_empty());
        assert!(
            fact.processes
                .iter()
                .all(|process| !process.executable.trim().is_empty())
        );
        for process in &fact.processes {
            if let Some(account) = &process.account {
                assert!(
                    ACCOUNT_KINDS.contains(&account.kind.as_str()),
                    "unknown account kind {}",
                    account.kind
                );
            }
        }
    }

    fn minimal_exposure_wire_json() -> serde_json::Value {
        serde_json::json!({
            "schema": EXTFACT_EXPOSURE_SCHEMA_V4,
            "observed_at": "2026-12-26T06:13:37Z",
            "command_id": "cmd-exposure-1",
            "topic": TOPIC_EXPOSURE,
            "host": { "host_name": "node-02" },
            "threat_level": THREAT_LEVEL_UNKNOWN,
            "listeners": [],
            "reachability": []
        })
    }

    /// 暴露面扩展事实：可选键省略 + 完整样本 roundtrip + 未知键拒绝。
    #[test]
    fn exposure_wire_field_sets_are_exact_and_validate() {
        let minimal = minimal_exposure_wire_json();
        let fact: ExposureExtendedFact = serde_json::from_value(minimal.clone()).expect("decode");
        fact.validate().expect("minimal valid");
        let encoded = serde_json::to_value(&fact).expect("encode");
        let keys: BTreeSet<&str> = encoded
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "schema",
                "observed_at",
                "command_id",
                "topic",
                "host",
                "threat_level",
                "listeners",
                "reachability"
            ]
            .into_iter()
            .collect::<BTreeSet<_>>()
        );
        assert!(
            encoded.get("network_exposure_level").is_none(),
            "未配置等级时省略字段"
        );

        let full: ExposureExtendedFact =
            serde_json::from_str(include_str!("../fixtures/extended-fact/exposure-v4.json"))
                .expect("full fixture");
        full.validate().expect("full fixture valid");
        assert_eq!(full.schema, EXTFACT_EXPOSURE_SCHEMA_V4);
        assert_eq!(full.topic, TOPIC_EXPOSURE);
        assert_eq!(full.network_exposure_level, Some(1));
        assert_eq!(full.threat_level, THREAT_LEVEL_MEDIUM);
        assert_eq!(full.listeners.len(), 2);
        assert_eq!(full.reachability.len(), 2);
        assert_eq!(
            full.reachability[0].vantage_network.as_deref(),
            Some("10.168.0.0/24")
        );
        assert_eq!(
            full.reachability[0].direction.as_deref(),
            Some(DIRECTION_BIDIRECTIONAL)
        );
        assert_eq!(full.reachability_directions.len(), 3);
        assert_eq!(
            full.reachability_directions[2].direction,
            DIRECTION_OUTBOUND_BLOCKED
        );
        assert_eq!(
            full.reachability_directions[2].failure_class.as_deref(),
            Some(FAILURE_CLASS_TIMEOUT)
        );
        assert_eq!(full.external_reachability.len(), 2);
        assert_eq!(full.external_reachability[0].external_ip, "203.0.113.10");
        assert_eq!(full.external_reachability[0].port, 443);
        assert_eq!(
            full.external_reachability[0].terminated_at_host,
            "confirmed"
        );
        assert_eq!(full.external_reachability[0].local_port, Some(443));
        assert_eq!(full.external_reachability[0].port_source, "scan_fresh");
        assert_eq!(
            full.external_reachability[0].scan_state.as_deref(),
            Some("scanned")
        );
        assert_eq!(
            full.external_reachability[1].terminated_at_host,
            "unconfirmed"
        );
        assert_eq!(
            full.external_reachability[1].local_inbound.as_deref(),
            Some("not_observed")
        );
        assert_eq!(
            full.external_reachability[0].inbound_match.as_deref(),
            Some("probe_marker")
        );
        assert_eq!(full.external_reachability[0].marker_ttl, Some(195));
        assert_eq!(full.external_reachability[0].marker_tos, Some(28));
        assert_eq!(full.external_reachability[0].marker_hops, Some(6));
        assert_eq!(full.external_reachability[0].dscp_cleared, Some(false));
        assert_eq!(full.external_reachability[1].inbound_ambiguous, Some(true));
        assert!(full.external_reachability[1].inbound_match.is_none());
        assert_eq!(full.external_reachability[0].latency_ms, Some(3));
        assert_eq!(
            full.external_reachability[0].started_at.as_deref(),
            Some("2026-12-28T07:44:59Z")
        );
        assert_eq!(full.external_reachability[0].hit_ttl, Some(189));
        assert_eq!(full.external_reachability[0].hit_tos, Some(28));
        assert_eq!(
            full.external_reachability[0].source_ip.as_deref(),
            Some("198.51.100.7")
        );
        assert_eq!(full.external_reachability[0].source_port, Some(51234));
        assert!(full.external_reachability[1].latency_ms.is_none());
        assert_eq!(full.external_probes.len(), 1);
        assert_eq!(
            full.external_probes[0].lighthouse_label.as_deref(),
            Some("light.example:2034")
        );
        assert_eq!(
            full.external_probes[0].mode.as_deref(),
            Some("existing_listener")
        );
        assert_eq!(full.external_probes[0].coverage.read, 2);
        assert_eq!(full.external_probes[0].coverage.skipped, 1);
        assert_eq!(full.external_targets.len(), 2);
        assert_eq!(full.external_targets[1].scan_open_ports_count, Some(0));
        assert_eq!(full.external_targets[0].scan_truncated, Some(false));
        assert_eq!(full.external_claims.len(), 2);
        assert_eq!(full.external_claims[0].verdict, "proof");
        assert_eq!(full.external_claims[1].verdict, "disproof");
        let back: ExposureExtendedFact =
            serde_json::from_value(serde_json::to_value(&full).expect("encode full"))
                .expect("roundtrip");
        assert_eq!(back, full);

        // 方向闭集与失败分类字面量是跨仓 wire 词表，不能静默漂移。
        assert!(
            DIRECTION_VERDICTS.contains(&DIRECTION_BIDIRECTIONAL)
                && DIRECTION_VERDICTS.contains(&DIRECTION_OUTBOUND_ONLY)
                && DIRECTION_VERDICTS.contains(&DIRECTION_OUTBOUND_PARTIAL_INBOUND)
                && DIRECTION_VERDICTS.contains(&DIRECTION_OUTBOUND_INBOUND_UNCONFIRMED)
                && DIRECTION_VERDICTS.contains(&DIRECTION_OUTBOUND_INBOUND_UNMEASURED)
                && DIRECTION_VERDICTS.contains(&DIRECTION_OUTBOUND_BLOCKED)
                && DIRECTION_VERDICTS.contains(&DIRECTION_OUTBOUND_TLS_FAILED)
                && DIRECTION_VERDICTS.contains(&DIRECTION_UNKNOWN)
        );
        assert_eq!(DIRECTION_VERDICTS.len(), 8);
        for failure in [
            FAILURE_CLASS_CONFIG,
            FAILURE_CLASS_DNS,
            FAILURE_CLASS_CONNECT,
            FAILURE_CLASS_TIMEOUT,
            FAILURE_CLASS_TLS,
            FAILURE_CLASS_HTTP_REJECTED,
            FAILURE_CLASS_RESPONSE,
            FAILURE_CLASS_OTHER,
        ] {
            assert!(FAILURE_CLASSES.contains(&failure), "{failure}");
        }

        // 未知键必须在三个层级都被拒。
        let mut top = minimal.clone();
        top.as_object_mut()
            .expect("object")
            .insert("extra".to_string(), serde_json::json!(1));
        assert!(
            serde_json::from_value::<ExposureExtendedFact>(top).is_err(),
            "top-level unknown key"
        );
        let mut listener = minimal.clone();
        listener["listeners"] = serde_json::json!([{
            "proto": "tcp", "address": "0.0.0.0", "port": 443,
            "bind_scope": "all", "extra": true
        }]);
        assert!(
            serde_json::from_value::<ExposureExtendedFact>(listener).is_err(),
            "listener unknown key"
        );
        let mut reachability = minimal.clone();
        reachability["reachability"] = serde_json::json!([{
            "vantage_id": "internet", "proto": "tcp", "family": "v4",
            "port": 443, "outcome": "reachable", "extra": true
        }]);
        assert!(
            serde_json::from_value::<ExposureExtendedFact>(reachability).is_err(),
            "reachability unknown key"
        );
        let mut directions = minimal.clone();
        directions["reachability_directions"] = serde_json::json!([{
            "vantage_id": "internet", "direction": "outbound_only", "extra": true
        }]);
        assert!(
            serde_json::from_value::<ExposureExtendedFact>(directions).is_err(),
            "direction unknown key"
        );
        let mut external = minimal.clone();
        external["external_reachability"] = serde_json::json!([{
            "vantage_id": "internet", "external_ip": "203.0.113.10", "family": "v4",
            "kind": "eip", "proto": "tcp", "port": 443, "outcome": "reachable",
            "terminated_at_host": "unconfirmed", "port_source": "scan_fresh", "extra": true
        }]);
        assert!(
            serde_json::from_value::<ExposureExtendedFact>(external).is_err(),
            "external_reachability unknown key"
        );
        let mut probe = minimal.clone();
        probe["external_probes"] = serde_json::json!([{
            "vantage_id": "internet", "coverage": { "read": 0, "rejected": 0, "skipped": 0 },
            "extra": true
        }]);
        assert!(
            serde_json::from_value::<ExposureExtendedFact>(probe).is_err(),
            "external_probes unknown key"
        );
        let mut target = minimal.clone();
        target["external_targets"] = serde_json::json!([{
            "external_ip": "203.0.113.10", "family": "v4", "kind": "eip",
            "port_source": "scan_fresh", "extra": true
        }]);
        assert!(
            serde_json::from_value::<ExposureExtendedFact>(target).is_err(),
            "external_targets unknown key"
        );
        let mut claim = minimal.clone();
        claim["external_claims"] = serde_json::json!([{
            "verdict": "proof", "claim": "x", "evidence": "y", "extra": true
        }]);
        assert!(
            serde_json::from_value::<ExposureExtendedFact>(claim).is_err(),
            "external_claims unknown key"
        );
        // 旧 v2 载荷形状上仍可反序列化（消费方兼容），但当前版本闸门是 v4。
        let legacy: ExposureExtendedFact =
            serde_json::from_str(include_str!("../fixtures/extended-fact/exposure-v2.json"))
                .expect("legacy v2 decodes");
        assert_eq!(legacy.schema, EXTFACT_EXPOSURE_SCHEMA_V2);
        assert!(
            legacy.validate().is_err(),
            "v2 must fail the v4 schema gate"
        );
        let legacy_v3: ExposureExtendedFact =
            serde_json::from_str(include_str!("../fixtures/extended-fact/exposure-v3.json"))
                .expect("legacy v3 decodes");
        assert_eq!(legacy_v3.schema, EXTFACT_EXPOSURE_SCHEMA_V3);
        assert!(
            legacy_v3.validate().is_err(),
            "v3 must fail the v4 schema gate"
        );
        assert!(legacy_v3.external_probes.is_empty());
        assert!(legacy_v3.external_targets.is_empty());
        assert!(legacy_v3.external_claims.is_empty());
    }

    #[test]
    fn network_exposure_levels_map_to_declared_threat() {
        assert_eq!(network_exposure_threat_level(Some(0)), THREAT_LEVEL_HIGH);
        assert_eq!(network_exposure_threat_level(Some(1)), THREAT_LEVEL_MEDIUM);
        assert_eq!(network_exposure_threat_level(Some(2)), THREAT_LEVEL_LOW);
        assert_eq!(network_exposure_threat_level(Some(3)), THREAT_LEVEL_LOW);
        assert_eq!(network_exposure_threat_level(Some(4)), THREAT_LEVEL_NONE);
        assert_eq!(network_exposure_threat_level(None), THREAT_LEVEL_UNKNOWN);
        assert_eq!(network_exposure_threat_level(Some(5)), THREAT_LEVEL_UNKNOWN);
    }

    #[test]
    fn exposure_validate_rejects_out_of_domain_values() {
        let base: ExposureExtendedFact =
            serde_json::from_str(include_str!("../fixtures/extended-fact/exposure-v4.json"))
                .expect("fixture");

        type Mutation = (&'static str, Box<dyn Fn(&mut ExposureExtendedFact)>);
        let cases: Vec<Mutation> = vec![
            (
                "schema",
                Box::new(|f| f.schema = "wist.extfact.exposure/v3".into()),
            ),
            ("topic", Box::new(|f| f.topic = "process".into())),
            ("empty command_id", Box::new(|f| f.command_id.clear())),
            ("empty host", Box::new(|f| f.host.host_name.clear())),
            (
                "level > 4",
                Box::new(|f| f.network_exposure_level = Some(5)),
            ),
            (
                "threat mapping mismatch",
                Box::new(|f| f.threat_level = THREAT_LEVEL_HIGH.into()),
            ),
            (
                "unknown threat",
                Box::new(|f| {
                    f.network_exposure_level = None;
                    f.threat_level = "severe".into();
                }),
            ),
            (
                "bad bind_scope",
                Box::new(|f| f.listeners[0].bind_scope = "any".into()),
            ),
            ("zero listener port", Box::new(|f| f.listeners[0].port = 0)),
            (
                "bad outcome",
                Box::new(|f| f.reachability[0].outcome = "open".into()),
            ),
            (
                "bad attribution",
                Box::new(|f| f.reachability[0].egress_attribution = Some("nat".into())),
            ),
            (
                "bad binding",
                Box::new(|f| f.reachability[0].binding_outcome = Some("weird".into())),
            ),
            (
                "empty vantage",
                Box::new(|f| f.reachability[0].vantage_id.clear()),
            ),
            (
                "bad row direction",
                Box::new(|f| f.reachability[0].direction = Some("sideways".into())),
            ),
            (
                "blank row vantage network",
                Box::new(|f| f.reachability[0].vantage_network = Some("   ".into())),
            ),
            (
                "bad direction verdict",
                Box::new(|f| f.reachability_directions[0].direction = "sideways".into()),
            ),
            (
                "bad direction failure class",
                Box::new(|f| f.reachability_directions[2].failure_class = Some("weird".into())),
            ),
            (
                "zero direction binding port",
                Box::new(|f| f.reachability_directions[0].binding_port = Some(0)),
            ),
            (
                "empty external vantage",
                Box::new(|f| f.external_reachability[0].vantage_id.clear()),
            ),
            (
                "bad external ip",
                Box::new(|f| f.external_reachability[0].external_ip = "2001:db8::1".into()),
            ),
            (
                "bad external family",
                Box::new(|f| f.external_reachability[0].family = "v6".into()),
            ),
            (
                "bad external kind",
                Box::new(|f| f.external_reachability[0].kind = "bogus".into()),
            ),
            (
                "bad external sharing",
                Box::new(|f| f.external_reachability[0].sharing = Some("sometimes".into())),
            ),
            (
                "empty external proto",
                Box::new(|f| f.external_reachability[0].proto.clear()),
            ),
            (
                "zero external port",
                Box::new(|f| f.external_reachability[0].port = 0),
            ),
            (
                "bad external outcome",
                Box::new(|f| f.external_reachability[0].outcome = "open".into()),
            ),
            (
                "zero external local_port",
                Box::new(|f| f.external_reachability[0].local_port = Some(0)),
            ),
            (
                "bad terminated_at_host",
                Box::new(|f| f.external_reachability[0].terminated_at_host = "maybe".into()),
            ),
            (
                "bad local_inbound",
                Box::new(|f| f.external_reachability[0].local_inbound = Some("heard".into())),
            ),
            (
                "empty syn_from",
                Box::new(|f| f.external_reachability[0].local_inbound = Some("syn_from_".into())),
            ),
            (
                "bad port_source",
                Box::new(|f| f.external_reachability[0].port_source = "mixed".into()),
            ),
            (
                "bad scan_state",
                Box::new(|f| f.external_reachability[0].scan_state = Some("weird".into())),
            ),
            (
                "blank scan_expires_at",
                Box::new(|f| f.external_reachability[0].scan_expires_at = Some(" ".into())),
            ),
            (
                "blank observed_source_ip",
                Box::new(|f| f.external_reachability[0].observed_source_ip = Some(String::new())),
            ),
            (
                "bad inbound_match",
                Box::new(|f| f.external_reachability[0].inbound_match = Some("hearsay".into())),
            ),
            (
                "zero marker_hops",
                Box::new(|f| f.external_reachability[0].marker_hops = Some(0)),
            ),
            (
                "too large marker_hops",
                Box::new(|f| f.external_reachability[0].marker_hops = Some(65)),
            ),
            (
                "zero hit_ttl",
                Box::new(|f| f.external_reachability[0].hit_ttl = Some(0)),
            ),
            (
                "blank external started_at",
                Box::new(|f| f.external_reachability[0].started_at = Some(" ".into())),
            ),
            (
                "bad external source_ip",
                Box::new(|f| f.external_reachability[0].source_ip = Some("not-an-ip".into())),
            ),
            (
                "zero external source_port",
                Box::new(|f| f.external_reachability[0].source_port = Some(0)),
            ),
            (
                "empty probe vantage",
                Box::new(|f| f.external_probes[0].vantage_id.clear()),
            ),
            (
                "bad probe mode",
                Box::new(|f| f.external_probes[0].mode = Some("bogus".into())),
            ),
            (
                "blank probe probe_id",
                Box::new(|f| f.external_probes[0].probe_id = Some(" ".into())),
            ),
            (
                "bad target ip",
                Box::new(|f| f.external_targets[0].external_ip = "2001:db8::1".into()),
            ),
            (
                "bad target kind",
                Box::new(|f| f.external_targets[0].kind = "bogus".into()),
            ),
            (
                "bad target port_source",
                Box::new(|f| f.external_targets[0].port_source = "mixed".into()),
            ),
            (
                "bad target scan_state",
                Box::new(|f| f.external_targets[0].scan_state = Some("weird".into())),
            ),
            (
                "bad claim verdict",
                Box::new(|f| f.external_claims[0].verdict = "guess".into()),
            ),
            (
                "empty claim",
                Box::new(|f| f.external_claims[0].claim.clear()),
            ),
            (
                "empty claim evidence",
                Box::new(|f| f.external_claims[0].evidence.clear()),
            ),
            (
                "blank probe vantage_network",
                Box::new(|f| f.external_probes[0].vantage_network = Some(" ".into())),
            ),
            (
                "blank probe lighthouse_label",
                Box::new(|f| f.external_probes[0].lighthouse_label = Some(String::new())),
            ),
            (
                "bad target sharing",
                Box::new(|f| f.external_targets[0].sharing = Some("sometimes".into())),
            ),
            (
                "blank target scan_scanned_at",
                Box::new(|f| f.external_targets[0].scan_scanned_at = Some(" ".into())),
            ),
            (
                "bad target family",
                Box::new(|f| f.external_targets[0].family = "v6".into()),
            ),
        ];
        for (name, mutate) in cases {
            let mut fact = base.clone();
            mutate(&mut fact);
            assert!(fact.validate().is_err(), "{name} must be rejected");
        }
        // 未配置等级 → threat 必须是 unknown；不能只写 high。
        let mut unset = base;
        unset.network_exposure_level = None;
        assert!(unset.validate().is_err());
        unset.threat_level = THREAT_LEVEL_UNKNOWN.into();
        unset.validate().expect("unset + unknown is valid");
    }
}
