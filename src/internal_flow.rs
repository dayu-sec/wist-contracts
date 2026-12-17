//! 内网关注流记录（` FLOW: ` 帧的正文）：`wist.internal_flow/v1`。
//!
//! 与 [`crate::host_flow`] / [`crate::nic_flow`] 的窗口聚合不同：这是**会话级**记录
//! （面向内网关注 CIDR/端口），一条记录覆盖一条连接的一个方向，带 `first_seen` /
//! `last_seen`、`bytes` / `packets` 以及命中的规则标识；并带 [`crate::flow_origin`]
//! 的本机角色 / 发起方 / 发起方向。
//!
//! 与 v1 的两个旧 schema 一样：
//!
//! * `record_schema` 是版本闸门；
//! * `deny_unknown_fields` 锁死键集；
//! * 不出现云侧身份 / 平台富化字段 / peer / tenant / 凭证。
//!
//! 方向仍按「相对被观测网卡」定义（`in` / `out`），一条 TCP 连接的两个方向是
//! **两条记录**，共享同一 `traffic_role` / `instigated_by` / `initiated_direction`。

use serde::{Deserialize, Serialize};

/// 内网关注流记录版本。
pub const RECORD_SCHEMA_INTERNAL_V1: &str = "wist.internal_flow/v1";

/// 会话级记录的 `partial_reason` 闭集。
///
/// 与窗口记录不同：窗口是「少了若干秒」，会话是「这一条不是完整连接」。
pub const PARTIAL_REASON_SESSION_STARTED_MID_CONNECTION: &str = "session_started_mid_connection";
pub const PARTIAL_REASON_EXPIRED: &str = "expired";
pub const PARTIAL_REASON_PAUSED: &str = "paused";
pub const PARTIAL_REASON_INTERFACE_CHANGED: &str = "interface_changed";
pub const PARTIAL_REASON_SHUTDOWN: &str = "shutdown";
pub const INTERNAL_PARTIAL_REASONS: &[&str] = &[
    PARTIAL_REASON_SESSION_STARTED_MID_CONNECTION,
    PARTIAL_REASON_EXPIRED,
    PARTIAL_REASON_PAUSED,
    PARTIAL_REASON_INTERFACE_CHANGED,
    PARTIAL_REASON_SHUTDOWN,
];

/// 一条内网关注流会话记录。
///
/// 字段分三组：
/// 1. 来源/观测点（与 `HostFlowRecord` 同口径，便于 downstream join）；
/// 2. 会话内容（五元组、方向、首末时间、bytes/packets）；
/// 3. 命中规则与发起方语义（`rule_id` + [`crate::flow_origin`] 的词表）。
///
/// `first_seen` / `last_seen` 是**观测到的**最早/最晚包时间（Unix 秒）。采集器启动晚于
/// 连接建立（没看到 SYN）时，`first_seen` 不是真实连接起点：记录应带
/// `partial=true` 且 `partial_reason=session_started_mid_connection`，
/// `instigated_by=unknown` / `initiated_direction=unknown`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InternalFlowRecord {
    pub record_schema: String,
    pub source: String,
    pub coverage: String,
    /// 这条方向记录对应的 hook：`tc_ingress` / `tc_egress`。
    pub capture: String,
    pub collector_instance_id: String,
    pub host_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    pub kernel: String,
    pub ifname: String,
    pub ifindex: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_mac: Option<String>,
    pub local_addrs: Vec<String>,
    /// 命中的内网关注规则标识（平台下发，稳定、可追溯）。
    pub rule_id: String,
    /// 本机在连接中的位置：见 [`crate::flow_origin::TRAFFIC_ROLES`]。
    pub traffic_role: String,
    /// 谁先发起 TCP 连接（相对本机）：见 [`crate::flow_origin::INSTIGATED_BYS`]。
    pub instigated_by: String,
    /// 发起握手包相对被观测网卡的方向：见 [`crate::flow_origin::INITIATED_DIRECTIONS`]。
    pub initiated_direction: String,
    /// 握手证据串（`syn` / `syn+ack`）；无证据时不出现。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_flags: Option<String>,
    pub direction: String,
    pub protocol: String,
    pub srcaddr: String,
    pub dstaddr: String,
    pub srcport: String,
    pub dstport: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_unavailable: Option<bool>,
    /// 观测到的会话最早包时间（Unix 秒）。
    pub first_seen: u64,
    /// 观测到的会话最晚包时间（Unix 秒）。
    pub last_seen: u64,
    pub packets: u64,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_bytes: Option<u64>,
    pub wire_bytes_source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skb_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gso_skb_count: Option<u64>,
    /// 本会话发生过会话表上限淘汰或截断。
    pub truncated: bool,
    /// 本会话未能计入的事件数。
    pub dropped: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial_reason: Option<String>,
}

impl InternalFlowRecord {
    /// 落库/消费前的不变量检查（与 evidence 侧同一组检查的契约先验）。
    ///
    /// 只检查闭集与自洽性，不改写任何字段；返回稳定错误码。
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.record_schema != RECORD_SCHEMA_INTERNAL_V1 {
            return Err("unsupported_record_schema");
        }
        if !crate::flow_origin::TRAFFIC_ROLES.contains(&self.traffic_role.as_str()) {
            return Err("invalid_traffic_role");
        }
        if !crate::flow_origin::INSTIGATED_BYS.contains(&self.instigated_by.as_str()) {
            return Err("invalid_instigated_by");
        }
        if !crate::flow_origin::INITIATED_DIRECTIONS.contains(&self.initiated_direction.as_str()) {
            return Err("invalid_initiated_direction");
        }
        // `forwarded` / `unknown` 的本机角色不能声称是本机发起或对端连本机。
        if self.traffic_role != crate::flow_origin::TRAFFIC_ROLE_ENDPOINT
            && self.instigated_by != crate::flow_origin::INSTIGATED_BY_UNKNOWN
        {
            return Err("instigated_by_requires_endpoint_role");
        }
        if let Some(flags) = self.tcp_flags.as_deref()
            && !crate::flow_origin::TCP_FLAGS_EVIDENCE.contains(&flags)
        {
            return Err("invalid_tcp_flags");
        }
        if self.direction != crate::host_flow::DIRECTION_IN
            && self.direction != crate::host_flow::DIRECTION_OUT
        {
            return Err("invalid_direction");
        }
        if !matches!(self.protocol.as_str(), "1" | "6" | "17" | "58") {
            return Err("invalid_protocol");
        }
        if self.rule_id.is_empty()
            || self.collector_instance_id.is_empty()
            || self.ifname.is_empty()
            || self.host_id.is_empty()
        {
            return Err("missing_identity");
        }
        if self.last_seen < self.first_seen {
            return Err("session_time_reversed");
        }
        if let Some(reason) = self.partial_reason.as_deref()
            && !INTERNAL_PARTIAL_REASONS.contains(&reason)
        {
            return Err("invalid_partial_reason");
        }
        if self.partial_reason.is_some() && self.partial != Some(true) {
            return Err("partial_reason_requires_partial");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow_origin::*;
    use std::collections::BTreeSet;

    fn record() -> InternalFlowRecord {
        InternalFlowRecord {
            record_schema: RECORD_SCHEMA_INTERNAL_V1.to_string(),
            source: "host_ebpf".to_string(),
            coverage: "host_partial".to_string(),
            capture: "tc_egress".to_string(),
            collector_instance_id: "agent-host-d97e23da6111".to_string(),
            host_id: "host-d97e23da6111".to_string(),
            host_name: Some("vm-web-01".to_string()),
            kernel: "5.15.0-91-generic".to_string(),
            ifname: "eth0".to_string(),
            ifindex: 2,
            if_mac: Some("52:54:00:aa:bb:cc".to_string()),
            local_addrs: vec!["10.118.0.14".to_string()],
            rule_id: "internal-watch-default".to_string(),
            traffic_role: TRAFFIC_ROLE_ENDPOINT.to_string(),
            instigated_by: INSTIGATED_BY_LOCAL.to_string(),
            initiated_direction: INITIATED_DIRECTION_OUT.to_string(),
            tcp_flags: Some(TCP_FLAGS_SYN.to_string()),
            direction: "out".to_string(),
            protocol: "6".to_string(),
            srcaddr: "10.118.0.14".to_string(),
            dstaddr: "10.118.0.20".to_string(),
            srcport: "50123".to_string(),
            dstport: "22".to_string(),
            icmp_type: None,
            icmp_code: None,
            port_unavailable: None,
            first_seen: 1_789_469_760,
            last_seen: 1_789_469_820,
            packets: 13,
            bytes: 1460,
            wire_bytes: None,
            wire_bytes_source: "unavailable".to_string(),
            skb_count: Some(4),
            gso_skb_count: Some(1),
            truncated: false,
            dropped: 0,
            partial: None,
            partial_reason: None,
        }
    }

    #[test]
    fn the_wire_field_set_is_exactly_the_documented_one() {
        let value = serde_json::to_value(record()).expect("serialize");
        let keys: BTreeSet<&str> = value
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        let expected: BTreeSet<&str> = [
            "record_schema",
            "source",
            "coverage",
            "capture",
            "collector_instance_id",
            "host_id",
            "host_name",
            "kernel",
            "ifname",
            "ifindex",
            "if_mac",
            "local_addrs",
            "rule_id",
            "traffic_role",
            "instigated_by",
            "initiated_direction",
            "tcp_flags",
            "direction",
            "protocol",
            "srcaddr",
            "dstaddr",
            "srcport",
            "dstport",
            "first_seen",
            "last_seen",
            "packets",
            "bytes",
            "wire_bytes_source",
            "skb_count",
            "gso_skb_count",
            "truncated",
            "dropped",
        ]
        .into_iter()
        .collect();
        assert_eq!(keys, expected);
    }

    #[test]
    fn optional_fields_are_omitted_instead_of_null() {
        let text = serde_json::to_string(&record()).expect("serialize");
        for absent in [
            "icmp_type",
            "icmp_code",
            "port_unavailable",
            "wire_bytes",
            "partial",
            "partial_reason",
        ] {
            assert!(
                !text.contains(&format!("\"{absent}\"")),
                "`{absent}` 不该出现（省略而不是 null）：{text}"
            );
        }
        assert!(!text.contains("null"), "{text}");
    }

    #[test]
    fn a_record_roundtrips_and_validates() {
        let record = record();
        record.validate().expect("valid");
        let text = serde_json::to_string(&record).expect("serialize");
        let back: InternalFlowRecord = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(back, record);
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let mut value = serde_json::to_value(record()).expect("json");
        value
            .as_object_mut()
            .expect("object")
            .insert("peer_id".to_string(), "peer-1".into());
        let err = serde_json::from_value::<InternalFlowRecord>(value).expect_err("must reject");
        assert!(err.to_string().contains("peer_id"), "{err}");
    }

    /// 转发/未知流量不能声称本机发起或对端连本机。
    #[test]
    fn forwarded_and_unknown_roles_must_keep_instigator_unknown() {
        for role in [TRAFFIC_ROLE_FORWARDED, TRAFFIC_ROLE_UNKNOWN] {
            let mut bad = record();
            bad.traffic_role = role.to_string();
            bad.instigated_by = INSTIGATED_BY_LOCAL.to_string();
            assert_eq!(bad.validate(), Err("instigated_by_requires_endpoint_role"));
        }

        let mut forwarded = record();
        forwarded.traffic_role = TRAFFIC_ROLE_FORWARDED.to_string();
        forwarded.instigated_by = INSTIGATED_BY_UNKNOWN.to_string();
        forwarded.initiated_direction = INITIATED_DIRECTION_OUT.to_string();
        forwarded
            .validate()
            .expect("forwarded is valid with unknown instigator");
    }

    #[test]
    fn session_partial_reason_must_be_in_the_closed_set() {
        let mut record = record();
        record.partial = Some(true);
        record.partial_reason = Some(PARTIAL_REASON_SESSION_STARTED_MID_CONNECTION.to_string());
        record.validate().expect("valid partial");

        record.partial_reason = Some("made_up".to_string());
        assert_eq!(record.validate(), Err("invalid_partial_reason"));

        record.partial_reason = Some(PARTIAL_REASON_EXPIRED.to_string());
        record.partial = None;
        assert_eq!(record.validate(), Err("partial_reason_requires_partial"));
    }
}
