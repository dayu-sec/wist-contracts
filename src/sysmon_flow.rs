//! Sysmon 网络连接事件 → 网络流记录（`wist.sysmon_flow/v1`）。
//!
//! 设计：`wist-agentd/docs/design/windows-sysmon-flow-design.md`。
//!
//! 与 `wist.host_flow/v2` / `wist.internal_flow/v1` 的区别：那些是 eBPF 的**窗口聚合**记录
//! （有 `ifname`/`ifindex`/`packets`/`bytes`）；Sysmon Event ID 3 只给**一次连接事件**
//! （没有网卡、没有流量字节）。所以这里单开一个 schema，一条记录 = 一次连接事件，
//! **不写 `packets`/`bytes`** —— 不能把「不知道」写成 0。
//!
//! `deny_unknown_fields` 是故意的（与其它 flow 记录一致）：多一个键要么是拼错，
//! 要么是没升 `record_schema` 就加了字段，消费端应当当场炸掉。

use serde::{Deserialize, Serialize};

/// 记录 schema（版本闸门）。
pub const RECORD_SCHEMA_V1: &str = "wist.sysmon_flow/v1";
/// 记录来源：Sysmon 事件（不是 eBPF）。
pub const SOURCE_SYSMON: &str = "sysmon";
/// Sysmon 记录网络连接事件的通道。
pub const CHANNEL_SYSMON_OPERATIONAL: &str = "Microsoft-Windows-Sysmon/Operational";
/// Sysmon 网络连接事件（Network connection detected）。
pub const EVENT_ID_NETWORK_CONNECTION: u32 = 3;
/// 协议：现有 flow 记录用 IANA 数字字符串口径。
pub const PROTOCOL_TCP: &str = "6";
pub const PROTOCOL_UDP: &str = "17";
pub const PROTOCOLS: &[&str] = &[PROTOCOL_TCP, PROTOCOL_UDP];

/// 一条 Sysmon 网络连接事件记录。
///
/// 字段语义：
/// - `traffic_role` 恒为 `endpoint`（ID 3 是主机上的连接端点）；
/// - `instigated_by`：`local`（本机发起）/ `remote`（对端发起）；
/// - `initiated_direction` / `direction`：`out` / `in`（两者同值）；
/// - `local_*` / `remote_*`：按发起方向定哪一端是本机；
/// - `protocol`：`6` TCP / `17` UDP；
/// - `event_time`：Sysmon `UtcTime` 转 RFC3339 UTC；`event_record_id` 是通道 `EventRecordID`
///   （游标/去重键）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SysmonFlowRecord {
    pub record_schema: String,
    pub source: String,
    /// agent 本地稳定的采集实例标识（重启不变）：幂等键的第一段。
    pub collector_instance_id: String,
    pub host_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    pub channel: String,
    pub event_id: u32,
    pub event_record_id: u64,
    /// RFC3339 UTC（来自 Sysmon `UtcTime`）。
    pub event_time: String,
    pub traffic_role: String,
    pub instigated_by: String,
    pub initiated_direction: String,
    pub direction: String,
    pub protocol: String,
    pub local_addr: String,
    pub local_port: String,
    pub remote_addr: String,
    pub remote_port: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

/// 端口字段：非负十进制整数且在 u16 内。
fn port_is_valid(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && text.parse::<u16>().is_ok()
}

impl SysmonFlowRecord {
    /// 闭集与自洽性检查。
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.record_schema != RECORD_SCHEMA_V1 {
            return Err("unsupported_record_schema");
        }
        if self.source != SOURCE_SYSMON {
            return Err("unsupported_record_source");
        }
        if self.channel != CHANNEL_SYSMON_OPERATIONAL {
            return Err("unsupported_channel");
        }
        if self.event_id != EVENT_ID_NETWORK_CONNECTION {
            return Err("unsupported_event_id");
        }
        if self.event_time.trim().is_empty() {
            return Err("missing_event_time");
        }
        use crate::flow_origin as origin;
        if self.traffic_role != origin::TRAFFIC_ROLE_ENDPOINT {
            return Err("invalid_traffic_role");
        }
        if !origin::INSTIGATED_BYS.contains(&self.instigated_by.as_str())
            || self.instigated_by == origin::INSTIGATED_BY_UNKNOWN
        {
            return Err("invalid_instigated_by");
        }
        if self.initiated_direction != origin::INITIATED_DIRECTION_IN
            && self.initiated_direction != origin::INITIATED_DIRECTION_OUT
        {
            return Err("invalid_initiated_direction");
        }
        // 发起方向必须与 instigated_by 自洽：local→out、remote→in。
        let expected = if self.instigated_by == origin::INSTIGATED_BY_LOCAL {
            origin::INITIATED_DIRECTION_OUT
        } else {
            origin::INITIATED_DIRECTION_IN
        };
        if self.initiated_direction != expected {
            return Err("instigated_by_direction_mismatch");
        }
        if self.direction != self.initiated_direction {
            return Err("direction_mismatch");
        }
        if !PROTOCOLS.contains(&self.protocol.as_str()) {
            return Err("invalid_protocol");
        }
        if self.local_addr.trim().is_empty() || self.remote_addr.trim().is_empty() {
            return Err("missing_address");
        }
        if !port_is_valid(&self.local_port) || !port_is_valid(&self.remote_port) {
            return Err("invalid_port");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record() -> SysmonFlowRecord {
        SysmonFlowRecord {
            record_schema: RECORD_SCHEMA_V1.to_string(),
            source: SOURCE_SYSMON.to_string(),
            collector_instance_id: "agent-host-d97e23da6111".to_string(),
            host_id: "host-d97e23da6111".to_string(),
            host_name: Some("WIN-OFFICE-01".to_string()),
            channel: CHANNEL_SYSMON_OPERATIONAL.to_string(),
            event_id: EVENT_ID_NETWORK_CONNECTION,
            event_record_id: 1_234_567,
            event_time: "2026-12-20T07:00:00Z".to_string(),
            traffic_role: "endpoint".to_string(),
            instigated_by: "local".to_string(),
            initiated_direction: "out".to_string(),
            direction: "out".to_string(),
            protocol: PROTOCOL_TCP.to_string(),
            local_addr: "10.0.0.5".to_string(),
            local_port: "50123".to_string(),
            remote_addr: "93.184.216.34".to_string(),
            remote_port: "443".to_string(),
            local_hostname: None,
            remote_hostname: Some("example.com".to_string()),
            image: Some(r"C:\Windows\System32\curl.exe".to_string()),
            process_guid: Some("{11111111-2222-3333-4444-555555555555}".to_string()),
            process_id: Some(4242),
            user: Some(r"HOST\alice".to_string()),
        }
    }

    #[test]
    fn a_well_formed_record_validates_and_round_trips() {
        let record = sample_record();
        assert_eq!(record.validate(), Ok(()));
        let json = serde_json::to_string(&record).expect("serialize");
        let parsed: SysmonFlowRecord = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, record);
    }

    #[test]
    fn schema_and_source_are_gated() {
        let mut record = sample_record();
        record.record_schema = "wist.host_flow/v2".to_string();
        assert_eq!(record.validate(), Err("unsupported_record_schema"));
        let mut record = self::sample_record();
        record.source = "host_ebpf".to_string();
        assert_eq!(record.validate(), Err("unsupported_record_source"));
    }

    #[test]
    fn event_id_and_channel_are_gated() {
        let mut record = sample_record();
        record.event_id = 22;
        assert_eq!(record.validate(), Err("unsupported_event_id"));
        let mut record = self::sample_record();
        record.channel = "Security".to_string();
        assert_eq!(record.validate(), Err("unsupported_channel"));
        let mut record = self::sample_record();
        record.event_time = " ".to_string();
        assert_eq!(record.validate(), Err("missing_event_time"));
    }

    #[test]
    fn protocol_is_a_closed_set() {
        let mut record = sample_record();
        record.protocol = "icmp".to_string();
        assert_eq!(record.validate(), Err("invalid_protocol"));
        record.protocol = PROTOCOL_UDP.to_string();
        assert_eq!(record.validate(), Ok(()));
    }

    #[test]
    fn instigated_by_and_direction_must_agree() {
        let mut record = sample_record();
        record.instigated_by = "remote".to_string();
        assert_eq!(record.validate(), Err("instigated_by_direction_mismatch"));
        let mut record = self::sample_record();
        record.instigated_by = "unknown".to_string();
        assert_eq!(record.validate(), Err("invalid_instigated_by"));
        let mut record = sample_record();
        record.direction = "in".to_string();
        assert_eq!(record.validate(), Err("direction_mismatch"));
    }

    #[test]
    fn addresses_and_ports_are_checked() {
        let mut record = sample_record();
        record.local_addr = String::new();
        assert_eq!(record.validate(), Err("missing_address"));
        let mut record = self::sample_record();
        record.remote_port = "70000".to_string();
        assert_eq!(record.validate(), Err("invalid_port"));
        let mut record = self::sample_record();
        record.local_port = "https".to_string();
        assert_eq!(record.validate(), Err("invalid_port"));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let json = serde_json::to_value(sample_record()).expect("value");
        let mut object = json.as_object().expect("object").clone();
        object.insert("bytes".to_string(), serde_json::json!(100));
        let text = serde_json::Value::Object(object).to_string();
        assert!(serde_json::from_str::<SysmonFlowRecord>(&text).is_err());
    }

    #[test]
    fn optional_hostnames_and_image_can_be_omitted() {
        let mut record = sample_record();
        record.local_hostname = None;
        record.remote_hostname = None;
        record.image = None;
        record.process_guid = None;
        record.process_id = None;
        record.user = None;
        assert_eq!(record.validate(), Ok(()));
        let json = serde_json::to_string(&record).expect("serialize");
        for key in [
            "local_hostname",
            "remote_hostname",
            "image",
            "process_guid",
            "process_id",
            "user",
        ] {
            assert!(
                !json.contains(&format!("\"{key}\"")),
                "{key} should be omitted: {json}"
            );
        }
    }
}
