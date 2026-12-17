//! 网卡全流量记录（` FLOW: ` 帧的正文）：`wist.nic_flow/v1`。
//!
//! 与 [`crate::host_flow`] 的差别只有**口径与版本闸门**，没有字段差异：
//!
//! | | `wist.host_flow/v1` | `wist.nic_flow/v1` |
//! |---|---|---|
//! | 观测对象 | 本机自选的**对外**网卡（`auto`） | 平台指定的网卡（`iface:<name>`） |
//! | 范围过滤 | 只留「一端是公网」，东西向在聚合前丢弃 | **不做地址过滤** |
//! | 指标 | `host.net.internet_*` | `host.net.interface_*` |
//! | `coverage` | `host_partial` | `host_partial`（同一观测局限） |
//!
//! 「全流量」指的是**不做地址范围过滤**，不是「一包不丢」：多播 / 链路本地 /
//! ICMPv6 ND 仍然丢弃，只是在 `dropped` 里可见 —— 这条口径写进设计文档，
//! 否则拿 `tcpdump` 逐包对账一定对不上。
//!
//! # 为什么复用同一个结构体
//!
//! [`NicFlowRecord`] 就是 [`crate::host_flow::HostFlowRecord`] 的别名，不是第二份定义：
//!
//! - 形状已经在 `host_flow` 定义过一份，再抄一份就是两个真源（采集层也按
//!   「形状只定义一次」的纪律不重建结构体）；
//! - 两个 schema 今天**确实**是同一套键；版本闸门是 `record_schema` 的**取值**，不是类型；
//! - 真要分叉（例如全流量面先加 `tcp_flags`）时，第一步是在本模块 fork 出独立 struct，
//!   那时才需要一条「两份键集差异符合预期」的漂移守卫 —— 不为想象中的差异预先复制。
//!
//! # 分流
//!
//! 下游区分两个面的**唯一**判据是 `record_schema`：
//!
//! - 不看 `ifname`（那是主机本地事实，重新下发就会变）；
//! - 不看信封（` FLOW: ` 标记按载荷形态命名，两个面共用）；
//! - 不看 `source`（它表达的是「主机侧 eBPF，不是云 VPC 流日志」，两个面相同）。
//!
//! 同一张网卡可能同时被两个面观测（平台显式指定 + `HostFlow:auto` 选中同一张卡）：
//! 采集是共享的，记录是两份，`bytes`/`packets` 必须逐字段相同。**下游不得相加。**

/// 网卡全流量记录（与 `HostFlowRecord` 同形状，见模块文档）。
pub use crate::host_flow::HostFlowRecord as NicFlowRecord;
pub use crate::host_flow::HostFlowV2Record as NicFlowV2Record;

/// v1 记录版本。与 [`crate::host_flow::RECORD_SCHEMA_V1`] 是**两个**闸门。
pub const RECORD_SCHEMA_NIC_V1: &str = "wist.nic_flow/v1";

/// v2 记录版本。与 [`crate::host_flow::RECORD_SCHEMA_V2`] 是**两个**闸门。
pub const RECORD_SCHEMA_NIC_V2: &str = "wist.nic_flow/v2";

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// 只带必填键的线上正文（可选键为空即不出现）。
    fn wire_json(schema: &str) -> String {
        format!(
            r#"{{"record_schema":"{schema}","source":"host_ebpf","coverage":"host_partial",
"capture":"tc_ingress","collector_instance_id":"agent-host-d97e23da6111",
"host_id":"host-d97e23da6111","kernel":"5.15.0-91-generic","ifname":"wt0","ifindex":7,
"local_addrs":["100.92.7.4"],"direction":"in","protocol":"6","srcaddr":"100.92.7.9",
"srcport":"50123","dstaddr":"10.118.0.14","dstport":"443","start":1789469760,
"end":1789469820,"window_seconds":60,"packets":13,"bytes":1460,
"wire_bytes_source":"unavailable","truncated":false,"dropped":0}}"#
        )
    }

    #[test]
    fn the_nic_schema_is_its_own_gate() {
        assert_ne!(RECORD_SCHEMA_NIC_V1, crate::host_flow::RECORD_SCHEMA_V1);
        assert_ne!(RECORD_SCHEMA_NIC_V2, crate::host_flow::RECORD_SCHEMA_V2);
        assert_ne!(RECORD_SCHEMA_NIC_V2, RECORD_SCHEMA_NIC_V1);
        assert!(RECORD_SCHEMA_NIC_V1.starts_with("wist."));
        assert!(RECORD_SCHEMA_NIC_V2.starts_with("wist."));
    }

    /// v2 网卡全流量与 v2 主机流共用同一形状，只换 `record_schema` 闸门。
    #[test]
    fn the_nic_v2_schema_parses_with_the_shared_v2_shape() {
        let mut value: serde_json::Value =
            serde_json::to_value(crate::host_flow::HostFlowV2Record::from_v1(
                serde_json::from_str::<NicFlowRecord>(&wire_json(
                    crate::host_flow::RECORD_SCHEMA_V1,
                ))
                .expect("v1 wire"),
                crate::flow_origin::TRAFFIC_ROLE_ENDPOINT,
                crate::flow_origin::INSTIGATED_BY_LOCAL,
                crate::flow_origin::INITIATED_DIRECTION_OUT,
                None,
            ))
            .expect("v2 json");
        value.as_object_mut().expect("object").insert(
            "record_schema".to_string(),
            serde_json::Value::String(RECORD_SCHEMA_NIC_V2.to_string()),
        );
        let record: NicFlowV2Record = serde_json::from_value(value).expect("nic v2 parse");
        assert_eq!(record.record_schema, RECORD_SCHEMA_NIC_V2);
        assert_eq!(record.validate(), Ok(()));
    }

    /// 闸门是**取值**不是类型：同一份正文换个 `record_schema` 就能互解 ——
    /// 这正是「复用结构体但仍算两个契约」的证据。
    #[test]
    fn both_schemas_parse_with_the_shared_shape() {
        for schema in [RECORD_SCHEMA_NIC_V1, crate::host_flow::RECORD_SCHEMA_V1] {
            let record: NicFlowRecord =
                serde_json::from_str(&wire_json(schema)).expect("deserialize");
            assert_eq!(record.record_schema, schema);
            assert_eq!(record.ifname, "wt0");
            let text = serde_json::to_string(&record).expect("serialize");
            let back: NicFlowRecord = serde_json::from_str(&text).expect("roundtrip");
            assert_eq!(back, record);
        }
    }

    /// 未升版本就加字段仍然当场炸：`deny_unknown_fields` 两个面共用同一道闸门。
    #[test]
    fn unknown_keys_are_rejected_for_the_nic_schema_too() {
        let mut value: serde_json::Value =
            serde_json::from_str(&wire_json(RECORD_SCHEMA_NIC_V1)).expect("json");
        value
            .as_object_mut()
            .expect("object")
            .insert("peer_id".to_string(), "peer-1".into());
        let err = serde_json::from_value::<NicFlowRecord>(value).expect_err("must reject");
        assert!(err.to_string().contains("peer_id"), "{err}");
    }

    /// 两个面的线上键集今天必须一模一样 —— 这是「复用结构体」这个决定的守卫。
    #[test]
    fn the_wire_key_set_matches_host_flow_exactly() {
        let keys = |schema: &str| -> BTreeSet<String> {
            serde_json::from_str::<serde_json::Value>(&wire_json(schema))
                .expect("json")
                .as_object()
                .expect("object")
                .keys()
                .cloned()
                .collect()
        };
        assert_eq!(
            keys(RECORD_SCHEMA_NIC_V1),
            keys(crate::host_flow::RECORD_SCHEMA_V1)
        );
    }

    /// 记录里不得出现 peer / 租户 / 端点分类：那些是平台按 `host_id` + `ifname` join 的。
    #[test]
    fn peer_and_tenant_fields_never_appear() {
        let value: serde_json::Value =
            serde_json::from_str(&wire_json(RECORD_SCHEMA_NIC_V1)).expect("json");
        let keys: BTreeSet<&str> = value
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        for forbidden in [
            "peer_id",
            "peer",
            "tenant_id",
            "tenant",
            "endpoint_class",
            "endpoint_kind",
            "is_overlay",
        ] {
            assert!(!keys.contains(forbidden), "记录里不该有 {forbidden}");
        }
    }
}
