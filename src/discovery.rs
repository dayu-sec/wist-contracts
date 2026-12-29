//! Discovery runtime contract types shared by edge modules.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::SCHEMA_VERSION_V1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Observed", module = "Observed.Snapshot")]
#[serde(deny_unknown_fields)]
pub struct DiscoverySnapshot {
    pub schema_version: String,
    pub snapshot_id: String,
    pub revision: i64,
    pub generated_at: String,
    #[serde(default)]
    pub origins: Vec<DiscoveryOrigin>,
    #[serde(default)]
    pub resources: Vec<DiscoveredResource>,
    #[serde(default)]
    pub targets: Vec<DiscoveredTarget>,
    /// 值得治理的软件（agent 侧筛出来的子集，**不是**全量包清单）。
    ///
    /// 为什么带 `default`：旧 agentd 不带这个字段时，新读者要能按“没采”处理；
    /// 反过来，旧读者读新 agentd 的帧会因 `deny_unknown_fields` 失败 —— 所以
    /// 消费端（atlas 适配器）本来就用容错结构体，不按这个类型反序列化线上帧。
    #[serde(default)]
    pub governed_software: Vec<GovernedSoftware>,
}

impl DiscoverySnapshot {
    pub fn new(snapshot_id: String, revision: i64, generated_at: String) -> Self {
        Self {
            schema_version: SCHEMA_VERSION_V1.to_string(),
            snapshot_id,
            revision,
            generated_at,
            origins: Vec::new(),
            resources: Vec::new(),
            targets: Vec::new(),
            governed_software: Vec::new(),
        }
    }
}

/// 一个**部署位**上的软件（不是一份文件、也不是一个进程）。
///
/// 锚点是稳定键（systemd unit / 容器 / `.app` bundle / argv0），版本是**声称值**
/// （来自包管理器或 bundle 元数据），不是执行探测出来的。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Observed", module = "Observed.Snapshot")]
#[serde(deny_unknown_fields)]
pub struct GovernedSoftware {
    /// `systemd_unit` / `container` / `app_bundle` / `argv0` / `install_root` / `socket`。
    pub anchor_kind: String,
    pub anchor_value: String,
    /// 主可执行文件（取不到时空串）。
    #[serde(default)]
    pub executable: String,
    /// 只收稳定端口；`bind_ip` 用来区分“对外”与“仅本机”。
    #[serde(default)]
    pub listeners: Vec<SoftwareListener>,
    /// 包名（如 `postgresql-16`）；取不到时空串。
    #[serde(default)]
    pub package_name: String,
    /// 规范产品 id（跨平台归一用的键，如 `postgresql`）；取不到时空串。
    ///
    /// 与 `package_name` 不合并：包名带发行版/版本段，补丁与 advisory 按包发；
    /// 产品 id 只服务「同一个软件在不同平台/发行版下归一成一条」，由边缘的软件身份
    /// 解析器给出（`discovery::software_identity`）。旧生产者不带这个字段时是空串。
    #[serde(default)]
    pub product_id: String,
    /// 声称版本（原样）；取不到时空串。
    #[serde(default)]
    pub version: String,
    /// `path_package` / `probe` / `image_tag` / `unknown`。
    #[serde(default)]
    pub source: String,
    /// `exposed_service` / `business_runtime` / `middleware` / `runtime` / `agent`。
    #[serde(default)]
    pub roles: Vec<String>,
    /// `listener` / `governance_class`。
    #[serde(default)]
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Observed", module = "Observed.Snapshot")]
#[serde(deny_unknown_fields)]
pub struct SoftwareListener {
    pub protocol: String,
    pub bind_ip: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Observed", module = "Observed.Snapshot")]
#[serde(deny_unknown_fields)]
pub struct DiscoveryOrigin {
    pub origin_id: String,
    pub probe: String,
    pub source: String,
    pub observed_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Observed", module = "Observed.Snapshot")]
#[serde(deny_unknown_fields)]
pub struct DiscoveryCacheMeta {
    pub schema_version: String,
    pub snapshot_id: String,
    pub revision: i64,
    pub generated_at: String,
    #[serde(default)]
    pub origins: Vec<DiscoveryOrigin>,
    pub last_success_at: Option<String>,
    pub last_error: Option<String>,
}

impl DiscoveryCacheMeta {
    pub fn new(
        snapshot_id: String,
        revision: i64,
        generated_at: String,
        origins: Vec<DiscoveryOrigin>,
        last_success_at: Option<String>,
        last_error: Option<String>,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION_V1.to_string(),
            snapshot_id,
            revision,
            generated_at,
            origins,
            last_success_at,
            last_error,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Observed", module = "Observed.Snapshot")]
#[serde(deny_unknown_fields)]
pub struct DiscoveredResource {
    pub resource_id: String,
    pub kind: String,
    pub origin_idx: usize,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    /// When this resource was first discovered (RFC3339 UTC).
    #[serde(default)]
    pub discovered_at: String,
    /// When this resource was last confirmed present (RFC3339 UTC).
    #[serde(default)]
    pub last_seen_at: String,
    /// Health status from the discovery runtime's perspective.
    #[serde(default = "default_health")]
    pub health: String,
    /// Name of the probe that discovered this resource, e.g. "local_runtime".
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Observed", module = "Observed.Snapshot")]
#[serde(deny_unknown_fields)]
pub struct DiscoveredTarget {
    pub target_id: String,
    pub kind: String,
    pub origin_idx: usize,
    pub resource_ref: String,
    #[serde(default)]
    pub execution_hints: BTreeMap<String, String>,
    /// Target state from the discovery runtime's perspective.
    #[serde(default = "default_target_state")]
    pub state: String,
}

fn default_health() -> String {
    "unknown".to_string()
}

fn default_target_state() -> String {
    "active".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Observed", module = "Observed.Snapshot")]
#[serde(deny_unknown_fields)]
pub struct CollectionCandidate {
    pub candidate_id: String,
    pub target_ref: String,
    pub collection_kind: String,
    pub resource_ref: String,
    #[serde(default)]
    pub execution_hints: Vec<StringKeyValue>,
    pub generated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Observed", module = "Observed.Snapshot")]
#[serde(deny_unknown_fields)]
pub struct StringKeyValue {
    pub key: String,
    pub value: String,
}

impl StringKeyValue {
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_resource_without_the_optional_fields_decodes_with_stable_defaults() {
        let json = r#"{"resource_id":"r","kind":"host","origin_idx":0}"#;
        let resource: DiscoveredResource = serde_json::from_str(json).expect("decode");
        assert_eq!(resource.health, "unknown");
        assert_eq!(resource.discovered_at, "");
        assert_eq!(resource.last_seen_at, "");
        assert_eq!(resource.source, "");
        assert!(resource.attributes.is_empty());
    }

    #[test]
    fn a_target_defaults_to_active_and_keeps_its_hints() {
        let json = r#"{"target_id":"t","kind":"endpoint","origin_idx":1,
                       "resource_ref":"r","execution_hints":{"addr":"1.2.3.4"}}"#;
        let target: DiscoveredTarget = serde_json::from_str(json).expect("decode");
        assert_eq!(target.state, "active");
        assert_eq!(
            target.execution_hints.get("addr").map(String::as_str),
            Some("1.2.3.4")
        );
    }

    #[test]
    fn resource_and_target_reject_unknown_fields() {
        assert!(
            serde_json::from_str::<DiscoveredResource>(
                r#"{"resource_id":"r","kind":"host","origin_idx":0,"nope":1}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<DiscoveredTarget>(
                r#"{"target_id":"t","kind":"endpoint","origin_idx":1,"resource_ref":"r","nope":1}"#
            )
            .is_err()
        );
    }

    #[test]
    fn snapshot_round_trips_with_nested_items() {
        let mut snapshot =
            DiscoverySnapshot::new("snap-1".to_string(), 3, "2026-09-27T00:00:00Z".to_string());
        snapshot.origins.push(DiscoveryOrigin {
            origin_id: "origin-1".to_string(),
            probe: "host".to_string(),
            source: "local_runtime".to_string(),
            observed_at: "2026-09-27T00:00:00Z".to_string(),
        });
        snapshot.resources.push(DiscoveredResource {
            resource_id: "host:1".to_string(),
            kind: "host".to_string(),
            origin_idx: 0,
            attributes: BTreeMap::from([("host.id".to_string(), "host-01".to_string())]),
            discovered_at: "2026-09-27T00:00:00Z".to_string(),
            last_seen_at: "2026-09-27T00:00:05Z".to_string(),
            health: "healthy".to_string(),
            source: "local_runtime".to_string(),
        });
        snapshot.targets.push(DiscoveredTarget {
            target_id: "host:1:listen".to_string(),
            kind: "endpoint".to_string(),
            origin_idx: 0,
            resource_ref: "host:1".to_string(),
            execution_hints: BTreeMap::new(),
            state: "active".to_string(),
        });

        let json = serde_json::to_string(&snapshot).expect("encode");
        let back: DiscoverySnapshot = serde_json::from_str(&json).expect("decode");
        assert_eq!(back, snapshot);
    }

    #[test]
    fn string_key_value_new_accepts_owned_or_borrowed() {
        let kv = StringKeyValue::new("k", String::from("v"));
        assert_eq!(kv.key, "k");
        assert_eq!(kv.value, "v");
    }

    #[test]
    fn governed_software_round_trips_with_its_listeners() {
        let mut snapshot =
            DiscoverySnapshot::new("snap-2".to_string(), 1, "2026-11-29T00:00:00Z".to_string());
        snapshot.governed_software.push(GovernedSoftware {
            anchor_kind: "systemd_unit".to_string(),
            anchor_value: "postgresql@16.service".to_string(),
            executable: "/usr/lib/postgresql/16/bin/postgres".to_string(),
            listeners: vec![SoftwareListener {
                protocol: "tcp".to_string(),
                bind_ip: "0.0.0.0".to_string(),
                port: 5432,
            }],
            package_name: "postgresql-16".to_string(),
            product_id: "postgresql".to_string(),
            version: "16.4-1".to_string(),
            source: "path_package".to_string(),
            roles: vec!["middleware".to_string()],
            reasons: vec!["listener".to_string()],
        });

        let json = serde_json::to_string(&snapshot).expect("encode");
        let back: DiscoverySnapshot = serde_json::from_str(&json).expect("decode");
        assert_eq!(back, snapshot);
    }

    #[test]
    fn an_empty_governed_software_list_is_still_serialized() {
        // 这是 atlas 清扫的依据：键在且为空 = 「这台机确实没有值得管的软件」。
        // 如果哪天给它加上 `skip_serializing_if = "Vec::is_empty"`，空数组会变成
        // 「没采」，清扫永远不会触发 —— 这种静默退化必须由测试拦住。
        let snapshot =
            DiscoverySnapshot::new("snap-3".to_string(), 1, "2026-11-29T00:00:00Z".to_string());
        let value = serde_json::to_value(&snapshot).expect("encode");
        assert_eq!(value.get("governed_software"), Some(&serde_json::json!([])));
    }

    #[test]
    fn a_snapshot_from_an_old_agentd_decodes_with_no_governed_software() {
        // 旧 agentd 不发这个键，新读者要能按「没采」处理（而非“真的没有”）。
        let json = r#"{"schema_version":"v1","snapshot_id":"snap-legacy",
                       "revision":1,"generated_at":"2026-11-01T00:00:00Z"}"#;
        let snapshot: DiscoverySnapshot = serde_json::from_str(json).expect("decode");
        assert!(snapshot.governed_software.is_empty());
    }
}
