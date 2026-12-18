//! 迁出通道的**权威词表与参数校验**（agentd / 网关 / 中心 / gwlinkd 共用）。
//!
//! 一条通道贯穿四处：中心的调用方 kind → gwlinkd 的 wire kind → 网关 gateway-plane
//! 端点路径段 → agentd 的 command kind。四端各写一份字符串/字段白名单迟早漂移；
//! 这里集中登记，各端只做查表与传输。
//!
//! 当前通道：
//! - 自检：`gateway.agent-self-check` → `self-check-agent` → `/self-check` → `diagnose`
//! - 限时观测：`gateway.agent-watch-flow` → `watch-flow-agent` → `/watch-flows` → `watch_flow`
//! - 事实抽取：`gateway.agent-fact-extract` → `fact-extract-agent` → `/facts/extract` → `extract_fact`

use serde_json::{Map, Value};

use crate::watch_flow_rule::{WatchFlowTarget, parse_watch_flow_target};

/// 迁出通道命令需要 gwlinkd ≥ 0.28.0：它才知道这些 wire kind。
pub const AGENT_CHANNELS_MIN_GWLINKD: &str = "0.28.0";

// ── 通道标识 ─────────────────────────────────────────────────────────────

pub const SELF_CHECK_CHANNEL: &str = "self-check";
pub const SELF_CHECK_COMMAND_KIND: &str = "diagnose";
pub const SELF_CHECK_CENTER_KIND: &str = "gateway.agent-self-check";
pub const SELF_CHECK_WIRE_KIND: &str = "self-check-agent";
pub const SELF_CHECK_SEGMENT: &str = "self-check";

pub const WATCH_FLOW_CHANNEL: &str = "watch-flow";
pub const WATCH_FLOW_COMMAND_KIND: &str = "watch_flow";
pub const WATCH_FLOW_CENTER_KIND: &str = "gateway.agent-watch-flow";
pub const WATCH_FLOW_WIRE_KIND: &str = "watch-flow-agent";
pub const WATCH_FLOW_SEGMENT: &str = "watch-flows";

pub const FACT_EXTRACT_CHANNEL: &str = "fact-extract";
pub const FACT_EXTRACT_COMMAND_KIND: &str = "extract_fact";
pub const FACT_EXTRACT_CENTER_KIND: &str = "gateway.agent-fact-extract";
pub const FACT_EXTRACT_WIRE_KIND: &str = "fact-extract-agent";
pub const FACT_EXTRACT_SEGMENT: &str = "facts/extract";

/// 迁出通道枚举：`normalize_center_agent_payload` 按它穷尽匹配，
/// 新增通道时漏写校验分支会直接编不过。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgentChannel {
    SelfCheck,
    WatchFlow,
    FactExtract,
}

impl AgentChannel {
    pub const fn id(self) -> &'static str {
        match self {
            Self::SelfCheck => SELF_CHECK_CHANNEL,
            Self::WatchFlow => WATCH_FLOW_CHANNEL,
            Self::FactExtract => FACT_EXTRACT_CHANNEL,
        }
    }
}

/// 一个迁出通道的完整映射。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentChannelSpec {
    pub channel: AgentChannel,
    pub id: &'static str,
    pub command_kind: &'static str,
    pub center_kind: &'static str,
    pub wire_kind: &'static str,
    /// 网关 admin 与 gateway-plane 端点都用这个路径段（`…/agents/{id}/<segment>`）。
    pub segment: &'static str,
    /// 通道参数对象的允许字段（**不含** `agent_id`）。
    pub params_fields: &'static [&'static str],
}

pub const SELF_CHECK_PARAMS_FIELDS: &[&str] = &[];
pub const WATCH_FLOW_PARAMS_FIELDS: &[&str] = &["duration_seconds", "cidrs", "ports", "ifname"];
pub const FACT_EXTRACT_PARAMS_FIELDS: &[&str] = &["fact_kind", "max_entries"];

pub const AGENT_CHANNELS: &[AgentChannelSpec] = &[
    AgentChannelSpec {
        channel: AgentChannel::SelfCheck,
        id: SELF_CHECK_CHANNEL,
        command_kind: SELF_CHECK_COMMAND_KIND,
        center_kind: SELF_CHECK_CENTER_KIND,
        wire_kind: SELF_CHECK_WIRE_KIND,
        segment: SELF_CHECK_SEGMENT,
        params_fields: SELF_CHECK_PARAMS_FIELDS,
    },
    AgentChannelSpec {
        channel: AgentChannel::WatchFlow,
        id: WATCH_FLOW_CHANNEL,
        command_kind: WATCH_FLOW_COMMAND_KIND,
        center_kind: WATCH_FLOW_CENTER_KIND,
        wire_kind: WATCH_FLOW_WIRE_KIND,
        segment: WATCH_FLOW_SEGMENT,
        params_fields: WATCH_FLOW_PARAMS_FIELDS,
    },
    AgentChannelSpec {
        channel: AgentChannel::FactExtract,
        id: FACT_EXTRACT_CHANNEL,
        command_kind: FACT_EXTRACT_COMMAND_KIND,
        center_kind: FACT_EXTRACT_CENTER_KIND,
        wire_kind: FACT_EXTRACT_WIRE_KIND,
        segment: FACT_EXTRACT_SEGMENT,
        params_fields: FACT_EXTRACT_PARAMS_FIELDS,
    },
];

pub fn agent_channel_by_id(id: &str) -> Option<&'static AgentChannelSpec> {
    AGENT_CHANNELS.iter().find(|spec| spec.id == id)
}

pub fn agent_channel_by_center_kind(kind: &str) -> Option<&'static AgentChannelSpec> {
    AGENT_CHANNELS.iter().find(|spec| spec.center_kind == kind)
}

pub fn agent_channel_by_command_kind(kind: &str) -> Option<&'static AgentChannelSpec> {
    AGENT_CHANNELS.iter().find(|spec| spec.command_kind == kind)
}

pub fn agent_channel_by_wire_kind(wire_kind: &str) -> Option<&'static AgentChannelSpec> {
    AGENT_CHANNELS
        .iter()
        .find(|spec| spec.wire_kind == wire_kind)
}

// ── 自检通道参数 ─────────────────────────────────────────────────────────

/// 自检 v1 只接受空对象（保留未来 `profile` 等字段位）。
pub fn validate_self_check_params_value(value: &Value) -> Result<(), String> {
    match value {
        Value::Object(map) if map.is_empty() => Ok(()),
        Value::Object(map) => {
            let unsupported: Vec<&str> = map.keys().map(String::as_str).collect();
            Err(format!(
                "diagnose 当前只接受空对象参数（不支持：{}）",
                unsupported.join(", ")
            ))
        }
        _ => Err("diagnose params 必须是 JSON 对象".to_string()),
    }
}

/// 自检 `params` 文本解析：空串等价于 `{}`。
pub fn parse_self_check_params(params: &str) -> Result<(), String> {
    let params = params.trim();
    if params.is_empty() {
        return Ok(());
    }
    let value: Value = serde_json::from_str(params)
        .map_err(|err| format!("diagnose params 不是合法 JSON：{err}"))?;
    validate_self_check_params_value(&value)
}

// ── 限时观测通道参数 ─────────────────────────────────────────────────────

pub const WATCH_FLOW_DEFAULT_DURATION_SECONDS: u64 = 600;
pub const WATCH_FLOW_MAX_DURATION_SECONDS: u64 = 1800;
/// 未指定关注网段/端口时的策展默认（与知识库 `linux-watch-flow` 同口径）。
pub const WATCH_FLOW_DEFAULT_CIDRS: &[&str] =
    &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];
pub const WATCH_FLOW_DEFAULT_PORTS: &[u16] = &[22, 135, 445, 3306, 3389, 5432, 5985, 5986, 6379];

/// 一次限时观测的参数（已校验；空网段/端口 = 用默认值）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchFlowParams {
    pub duration_seconds: u64,
    pub cidrs: Vec<String>,
    pub ports: Vec<u16>,
    pub ifname: Option<String>,
}

impl Default for WatchFlowParams {
    fn default() -> Self {
        Self {
            duration_seconds: WATCH_FLOW_DEFAULT_DURATION_SECONDS,
            cidrs: Vec::new(),
            ports: Vec::new(),
            ifname: None,
        }
    }
}

impl WatchFlowParams {
    /// 从已解析的类型化字段构造并校验（网关请求结构转 contracts 类型的直通入口）。
    pub fn from_parts(
        duration_seconds: Option<u64>,
        cidrs: Option<Vec<String>>,
        ports: Option<Vec<u16>>,
        ifname: Option<String>,
    ) -> Result<Self, String> {
        let duration_seconds = duration_seconds.unwrap_or(WATCH_FLOW_DEFAULT_DURATION_SECONDS);
        if !(1..=WATCH_FLOW_MAX_DURATION_SECONDS).contains(&duration_seconds) {
            return Err(format!(
                "duration_seconds 必须在 1..={WATCH_FLOW_MAX_DURATION_SECONDS}（当前 {duration_seconds}）"
            ));
        }
        let mut normalized_cidrs = Vec::new();
        for cidr in cidrs.unwrap_or_default() {
            let cidr = cidr.trim();
            if cidr.is_empty() {
                return Err("cidrs 不能包含空项".to_string());
            }
            normalized_cidrs.push(cidr.to_string());
        }
        let ports = ports.unwrap_or_default();
        if ports.contains(&0) {
            return Err("ports 必须在 1..=65535".to_string());
        }
        let ifname = match ifname {
            None => None,
            Some(ifname) => {
                let ifname = ifname.trim();
                if ifname.is_empty() {
                    return Err("ifname 不能为空白".to_string());
                }
                Some(ifname.to_string())
            }
        };
        let params = Self {
            duration_seconds,
            cidrs: normalized_cidrs,
            ports,
            ifname,
        };
        // 复用规则契约校验 CIDR / 端口 / 网卡（错误文案稳定）。
        params.target("watch-flow")?;
        Ok(params)
    }

    pub fn from_value(value: &Value) -> Result<Self, String> {
        let Some(object) = value.as_object() else {
            return Err("watch_flow params 必须是 JSON 对象".to_string());
        };
        if let Some(extra) = object
            .keys()
            .find(|key| !WATCH_FLOW_PARAMS_FIELDS.contains(&key.as_str()))
        {
            return Err(format!("不支持的 watch_flow 参数 `{extra}`"));
        }
        let duration_seconds = match object.get("duration_seconds") {
            None | Some(Value::Null) => None,
            Some(value) => Some(
                value
                    .as_u64()
                    .ok_or_else(|| "duration_seconds 必须是非负整数".to_string())?,
            ),
        };
        let cidrs = match object.get("cidrs") {
            None | Some(Value::Null) => None,
            Some(value) => {
                let items = value
                    .as_array()
                    .ok_or_else(|| "cidrs 必须是字符串数组".to_string())?;
                let mut parsed = Vec::with_capacity(items.len());
                for item in items {
                    let Some(cidr) = item.as_str() else {
                        return Err("cidrs 必须是字符串数组".to_string());
                    };
                    parsed.push(cidr.to_string());
                }
                Some(parsed)
            }
        };
        let ports = match object.get("ports") {
            None | Some(Value::Null) => None,
            Some(value) => {
                let items = value
                    .as_array()
                    .ok_or_else(|| "ports 必须是整数数组".to_string())?;
                let mut parsed = Vec::with_capacity(items.len());
                for item in items {
                    let Some(port) = item.as_u64() else {
                        return Err("ports 必须是整数数组".to_string());
                    };
                    let port =
                        u16::try_from(port).map_err(|_| format!("端口 {port} 超出 1..=65535"))?;
                    parsed.push(port);
                }
                Some(parsed)
            }
        };
        let ifname = match object.get("ifname") {
            None | Some(Value::Null) => None,
            Some(value) => Some(
                value
                    .as_str()
                    .ok_or_else(|| "ifname 必须是字符串".to_string())?
                    .to_string(),
            ),
        };
        Self::from_parts(duration_seconds, cidrs, ports, ifname)
    }

    /// 解析 `params` 文本：空串等价于默认参数。
    pub fn from_json(params: &str) -> Result<Self, String> {
        let params = params.trim();
        if params.is_empty() {
            return Ok(Self::default());
        }
        let value: Value = serde_json::from_str(params)
            .map_err(|err| format!("watch_flow params 不是合法 JSON：{err}"))?;
        Self::from_value(&value)
    }

    /// 规范化 JSON 形态（缺省的可选字段不出现，`duration_seconds` 恒显式）。
    pub fn to_value(&self) -> Value {
        let mut object = Map::new();
        object.insert(
            "duration_seconds".to_string(),
            Value::from(self.duration_seconds),
        );
        if !self.cidrs.is_empty() {
            object.insert("cidrs".to_string(), serde_json::json!(self.cidrs));
        }
        if !self.ports.is_empty() {
            object.insert("ports".to_string(), serde_json::json!(self.ports));
        }
        if let Some(ifname) = &self.ifname {
            object.insert("ifname".to_string(), Value::String(ifname.clone()));
        }
        Value::Object(object)
    }

    pub fn to_json_string(&self) -> String {
        self.to_value().to_string()
    }

    /// 按参数构造 WatchFlow 规则（rule_id 由调用方给定；空网段/端口补默认）。
    pub fn target(&self, rule_id: &str) -> Result<WatchFlowTarget, String> {
        let mut parts = vec![format!("rule:{rule_id}")];
        let cidrs: Vec<&str> = if self.cidrs.is_empty() {
            WATCH_FLOW_DEFAULT_CIDRS.to_vec()
        } else {
            self.cidrs.iter().map(String::as_str).collect()
        };
        for cidr in cidrs {
            parts.push(format!("cidr:{cidr}"));
        }
        let ports: Vec<u16> = if self.ports.is_empty() {
            WATCH_FLOW_DEFAULT_PORTS.to_vec()
        } else {
            self.ports.clone()
        };
        for port in ports {
            parts.push(format!("port:{port}"));
        }
        if let Some(ifname) = self.ifname.as_deref() {
            parts.push(format!("iface:{ifname}"));
        }
        parse_watch_flow_target(&parts.join("|")).map_err(|err| err.as_message().to_string())
    }
}

// ── 事实抽取通道参数 ─────────────────────────────────────────────────────

/// 事实种类闭集（当前只有 `process`）。
pub const FACT_KIND_PROCESS: &str = "process";
pub const FACT_KINDS: &[&str] = &[FACT_KIND_PROCESS];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactExtractParams {
    pub fact_kind: String,
    pub max_entries: Option<u32>,
}

impl FactExtractParams {
    pub fn new(fact_kind: &str, max_entries: Option<u32>) -> Result<Self, String> {
        let fact_kind = fact_kind.trim();
        if fact_kind.is_empty() {
            return Err(format!(
                "extract_fact 缺少 fact_kind（可用：{}）",
                FACT_KINDS.join(" / ")
            ));
        }
        if !FACT_KINDS.contains(&fact_kind) {
            return Err(format!(
                "未知 fact_kind `{fact_kind}`（支持：{}）",
                FACT_KINDS.join(" | ")
            ));
        }
        if max_entries == Some(0) {
            return Err("max_entries 必须 ≥ 1".to_string());
        }
        Ok(Self {
            fact_kind: fact_kind.to_string(),
            max_entries,
        })
    }

    pub fn from_value(value: &Value) -> Result<Self, String> {
        let Some(object) = value.as_object() else {
            return Err("extract_fact params 必须是 JSON 对象".to_string());
        };
        if let Some(extra) = object
            .keys()
            .find(|key| !FACT_EXTRACT_PARAMS_FIELDS.contains(&key.as_str()))
        {
            return Err(format!("不支持的 extract_fact 参数 `{extra}`"));
        }
        let fact_kind = object
            .get("fact_kind")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                format!(
                    "extract_fact 缺少 fact_kind（可用：{}）",
                    FACT_KINDS.join(" / ")
                )
            })?;
        let max_entries = match object.get("max_entries") {
            None | Some(Value::Null) => None,
            Some(value) => {
                let raw = value
                    .as_u64()
                    .ok_or_else(|| "max_entries 必须是非负整数".to_string())?;
                let parsed =
                    u32::try_from(raw).map_err(|_| format!("max_entries {raw} 超出上限"))?;
                Some(parsed)
            }
        };
        Self::new(fact_kind, max_entries)
    }

    /// 解析 `params` 文本：`fact_kind` 必填。
    pub fn from_json(params: &str) -> Result<Self, String> {
        let params = params.trim();
        if params.is_empty() {
            return Err(format!(
                "extract_fact 缺少参数（需要 fact_kind，可用：{}）",
                FACT_KINDS.join(" / ")
            ));
        }
        let value: Value = serde_json::from_str(params)
            .map_err(|err| format!("extract_fact params 不是合法 JSON：{err}"))?;
        Self::from_value(&value)
    }

    pub fn to_value(&self) -> Value {
        let mut object = Map::new();
        object.insert(
            "fact_kind".to_string(),
            Value::String(self.fact_kind.clone()),
        );
        if let Some(max_entries) = self.max_entries {
            object.insert("max_entries".to_string(), Value::from(max_entries));
        }
        Value::Object(object)
    }

    pub fn to_json_string(&self) -> String {
        self.to_value().to_string()
    }
}

// ── 中心 payload 规范化 ───────────────────────────────────────────────────

/// 中心 `create` 的 payload（带 `agent_id`）→ 校验并按权威字段表规范化成 wire body。
///
/// 错误文案直接回给调用方（中心 422 的 message），不再折叠成泛泛的“不匹配”。
pub fn normalize_center_agent_payload(
    center_kind: &str,
    payload: &Value,
) -> Result<(&'static str, Value), String> {
    let spec = agent_channel_by_center_kind(center_kind)
        .ok_or_else(|| format!("未知的迁出通道 kind `{center_kind}`"))?;
    let object = payload
        .as_object()
        .ok_or_else(|| "迁出通道 payload 必须是 JSON 对象".to_string())?;
    let agent_id = object
        .get("agent_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "agent_id 必须是非空字符串".to_string())?;
    if let Some(key) = object
        .keys()
        .find(|key| *key != "agent_id" && !spec.params_fields.contains(&key.as_str()))
    {
        return Err(format!("不支持的 {} 参数 `{key}`", spec.id));
    }
    let params_value = Value::Object(
        spec.params_fields
            .iter()
            .filter_map(|key| {
                object
                    .get(*key)
                    .filter(|value| !value.is_null())
                    .map(|value| ((*key).to_string(), value.clone()))
            })
            .collect::<Map<String, Value>>(),
    );
    let mut body = Map::new();
    body.insert("agent_id".to_string(), Value::String(agent_id.to_string()));
    match spec.channel {
        AgentChannel::SelfCheck => {
            validate_self_check_params_value(&params_value)?;
        }
        AgentChannel::WatchFlow => {
            let params = WatchFlowParams::from_value(&params_value)?;
            if let Some(object) = params.to_value().as_object() {
                body.extend(object.clone());
            }
        }
        AgentChannel::FactExtract => {
            let params = FactExtractParams::from_value(&params_value)?;
            if let Some(object) = params.to_value().as_object() {
                body.extend(object.clone());
            }
        }
    }
    Ok((spec.wire_kind, Value::Object(body)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn registry_covers_every_lookup_and_channels_are_unique() {
        for spec in AGENT_CHANNELS {
            assert_eq!(spec.channel.id(), spec.id);
            assert_eq!(agent_channel_by_id(spec.id), Some(spec));
            assert_eq!(agent_channel_by_center_kind(spec.center_kind), Some(spec));
            assert_eq!(agent_channel_by_command_kind(spec.command_kind), Some(spec));
            assert_eq!(agent_channel_by_wire_kind(spec.wire_kind), Some(spec));
            assert!(!spec.segment.is_empty());
        }
        for (index, left) in AGENT_CHANNELS.iter().enumerate() {
            for right in AGENT_CHANNELS.iter().skip(index + 1) {
                assert_ne!(left.id, right.id);
                assert_ne!(left.command_kind, right.command_kind);
                assert_ne!(left.center_kind, right.center_kind);
                assert_ne!(left.wire_kind, right.wire_kind);
            }
        }
    }

    #[test]
    fn watch_flow_params_default_validate_and_serialize() {
        let defaults = WatchFlowParams::from_json("").expect("defaults");
        assert_eq!(
            defaults.duration_seconds,
            WATCH_FLOW_DEFAULT_DURATION_SECONDS
        );
        let target = defaults.target("cmd-1").expect("target");
        assert_eq!(target.cidrs.len(), WATCH_FLOW_DEFAULT_CIDRS.len());
        assert_eq!(target.ports.len(), WATCH_FLOW_DEFAULT_PORTS.len());

        let explicit = WatchFlowParams::from_json(
            r#"{"duration_seconds":1800,"cidrs":["10.0.0.0/8"],"ports":[22,3389],"ifname":"eth0"}"#,
        )
        .expect("explicit");
        assert_eq!(explicit.duration_seconds, WATCH_FLOW_MAX_DURATION_SECONDS);
        assert_eq!(explicit.cidrs, vec!["10.0.0.0/8"]);
        assert_eq!(explicit.ports, vec![22, 3389]);
        assert_eq!(explicit.ifname.as_deref(), Some("eth0"));
        assert_eq!(
            explicit.to_json_string(),
            r#"{"cidrs":["10.0.0.0/8"],"duration_seconds":1800,"ifname":"eth0","ports":[22,3389]}"#
        );

        for bad in [
            r#"{"duration_seconds":0}"#,
            r#"{"duration_seconds":1801}"#,
            r#"{"duration_seconds":"600"}"#,
            r#"{"cidrs":["10.0.0.1/8"]}"#,
            r#"{"cidrs":[""]}"#,
            r#"{"cidrs":["10.0.0.0/8","10.0.0.0/8"]}"#,
            r#"{"ports":[0]}"#,
            r#"{"ports":[22,22]}"#,
            r#"{"ifname":"auto"}"#,
            r#"{"ifname":"abcdefghijklmnop"}"#,
            r#"{"ifname":"eth0/1"}"#,
            r#"{"ifname":" "}"#,
            r#"{"topic":"flow-watch"}"#,
            r#"[]"#,
        ] {
            assert!(
                WatchFlowParams::from_json(bad).is_err(),
                "非法 watch_flow 参数必须被拒: {bad}"
            );
        }
    }

    #[test]
    fn fact_extract_and_self_check_params_validate() {
        let params = FactExtractParams::from_json(r#"{"fact_kind":"process","max_entries":7}"#)
            .expect("process");
        assert_eq!(params.fact_kind, "process");
        assert_eq!(params.max_entries, Some(7));
        assert_eq!(
            params.to_json_string(),
            r#"{"fact_kind":"process","max_entries":7}"#
        );
        for bad in [
            "",
            r#"{"fact_kind":"net"}"#,
            r#"{"fact_kind":"process","max_entries":0}"#,
            r#"{"fact_kind":"process","nope":1}"#,
        ] {
            assert!(FactExtractParams::from_json(bad).is_err(), "{bad}");
        }

        assert!(parse_self_check_params("").is_ok());
        assert!(parse_self_check_params("{}").is_ok());
        assert!(parse_self_check_params(r#"{"profile":"x"}"#).is_err());
        assert!(parse_self_check_params("[]").is_err());
    }

    #[test]
    fn center_payload_validation_is_shared_and_strict() {
        assert_eq!(
            normalize_center_agent_payload(SELF_CHECK_CENTER_KIND, &json!({"agent_id": "a"}))
                .map(|(wire, _)| wire),
            Ok(SELF_CHECK_WIRE_KIND)
        );
        assert!(
            normalize_center_agent_payload(
                SELF_CHECK_CENTER_KIND,
                &json!({"agent_id": "a", "profile": "x"})
            )
            .is_err()
        );
        let (wire, body) = normalize_center_agent_payload(
            WATCH_FLOW_CENTER_KIND,
            &json!({"agent_id": "a", "duration_seconds": 60, "ports": [22]}),
        )
        .expect("watch flow");
        assert_eq!(wire, WATCH_FLOW_WIRE_KIND);
        assert_eq!(body["agent_id"], "a");
        assert_eq!(body["duration_seconds"], 60);
        assert_eq!(body["ports"], json!([22]));
        assert!(
            normalize_center_agent_payload(
                WATCH_FLOW_CENTER_KIND,
                &json!({"agent_id": "a", "duration_seconds": 0})
            )
            .is_err()
        );
        let (wire, body) = normalize_center_agent_payload(
            FACT_EXTRACT_CENTER_KIND,
            &json!({"agent_id": "a", "fact_kind": "process", "max_entries": 7}),
        )
        .expect("fact extract");
        assert_eq!(wire, FACT_EXTRACT_WIRE_KIND);
        assert_eq!(body["fact_kind"], "process");
        assert_eq!(body["max_entries"], 7);
        assert!(
            normalize_center_agent_payload(
                FACT_EXTRACT_CENTER_KIND,
                &json!({"agent_id": "a", "fact_kind": "net"})
            )
            .is_err()
        );
        let detail = normalize_center_agent_payload(
            WATCH_FLOW_CENTER_KIND,
            &json!({"agent_id": "a", "duration_seconds": 0}),
        )
        .expect_err("detail");
        assert!(detail.contains("duration_seconds"), "{detail}");
    }
}
