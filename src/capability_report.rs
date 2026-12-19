//! `CapabilityReport` contract types.

use serde::{Deserialize, Serialize};

use crate::SCHEMA_VERSION_V1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Contract")]
#[serde(deny_unknown_fields)]
pub struct CapabilityReport {
    pub schema_version: String,
    pub agent_id: String,
    pub instance_id: String,
    pub reported_at: String,
    pub exec: ExecCapabilities,
    pub metrics: MetricsCapabilities,
    pub logs: Option<LogsCapabilities>,
    pub upgrade: UpgradeCapabilities,
    pub limits: CapabilityLimits,
}

#[derive(Debug, Clone, PartialEq, Eq, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Contract")]
pub struct CapabilityReportSections {
    pub agent_id: String,
    pub instance_id: String,
    pub reported_at: String,
    pub exec: ExecCapabilities,
    pub metrics: MetricsCapabilities,
    pub logs: Option<LogsCapabilities>,
    pub upgrade: UpgradeCapabilities,
    pub limits: CapabilityLimits,
}

impl CapabilityReport {
    pub fn new(sections: CapabilityReportSections) -> Self {
        Self {
            schema_version: SCHEMA_VERSION_V1.to_string(),
            agent_id: sections.agent_id,
            instance_id: sections.instance_id,
            reported_at: sections.reported_at,
            exec: sections.exec,
            metrics: sections.metrics,
            logs: sections.logs,
            upgrade: sections.upgrade,
            limits: sections.limits,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Contract")]
#[serde(deny_unknown_fields)]
pub struct ExecCapabilities {
    #[serde(default)]
    pub opcodes: Vec<String>,
    #[serde(default)]
    pub execution_profiles: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Contract")]
#[serde(deny_unknown_fields)]
pub struct MetricsCapabilities {
    #[serde(default)]
    pub collectors: Vec<String>,
    #[serde(default)]
    pub scrapers: Vec<String>,
    #[serde(default)]
    pub receivers: Vec<String>,
    #[serde(default)]
    pub discovery_modes: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Contract")]
#[serde(deny_unknown_fields)]
pub struct LogsCapabilities {
    /// 能承接的文件输入形态：`absolute-path` / `glob`（见 `work::FILE_INPUT_*`）。
    ///
    /// 为什么不是布尔：两种形态是**先后落地**的能力（显式路径早就有，单层 glob 是 W1）。
    /// 一个旧 agent 能采 `/var/log/auth.log`，但拿到 `/var/log/postgresql/*` 只能报 unsupported。
    #[serde(default)]
    pub file_inputs: Vec<String>,
    /// 能执行的数据面解析器（首版为空：解析不在 agent 侧）。
    #[serde(default)]
    pub parsers: Vec<String>,
    /// 支持的 `multiline` 模式（`none` / `indented` / …）。
    #[serde(default)]
    pub multiline_modes: Vec<String>,
    /// 支持的监视方式（首版为空）。
    #[serde(default)]
    pub watcher_modes: Vec<String>,
    /// 能跑的定时导出器 ID（`work::EXPORTER_IDS` 的子集）。
    ///
    /// 为什么单独一个桶而不是并进 `file_inputs`：导出器是**具名命令**，不是路径形态 ——
    /// 新加一个导出器（如 W3 的 `journalctl-kernel`）不需要新形态，但需要 agent 真的认识它。
    #[serde(default)]
    pub exporters: Vec<String>,
    /// 能承接的容器选源过滤器**维度**（`work::CONTAINER_FILTERS` 的子集：
    /// `namespace_in` / `pod_not_in`）。
    ///
    /// 为什么必须单独一轴：`WorkSpecSource` 是 `deny_unknown_fields` 的，带 `filters` 的 spec
    /// 遇到不认识的 agentd 会**整份拒收**（不是少采一条，是全停）。网关据此在派活时裁掉
    /// 那条来源，而不是把整份工作发下去换一个 `unsupported`。
    ///
    /// 按**维度**而不是一个布尔：过滤器以后还会长（label 选择是独立字段，见 G11），
    /// 老 agent 声明了 `namespace_in` 不应该因此被当成「也认识 label」。
    #[serde(default)]
    pub filters: Vec<String>,
    /// 能承接的噪音行丢弃方式（`work::DROP_IF_CONTAINS_MODES` 的子集，目前只有 `substring`）。
    ///
    /// 与 `filters` 同一条纪律：`WorkSpecSource.drop_if_contains` 也是新字段，
    /// 旧 agentd 收到就 `deny_unknown_fields` 整份拒收 —— 网关必须在派活前裁掉来源。
    #[serde(default)]
    pub drop_if_contains: Vec<String>,
    /// 能承接的文件名后缀筛选方式（`work::SUFFIX_MODES` 的子集，目前只有 `literal`）。
    ///
    /// 与 `filters` / `drop_if_contains` 同一条纪律：`WorkSpecSource.suffixes` 是新字段，
    /// 旧 agentd 收到就 `deny_unknown_fields` 整份拒收。
    ///
    /// 但**降级方向不同**：去掉后缀等于“整个目录都采”（采量放大、可能把归档/非日志文件
    /// 一起塞进数据面），所以缺这项能力时网关**裁源**，不是去掉字段。
    #[serde(default)]
    pub suffixes: Vec<String>,
    /// 本机支持的采集内容形态（`ContentKind`：`Logs` / `Metrics` / `FlowRecords`；D3）。
    ///
    /// 沿用 `logs_capabilities` 这个已落库的能力桶作为采集协商的承载，
    /// 避免在状态报文中新增顶层字段/存储列；`collect_flows` 的可用性由
    /// `content_kinds` 包含 `FlowRecords` 判定。
    #[serde(default)]
    pub content_kinds: Vec<String>,
    /// 本机支持的 `WorkSpec` schema 版本（`v1` / `v2`；D5 协商）。
    ///
    /// 旧 agentd 不报此字段（空集）→ 网关只发 v1 平铺字段。
    #[serde(default)]
    pub work_spec_schema_versions: Vec<String>,
}

impl LogsCapabilities {
    /// 本机是否声明支持指定 `WorkSpec` schema 版本。
    pub fn supports_work_spec_schema(&self, version: &str) -> bool {
        self.work_spec_schema_versions
            .iter()
            .any(|value| value == version)
    }

    /// 本机是否声明支持指定采集内容形态（`Logs` / `Metrics` / `FlowRecords`）。
    pub fn supports_content_kind(&self, kind: &str) -> bool {
        self.content_kinds.iter().any(|value| value == kind)
    }

    /// 校验 D3/D5 新增闭集字段（旧 agentd 空数组合法）。
    pub fn validate(&self) -> Result<(), String> {
        for kind in &self.content_kinds {
            if !crate::work::content_kind::is_valid(kind) {
                return Err(format!(
                    "LogsCapabilities.content_kinds 含未知值 {kind:?}（允许：{:?}）",
                    crate::work::content_kind::ALL
                ));
            }
        }
        for version in &self.work_spec_schema_versions {
            if !crate::work::WORK_SPEC_SCHEMA_VERSIONS.contains(&version.as_str()) {
                return Err(format!(
                    "LogsCapabilities.work_spec_schema_versions 含未知值 {version:?}（允许：{:?}）",
                    crate::work::WORK_SPEC_SCHEMA_VERSIONS
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Contract")]
#[serde(deny_unknown_fields)]
pub struct UpgradeCapabilities {
    pub supported: bool,
    #[serde(default)]
    pub features: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Contract")]
#[serde(deny_unknown_fields)]
pub struct CapabilityLimits {
    pub max_running_actions: Option<u32>,
    pub max_stdout_bytes: Option<u64>,
    pub max_stderr_bytes: Option<u64>,
    pub max_memory_bytes: Option<u64>,
    pub max_metrics_targets: Option<u32>,
}

/// agentd 的**调查能力**（`wist-agentd investigate`）。
///
/// 与 [`LogsCapabilities`] 同一条纪律：网关据此**在入队前**判断这台机器能不能做这次调查，
/// 而不是把命令发下去换一个 `unsupported` / `failed` —— 后者在管理面上只会显示成
/// 「命令失败」，而真正的原因是「这台机器不会 / 没权限」，处置完全不同。
///
/// 为什么单开一个结构、不并进 [`LogsCapabilities`]：调查面与采集面是**两条授权轴**
/// （采集=持续外发内容，调查=一次性只读证据，见 `doc/design/center/investigation-surfaces.md`）。
/// 混在一个桶里，“能不能采这类事件”与“能不能查这个问题”会互相冒充。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Contract")]
#[serde(deny_unknown_fields)]
pub struct InvestigationCapabilities {
    /// 本机真的实现的调查题面 id（**与 `wist_contracts::investigation::INVESTIGATION_TOPICS` 同源**）。
    ///
    /// 这里故意**不**内置一份题目清单：agentd 加一题就该自动多一项，网关按本字段 ∩
    /// 自己的允许集决定“给不给你看这道题”。
    #[serde(default)]
    pub surfaces: Vec<String>,
    /// 是否以 root / 系统服务运行。
    ///
    /// 为什么必须单独一轴：同一个面在非 root 下**能跑但答不全** —— `disk` 扫不到
    /// `/var/lib/docker`、`/root`，报告会如实标 `unreadable`。网关用这个值在界面上区分
    /// 「完整答案」与「部分答案」，而不是让人对着一份残缺证据下结论。
    #[serde(default)]
    pub privileged: bool,
}

/// 迁出通道的能力桶：`diagnose` → 自检通道（固定检查集）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Contract")]
#[serde(deny_unknown_fields)]
pub struct SelfCheckCapabilities {
    #[serde(default)]
    pub supported: bool,
}

/// 迁出通道的能力桶：`flow-watch` → 限时观测通道（WatchFlow）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Contract")]
#[serde(deny_unknown_fields)]
pub struct WatchFlowCapabilities {
    #[serde(default)]
    pub supported: bool,
    #[serde(default)]
    pub platforms: Vec<String>,
}

/// 迁出通道的能力桶：`process` → 事实抽取通道（ExtendedFact）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Contract")]
#[serde(deny_unknown_fields)]
pub struct FactExtractionCapabilities {
    /// 本机能产出的事实种类（首期 `process`）。
    #[serde(default)]
    pub fact_kinds: Vec<String>,
    #[serde(default)]
    pub privileged: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sections() -> CapabilityReportSections {
        CapabilityReportSections {
            agent_id: "agent-1".to_string(),
            instance_id: "inst-1".to_string(),
            reported_at: "2026-09-27T00:00:00Z".to_string(),
            exec: ExecCapabilities {
                opcodes: vec!["shell".to_string()],
                execution_profiles: vec!["default".to_string()],
            },
            metrics: MetricsCapabilities {
                collectors: vec!["host".to_string()],
                ..MetricsCapabilities::default()
            },
            logs: None,
            upgrade: UpgradeCapabilities {
                supported: true,
                features: vec!["atomic".to_string()],
            },
            limits: CapabilityLimits {
                max_running_actions: Some(1),
                ..CapabilityLimits::default()
            },
        }
    }

    #[test]
    fn logs_capabilities_round_trip_and_optional_buckets_stay_empty() {
        // 旧 agent 不报 `exporters` / `filters`：`#[serde(default)]` 解成空集，不报错。
        let legacy = r#"{"file_inputs":["absolute-path"]}"#;
        let logs: LogsCapabilities = serde_json::from_str(legacy).expect("decode");
        assert_eq!(logs.file_inputs, vec!["absolute-path".to_string()]);
        assert!(logs.exporters.is_empty());
        assert!(logs.filters.is_empty());

        let full = LogsCapabilities {
            file_inputs: vec!["glob".to_string()],
            exporters: vec!["journalctl-kernel".to_string()],
            filters: vec!["namespace_in".to_string(), "pod_not_in".to_string()],
            ..LogsCapabilities::default()
        };
        let json = serde_json::to_string(&full).expect("encode");
        assert!(json.contains("journalctl-kernel"));
        assert!(json.contains("namespace_in"));
        let back: LogsCapabilities = serde_json::from_str(&json).expect("decode");
        assert_eq!(back, full);

        // 字段漂移仍要显形（与同族结构一致）。
        let drifted = r#"{"file_inputs":[],"nope":1}"#;
        assert!(serde_json::from_str::<LogsCapabilities>(drifted).is_err());
    }

    #[test]
    fn logs_capabilities_carry_content_kinds_and_work_spec_schemas() {
        // 旧 agent 不报 D3/D5 新字段：默认空集，不能凭空声明支持。
        let legacy: LogsCapabilities =
            serde_json::from_str(r#"{"file_inputs":["glob"]}"#).expect("decode legacy");
        assert!(legacy.content_kinds.is_empty());
        assert!(legacy.work_spec_schema_versions.is_empty());
        assert!(!legacy.supports_content_kind("FlowRecords"));
        assert!(!legacy.supports_work_spec_schema("v2"));

        let full = LogsCapabilities {
            content_kinds: vec!["Logs".to_string(), "FlowRecords".to_string()],
            work_spec_schema_versions: vec!["v1".to_string(), "v2".to_string()],
            ..LogsCapabilities::default()
        };
        assert!(full.supports_content_kind("Logs"));
        assert!(full.supports_content_kind("FlowRecords"));
        assert!(!full.supports_content_kind("Metrics"));
        assert!(full.supports_work_spec_schema("v1"));
        assert!(full.supports_work_spec_schema("v2"));
        assert!(!full.supports_work_spec_schema("v3"));
        let json = serde_json::to_string(&full).expect("encode");
        assert!(json.contains("content_kinds"), "{json}");
        assert!(json.contains("work_spec_schema_versions"), "{json}");
        let back: LogsCapabilities = serde_json::from_str(&json).expect("decode");
        assert_eq!(back, full);
    }

    #[test]
    fn logs_capabilities_validate_rejects_unknown_content_kinds_and_schemas() {
        let legacy: LogsCapabilities = serde_json::from_str(r#"{}"#).expect("decode");
        assert!(legacy.validate().is_ok());
        let valid = LogsCapabilities {
            content_kinds: vec!["Logs".to_string(), "FlowRecords".to_string()],
            work_spec_schema_versions: vec!["v1".to_string(), "v2".to_string()],
            ..LogsCapabilities::default()
        };
        assert!(valid.validate().is_ok());
        let mut bad = valid.clone();
        bad.content_kinds.push("logs".to_string());
        assert!(bad.validate().is_err());
        let mut bad = valid.clone();
        bad.work_spec_schema_versions.push("v3".to_string());
        assert!(bad.validate().is_err());
    }

    #[test]
    fn investigation_capabilities_decode_old_and_minimal_reports() {
        // 老 agent 不报这个桶；新 agent 报一个空对象也要能解（两个字段都有 default）。
        let empty: InvestigationCapabilities = serde_json::from_str("{}").expect("decode");
        assert!(empty.surfaces.is_empty());
        assert!(!empty.privileged);

        let full = InvestigationCapabilities {
            surfaces: vec!["disk".to_string()],
            privileged: true,
        };
        let json = serde_json::to_string(&full).expect("encode");
        assert!(json.contains("disk"));
        let back: InvestigationCapabilities = serde_json::from_str(&json).expect("decode");
        assert_eq!(back, full);

        // 字段漂移仍要显形（与同族结构一致）。
        assert!(
            serde_json::from_str::<InvestigationCapabilities>(r#"{"surface":[]}"#).is_err(),
            "typos must fail loudly"
        );
    }

    #[test]
    fn migrated_channel_capabilities_are_additive_and_strict() {
        let self_check: SelfCheckCapabilities =
            serde_json::from_str(r#"{"supported":true}"#).expect("decode self check");
        assert!(self_check.supported);
        assert!(!SelfCheckCapabilities::default().supported);

        let watch: WatchFlowCapabilities =
            serde_json::from_str(r#"{"supported":true,"platforms":["linux"]}"#)
                .expect("decode watch flow");
        assert!(watch.supported);
        assert_eq!(watch.platforms, vec!["linux"]);

        let facts: FactExtractionCapabilities =
            serde_json::from_str(r#"{"fact_kinds":["process"],"privileged":true}"#)
                .expect("decode fact extraction");
        assert_eq!(facts.fact_kinds, vec!["process"]);
        assert!(facts.privileged);

        assert!(serde_json::from_str::<SelfCheckCapabilities>(r#"{"nope":1}"#).is_err());

        assert!(serde_json::from_str::<WatchFlowCapabilities>(r#"{"enabled":true}"#).is_err());
        assert!(serde_json::from_str::<FactExtractionCapabilities>(r#"{"fact_kind":[]}"#).is_err());
    }

    #[test]
    fn new_stamps_the_schema_version_and_carries_sections() {
        let report = CapabilityReport::new(sections());
        assert_eq!(report.schema_version, SCHEMA_VERSION_V1);
        assert_eq!(report.agent_id, "agent-1");
        assert!(report.logs.is_none());
    }

    #[test]
    fn report_round_trips_and_rejects_unknown_fields() {
        let report = CapabilityReport::new(sections());
        let json = serde_json::to_string(&report).expect("encode");
        let back: CapabilityReport = serde_json::from_str(&json).expect("decode");
        assert_eq!(back, report);

        let mutated = json.replacen('{', "{\"extra\":1,", 1);
        assert!(serde_json::from_str::<CapabilityReport>(&mutated).is_err());
    }

    #[test]
    fn an_all_none_limits_struct_decodes_from_an_empty_object() {
        // Option 字段在 serde 里天然可缺省（不需要 #[serde(default)]）：
        // 整份 limits 不写也应能解析成全 None，而不是报缺字段。
        let limits: CapabilityLimits = serde_json::from_str("{}").expect("decode");
        assert_eq!(limits, CapabilityLimits::default());
    }
}
