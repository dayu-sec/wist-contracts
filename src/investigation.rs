//! 调查通道（InvestigationChannel）的题面契约与注册表。
//!
//! 设计见 `wist-design/doc/design/center/investigation-definition.md`：
//! - 调查通道只保留 `EvidenceTable` 题面（本模块 7 项）；`diagnose` / `sessions` /
//!   `packages` / `flow-watch` / `process` 已迁出到各自通道。
//! - 这里是题面元数据的**单一真源**（D6）：agentd / 网关 / 中心 / 开放面 / 脱敏策略
//!   不得再手写第二份 `TOPICS` 名单（迁移期由校验脚本对齐）。

use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// 调查报告 schema 前缀：`wist.investigation.<topic>/v1`。
pub const INVESTIGATION_REPORT_SCHEMA_PREFIX: &str = "wist.investigation";

/// 调查参数边界（网关夹紧与 agentd 归一化共用同一份契约）。
pub const INVESTIGATION_DEFAULT_TOP: u32 = 10;
pub const INVESTIGATION_MAX_TOP: u32 = 50;
pub const INVESTIGATION_DEFAULT_DEPTH: u32 = 16;
pub const INVESTIGATION_MAX_DEPTH: u32 = 64;
pub const INVESTIGATION_DEFAULT_MAX_SECONDS: u64 = 120;
pub const INVESTIGATION_MAX_SECONDS: u64 = 300;
pub const INVESTIGATION_DEFAULT_LIMIT: u32 = 50;
pub const INVESTIGATION_MAX_LIMIT: u32 = 200;

/// `on_busy` 闭集（网关默认 `reject`）。
pub const INVESTIGATION_ON_BUSY_VALUES: &[&str] = &["reject", "queue"];

/// 校验并规范化 `on_busy`：缺省 / `null` = 不传；其它值必须在闭集内。
pub fn normalize_investigation_on_busy(raw: Option<&str>) -> Result<Option<&'static str>, String> {
    match raw.map(str::trim) {
        None => Ok(None),
        Some("reject") => Ok(Some("reject")),
        Some("queue") => Ok(Some("queue")),
        Some(other) => Err(format!(
            "unknown on_busy {other:?} (known: {})",
            INVESTIGATION_ON_BUSY_VALUES.join(", ")
        )),
    }
}

/// 迁出通道的结果 schema（加性常量，供各通道与报告消费方共用）。
pub const SELF_CHECK_REPORT_SCHEMA_V1: &str = "wist.selfcheck.agent/v1";
pub const WATCH_FLOW_REPORT_SCHEMA_V1: &str = "wist.watchflow.report/v1";

/// 调查报告契约名（带版本）。
pub fn investigation_report_schema(topic: &str) -> String {
    format!("{INVESTIGATION_REPORT_SCHEMA_PREFIX}.{topic}/v1")
}

/// 题面语义形态（`TopicKind`）。调查通道当前只有 `EvidenceTable`；其余形态是迁出通道的术语。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationTopicKind {
    EvidenceTable,
    SelfCheck,
    BoundedWatch,
    FactExtraction,
}

/// 执行形态（一次性 / 时长窗口 / 分页）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationExecutionShape {
    OneShot,
    BoundedWindow,
    Paged,
}

/// 平台侧副作用（目标机只读恒真；这里只声明平台状态/产物的写入）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationSideEffect {
    None,
    AtlasExtfact,
    FlowRecords,
}

/// 跑这一题需要的特权级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationPrivilege {
    None,
    OptionalRoot,
    RequiredRoot,
}

/// 判定模式（`judged` / `evidence_only` / `center_enriched`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationJudgementMode {
    Judged,
    EvidenceOnly,
    CenterEnriched,
}

/// 敏感度档位。**有序且与证据服务 `Sensitivity` 同口径**：
/// `metrics < paths < commandlines < identities < secret_metadata < security_posture`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationSensitivity {
    Metrics,
    Paths,
    CommandLines,
    Identities,
    SecretMetadata,
    SecurityPosture,
}

impl InvestigationSensitivity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Metrics => "metrics",
            Self::Paths => "paths",
            Self::CommandLines => "commandlines",
            Self::Identities => "identities",
            Self::SecretMetadata => "secret_metadata",
            Self::SecurityPosture => "security_posture",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.trim().to_ascii_lowercase().as_str() {
            "metrics" => Self::Metrics,
            "paths" => Self::Paths,
            "commandlines" | "command_lines" => Self::CommandLines,
            "identities" => Self::Identities,
            "secret_metadata" => Self::SecretMetadata,
            "security_posture" => Self::SecurityPosture,
            _ => return None,
        })
    }

    /// 授权比较用的序（必须与证据服务一致）。
    pub const fn rank(self) -> u8 {
        match self {
            Self::Metrics => 0,
            Self::Paths => 1,
            Self::CommandLines => 2,
            Self::Identities => 3,
            Self::SecretMetadata => 4,
            Self::SecurityPosture => 5,
        }
    }
}

/// 题面参数类型（P0 只描述形状，完整校验在网关/agentd 落地）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationParamKind {
    String,
    Path,
    Integer,
    StringList,
}

/// 一个题面参数的名字、类型与必填性。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvestigationParamSpec {
    pub name: &'static str,
    pub kind: InvestigationParamKind,
    pub required: bool,
}

/// 单次执行的资源上限（R2：没有预算的题面不许登记）。
///
/// 数值口径（已对照 agentd 实现常量）：`max_seconds` 统一取请求层上限
/// `MAX_SCAN_SECONDS=300`；`max_entries` 取各自实现上限（disk `SCAN_ENTRY_LIMIT`、
/// logins `MAX_UTMP_RECORDS`、accounts `MAX_KEY_ENTRIES`、其余按 `MAX_TOP=50` 截顶）；
/// `max_depth` 取 disk `MAX_DEPTH` / accounts `MAX_INCLUDE_DEPTH`，其余为单层读取。
/// P1 agentd 读取注册表后以本值为准。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvestigationBudgetSpec {
    pub max_entries: u64,
    pub max_seconds: u64,
    pub max_depth: u64,
}

/// 一个调查题面的完整元数据。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvestigationTopicSpec {
    pub id: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    pub kind: InvestigationTopicKind,
    pub execution_shape: InvestigationExecutionShape,
    pub side_effect: InvestigationSideEffect,
    pub platforms: &'static [&'static str],
    pub privilege: InvestigationPrivilege,
    pub judgement_mode: InvestigationJudgementMode,
    pub sensitivity: InvestigationSensitivity,
    pub report_schema: &'static str,
    pub sections: &'static [&'static str],
    pub params: &'static [InvestigationParamSpec],
    pub budget: InvestigationBudgetSpec,
}

const DISK_PARAMS: &[InvestigationParamSpec] = &[
    InvestigationParamSpec {
        name: "path",
        kind: InvestigationParamKind::Path,
        required: false,
    },
    InvestigationParamSpec {
        name: "top",
        kind: InvestigationParamKind::Integer,
        required: false,
    },
    InvestigationParamSpec {
        name: "min_size",
        kind: InvestigationParamKind::Integer,
        required: false,
    },
    InvestigationParamSpec {
        name: "depth",
        kind: InvestigationParamKind::Integer,
        required: false,
    },
    InvestigationParamSpec {
        name: "max_seconds",
        kind: InvestigationParamKind::Integer,
        required: false,
    },
];

const LOGINS_PARAMS: &[InvestigationParamSpec] = &[
    InvestigationParamSpec {
        name: "since",
        kind: InvestigationParamKind::Integer,
        required: false,
    },
    InvestigationParamSpec {
        name: "limit",
        kind: InvestigationParamKind::Integer,
        required: false,
    },
    InvestigationParamSpec {
        name: "source",
        kind: InvestigationParamKind::String,
        required: false,
    },
];

/// `weak-passwords`：只开放行数与时长预算；字典由 agentd 向网关拉取（不随命令下发）。
const WEAK_PASSWORDS_PARAMS: &[InvestigationParamSpec] = &[
    InvestigationParamSpec {
        name: "limit",
        kind: InvestigationParamKind::Integer,
        required: false,
    },
    InvestigationParamSpec {
        name: "max_seconds",
        kind: InvestigationParamKind::Integer,
        required: false,
    },
];

/// 调查通道的题面闭集（唯一真源）。只增不改名；语义变了就新开 id。
const INVESTIGATION_TOPICS_ARRAY: [InvestigationTopicSpec; 8] = [
    InvestigationTopicSpec {
        id: "disk",
        title: "磁盘与文件",
        summary: "哪些目录 / 文件占盘、文件系统与 inode 是否快满",
        kind: InvestigationTopicKind::EvidenceTable,
        execution_shape: InvestigationExecutionShape::OneShot,
        side_effect: InvestigationSideEffect::None,
        platforms: &["linux", "macos"],
        privilege: InvestigationPrivilege::OptionalRoot,
        judgement_mode: InvestigationJudgementMode::Judged,
        sensitivity: InvestigationSensitivity::Paths,
        report_schema: "wist.investigation.disk/v1",
        sections: &[
            "disk.filesystems",
            "disk.largest_dirs",
            "disk.top_dirs",
            "disk.top_files",
            "disk.agent_dirs",
            "disk.unattributed",
            "disk.scan",
        ],
        params: DISK_PARAMS,
        budget: InvestigationBudgetSpec {
            max_entries: 3_000_000,
            max_seconds: INVESTIGATION_MAX_SECONDS,
            max_depth: INVESTIGATION_MAX_DEPTH as u64,
        },
    },
    InvestigationTopicSpec {
        id: "load",
        title: "负载",
        summary: "谁在吃 CPU / 内存 / IO（按服务聚合与进程榜）",
        kind: InvestigationTopicKind::EvidenceTable,
        execution_shape: InvestigationExecutionShape::OneShot,
        side_effect: InvestigationSideEffect::None,
        platforms: &["linux", "macos"],
        privilege: InvestigationPrivilege::OptionalRoot,
        judgement_mode: InvestigationJudgementMode::Judged,
        sensitivity: InvestigationSensitivity::Paths,
        report_schema: "wist.investigation.load/v1",
        sections: &[
            "load.summary",
            "load.cpu",
            "load.top_services",
            "load.top_processes",
            "load.memory",
            "load.io",
            "load.agent_processes",
            "load.sample",
        ],
        params: &[],
        budget: InvestigationBudgetSpec {
            max_entries: 50,
            max_seconds: INVESTIGATION_MAX_SECONDS,
            max_depth: 1,
        },
    },
    InvestigationTopicSpec {
        id: "accounts",
        title: "账号与授权",
        summary: "谁能登录本机、谁能提权（口令状态不含哈希）",
        kind: InvestigationTopicKind::EvidenceTable,
        execution_shape: InvestigationExecutionShape::OneShot,
        side_effect: InvestigationSideEffect::None,
        platforms: &["linux", "windows"],
        privilege: InvestigationPrivilege::RequiredRoot,
        judgement_mode: InvestigationJudgementMode::Judged,
        sensitivity: InvestigationSensitivity::Identities,
        report_schema: "wist.investigation.accounts/v1",
        sections: &[
            "accounts.uids",
            "accounts.passwords",
            "accounts.sudoers",
            "accounts.keys",
            "accounts.ssh",
            "accounts.admins",
            "accounts.local",
        ],
        params: &[],
        budget: InvestigationBudgetSpec {
            max_entries: 200,
            max_seconds: INVESTIGATION_MAX_SECONDS,
            max_depth: 8,
        },
    },
    InvestigationTopicSpec {
        id: "persistence",
        title: "持久化",
        summary: "重启后还有什么会自己跑起来",
        kind: InvestigationTopicKind::EvidenceTable,
        execution_shape: InvestigationExecutionShape::OneShot,
        side_effect: InvestigationSideEffect::None,
        platforms: &["linux", "windows"],
        privilege: InvestigationPrivilege::OptionalRoot,
        judgement_mode: InvestigationJudgementMode::Judged,
        sensitivity: InvestigationSensitivity::Paths,
        report_schema: "wist.investigation.persistence/v1",
        sections: &[
            "persistence.units",
            "persistence.scheduled",
            "persistence.scheduled_tasks",
            "persistence.hooks",
            "persistence.recent",
            "persistence.shell_rc",
            "persistence.autostart",
            "persistence.suspicious",
        ],
        params: &[],
        budget: InvestigationBudgetSpec {
            max_entries: 50,
            max_seconds: INVESTIGATION_MAX_SECONDS,
            max_depth: 1,
        },
    },
    InvestigationTopicSpec {
        id: "exposure",
        title: "暴露面",
        summary: "谁在监听、绑在哪个地址（只出证据，不做安全判定）",
        kind: InvestigationTopicKind::EvidenceTable,
        execution_shape: InvestigationExecutionShape::OneShot,
        side_effect: InvestigationSideEffect::None,
        platforms: &["linux", "windows"],
        privilege: InvestigationPrivilege::OptionalRoot,
        judgement_mode: InvestigationJudgementMode::EvidenceOnly,
        sensitivity: InvestigationSensitivity::Paths,
        report_schema: "wist.investigation.exposure/v1",
        sections: &["exposure.listeners", "exposure.firewall"],
        params: &[],
        budget: InvestigationBudgetSpec {
            max_entries: 50,
            max_seconds: INVESTIGATION_MAX_SECONDS,
            max_depth: 1,
        },
    },
    InvestigationTopicSpec {
        id: "logins",
        title: "登录历史",
        summary: "成功/失败登录、最后登录与当前会话",
        kind: InvestigationTopicKind::EvidenceTable,
        execution_shape: InvestigationExecutionShape::OneShot,
        side_effect: InvestigationSideEffect::None,
        platforms: &["linux", "windows"],
        privilege: InvestigationPrivilege::OptionalRoot,
        judgement_mode: InvestigationJudgementMode::Judged,
        sensitivity: InvestigationSensitivity::Identities,
        report_schema: "wist.investigation.logins/v1",
        sections: &[
            "logins.recent",
            "logins.failed",
            "logins.last",
            "logins.sessions",
            "logins.integrity",
        ],
        params: LOGINS_PARAMS,
        budget: InvestigationBudgetSpec {
            max_entries: 21_845,
            max_seconds: INVESTIGATION_MAX_SECONDS,
            max_depth: 1,
        },
    },
    InvestigationTopicSpec {
        id: "telemetry-health",
        title: "遥测健康",
        summary: "配好的安全日志源还活着吗（“我们瞎了多久”）",
        kind: InvestigationTopicKind::EvidenceTable,
        execution_shape: InvestigationExecutionShape::OneShot,
        side_effect: InvestigationSideEffect::None,
        platforms: &["linux", "macos"],
        privilege: InvestigationPrivilege::None,
        judgement_mode: InvestigationJudgementMode::Judged,
        sensitivity: InvestigationSensitivity::Metrics,
        report_schema: "wist.investigation.telemetry-health/v1",
        sections: &[
            "telemetry.sources",
            "telemetry.backlog",
            "telemetry.pipeline",
        ],
        params: &[],
        budget: InvestigationBudgetSpec {
            max_entries: 50,
            max_seconds: INVESTIGATION_MAX_SECONDS,
            max_depth: 1,
        },
    },
    InvestigationTopicSpec {
        id: "weak-passwords",
        title: "弱口令",
        summary: "用随独立弱口令字典库下发的弱口令字典核对本机账号口令（仅本机比对，不回传哈希/明文）",
        kind: InvestigationTopicKind::EvidenceTable,
        execution_shape: InvestigationExecutionShape::OneShot,
        side_effect: InvestigationSideEffect::None,
        platforms: &["linux"],
        privilege: InvestigationPrivilege::RequiredRoot,
        judgement_mode: InvestigationJudgementMode::Judged,
        sensitivity: InvestigationSensitivity::SecretMetadata,
        report_schema: "wist.investigation.weak-passwords/v1",
        sections: &[
            "weak-passwords.accounts",
            "weak-passwords.dictionary",
            "weak-passwords.scan",
        ],
        params: WEAK_PASSWORDS_PARAMS,
        budget: InvestigationBudgetSpec {
            max_entries: 100_000,
            max_seconds: INVESTIGATION_MAX_SECONDS,
            max_depth: 1,
        },
    },
];

const fn collect_topic_ids<const N: usize>(
    specs: &[InvestigationTopicSpec; N],
) -> [&'static str; N] {
    let mut ids = [""; N];
    let mut index = 0;
    while index < N {
        ids[index] = specs[index].id;
        index += 1;
    }
    ids
}

const INVESTIGATION_TOPIC_IDS_ARRAY: [&str; 8] = collect_topic_ids(&INVESTIGATION_TOPICS_ARRAY);

/// 调查通道的题面元数据（唯一定义源）。
pub const INVESTIGATION_TOPICS: &[InvestigationTopicSpec] = &INVESTIGATION_TOPICS_ARRAY;

/// 调查通道题面 id 的闭集（从 [`INVESTIGATION_TOPICS`] 编译期派生，顺序一致）。
pub const INVESTIGATION_TOPIC_IDS: &[&str] = &INVESTIGATION_TOPIC_IDS_ARRAY;

/// 按协议 id 查题面。
pub fn investigation_topic(id: &str) -> Option<&'static InvestigationTopicSpec> {
    INVESTIGATION_TOPICS.iter().find(|spec| spec.id == id)
}

/// 校验请求里**实际出现的参数名**是否都属于该题面的 `params` 元数据。
///
/// 只检查题面参数（不含 `agent_id` / `topic` / `on_busy` / `external_ref` 等通道字段）；
/// 跨题参数与未知参数一律拒绝（网关 `build_params` 与中心 payload 收敛共用）。
pub fn validate_investigation_params<'a, I>(topic: &str, present: I) -> Result<(), String>
where
    I: IntoIterator<Item = &'a str>,
{
    let spec = investigation_topic(topic)
        .ok_or_else(|| format!("unknown investigation topic `{topic}`"))?;
    for name in present {
        if spec.params.iter().any(|param| param.name == name) {
            continue;
        }
        let allowed = if spec.params.is_empty() {
            "无".to_string()
        } else {
            spec.params
                .iter()
                .map(|param| param.name)
                .collect::<Vec<_>>()
                .join(", ")
        };
        return Err(format!(
            "参数 `{name}` 不适用于调查题面 `{}`（该题参数：{allowed}）",
            spec.id
        ));
    }
    Ok(())
}

/// 解析并校验 `logins` 的 `source`（IP 或 CIDR），返回归一化后的 `(地址, 前缀长度)`。
///
/// IPv4-mapped IPv6（例如 `::ffff:10.0.0.0/120`）按 IPv4 `/24` 归一化，
/// 与 agentd 的匹配口径一致。
pub fn parse_investigation_source(raw: &str) -> Result<(IpAddr, u8), String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("source 不能为空：需要 IP 或 CIDR（如 10.0.0.5 或 10.0.0.0/24）".into());
    }
    let (address_text, prefix_text) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (text, None),
    };
    let addr: IpAddr = address_text.parse().map_err(|_| {
        format!("source `{text}` 不是合法的 IP 或 CIDR（如 10.0.0.5 或 10.0.0.0/24）")
    })?;
    let max_prefix = match addr {
        IpAddr::V4(_) => 32u8,
        IpAddr::V6(_) => 128u8,
    };
    let prefix = match prefix_text {
        None => max_prefix,
        Some(raw) => {
            if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(format!(
                    "source `{text}` 的前缀长度必须是 0..={max_prefix} 的整数"
                ));
            }
            let value: u16 = raw
                .parse()
                .map_err(|_| format!("source `{text}` 的前缀长度必须是 0..={max_prefix} 的整数"))?;
            if value > u16::from(max_prefix) {
                return Err(format!(
                    "source `{text}` 的前缀长度必须是 0..={max_prefix} 的整数"
                ));
            }
            value as u8
        }
    };
    let (addr, prefix) = match (addr, canonical_ip(addr)) {
        (IpAddr::V6(_), IpAddr::V4(mapped)) if prefix >= 96 => (IpAddr::V4(mapped), prefix - 96),
        (addr, _) => (addr, prefix),
    };
    Ok((addr, prefix))
}

/// 校验 `logins` 的 `source` 并返回去首尾空白后的原文（网关与 agentd 共用）。
pub fn normalize_investigation_source(raw: &str) -> Result<String, String> {
    let text = raw.trim();
    parse_investigation_source(text)?;
    Ok(text.to_string())
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            if octets[..10] == [0; 10] && octets[10] == 0xff && octets[11] == 0xff {
                IpAddr::V4(Ipv4Addr::new(
                    octets[12], octets[13], octets[14], octets[15],
                ))
            } else {
                IpAddr::V6(v6)
            }
        }
        other => other,
    }
}

/// 把中心 `gateway.agent-investigate` 的 payload 收敛成下发给网关的 wire body。
///
/// - `agent_id` / `topic` 必填；`path` 不开放（目录名本身就是情报）；
/// - 只接受题面 `params` 元数据声明的参数（含 `logins` 的 `since` / `limit` / `source`），
///   跨题 / 未知参数直接拒绝；参数按类型校验（整数 / 字符串 / 字符串数组），`source` 按共享规则归一化；
/// - `on_busy` 规范化为闭集值（缺省 `reject`）。
pub fn normalize_center_investigation_payload(payload: &Value) -> Result<Value, String> {
    let object = payload
        .as_object()
        .ok_or_else(|| "调查 payload 必须是 JSON 对象".to_string())?;
    let agent_id = object
        .get("agent_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "agent_id 必须是非空字符串".to_string())?;
    let topic = object
        .get("topic")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "topic 必须是非空字符串".to_string())?;
    let spec = investigation_topic(topic)
        .ok_or_else(|| format!("unknown investigation topic `{topic}`"))?;
    if object.get("path").is_some_and(|value| !value.is_null()) {
        return Err("调查 payload 不允许携带 path（目录名本身就是情报）".to_string());
    }
    let requested_params = object.keys().filter(|key| {
        !matches!(
            key.as_str(),
            "agent_id" | "topic" | "on_busy" | "external_ref"
        )
    });
    validate_investigation_params(topic, requested_params.map(String::as_str))?;
    let mut body = Map::new();
    body.insert("agent_id".to_string(), Value::String(agent_id.to_string()));
    body.insert("topic".to_string(), Value::String(topic.to_string()));
    for param in spec.params {
        let Some(value) = object.get(param.name).filter(|value| !value.is_null()) else {
            continue;
        };
        let value = match param.kind {
            InvestigationParamKind::Integer => {
                if value.as_u64().is_none() {
                    return Err(format!("参数 `{}` 必须是非负整数", param.name));
                }
                value.clone()
            }
            InvestigationParamKind::String => {
                let text = value
                    .as_str()
                    .ok_or_else(|| format!("参数 `{}` 必须是字符串", param.name))?;
                let normalized = if param.name == "source" {
                    normalize_investigation_source(text)?
                } else {
                    text.trim().to_string()
                };
                Value::String(normalized)
            }
            InvestigationParamKind::StringList => {
                let items = value
                    .as_array()
                    .filter(|items| items.iter().all(Value::is_string))
                    .ok_or_else(|| format!("参数 `{}` 必须是字符串数组", param.name))?;
                Value::Array(items.clone())
            }
            InvestigationParamKind::Path => {
                return Err("调查 payload 不允许携带 path（目录名本身就是情报）".to_string());
            }
        };
        body.insert(param.name.to_string(), value);
    }
    if let Some(value) = object.get("on_busy").filter(|value| !value.is_null()) {
        let raw = value
            .as_str()
            .ok_or_else(|| "on_busy 必须是字符串".to_string())?;
        let on_busy = normalize_investigation_on_busy(Some(raw))?.unwrap_or("reject");
        body.insert("on_busy".to_string(), Value::String(on_busy.to_string()));
    }
    Ok(Value::Object(body))
}

/// 调查通道的题面 id 列表（顺序与 [`INVESTIGATION_TOPICS`] 一致）。
pub fn investigation_topic_ids() -> Vec<&'static str> {
    INVESTIGATION_TOPICS.iter().map(|spec| spec.id).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topic_registry_is_the_seven_evidence_table_topics() {
        assert_eq!(
            investigation_topic_ids(),
            vec![
                "disk",
                "load",
                "accounts",
                "persistence",
                "exposure",
                "logins",
                "telemetry-health",
                "weak-passwords"
            ]
        );
        assert_eq!(
            INVESTIGATION_TOPIC_IDS,
            investigation_topic_ids().as_slice()
        );
        let unique: std::collections::BTreeSet<&str> =
            INVESTIGATION_TOPICS.iter().map(|s| s.id).collect();
        assert_eq!(unique.len(), INVESTIGATION_TOPICS.len());
        for spec in INVESTIGATION_TOPICS {
            assert_eq!(spec.kind, InvestigationTopicKind::EvidenceTable);
            assert_eq!(spec.execution_shape, InvestigationExecutionShape::OneShot);
            assert_eq!(spec.side_effect, InvestigationSideEffect::None);
            assert_eq!(
                spec.report_schema,
                investigation_report_schema(spec.id).as_str()
            );
            assert!(!spec.sections.is_empty(), "{} 缺节清单", spec.id);
            assert!(spec.budget.max_seconds > 0, "{} 缺预算", spec.id);
        }
    }

    #[test]
    fn exposure_is_the_only_evidence_only_topic() {
        let evidence_only: Vec<&str> = INVESTIGATION_TOPICS
            .iter()
            .filter(|s| s.judgement_mode == InvestigationJudgementMode::EvidenceOnly)
            .map(|s| s.id)
            .collect();
        assert_eq!(evidence_only, vec!["exposure"]);
    }

    #[test]
    fn sensitivity_vocabulary_matches_the_evidence_service_order() {
        let ordered = [
            (InvestigationSensitivity::Metrics, "metrics", 0),
            (InvestigationSensitivity::Paths, "paths", 1),
            (InvestigationSensitivity::CommandLines, "commandlines", 2),
            (InvestigationSensitivity::Identities, "identities", 3),
            (
                InvestigationSensitivity::SecretMetadata,
                "secret_metadata",
                4,
            ),
            (
                InvestigationSensitivity::SecurityPosture,
                "security_posture",
                5,
            ),
        ];
        for (value, text, rank) in ordered {
            assert_eq!(value.as_str(), text);
            assert_eq!(InvestigationSensitivity::parse(text), Some(value));
            assert_eq!(value.rank(), rank);
        }
        assert!(InvestigationSensitivity::Metrics < InvestigationSensitivity::Paths);
        assert!(InvestigationSensitivity::Paths < InvestigationSensitivity::CommandLines);
        assert!(InvestigationSensitivity::CommandLines < InvestigationSensitivity::Identities);
        assert!(InvestigationSensitivity::Identities < InvestigationSensitivity::SecretMetadata);
        assert!(
            InvestigationSensitivity::SecretMetadata < InvestigationSensitivity::SecurityPosture
        );
    }

    #[test]
    fn center_payload_accepts_only_the_topic_params() {
        let payload = serde_json::json!({
            "agent_id": " agent-1 ",
            "topic": "logins",
            "since": 1_800_000_000,
            "limit": 20,
            "source": "10.0.0.0/24",
            "on_busy": "queue",
            "external_ref": "ticket-1",
        });
        let body = normalize_center_investigation_payload(&payload).expect("payload");
        assert_eq!(body["agent_id"], "agent-1");
        assert_eq!(body["topic"], "logins");
        assert_eq!(body["since"], 1_800_000_000);
        assert_eq!(body["limit"], 20);
        assert_eq!(body["source"], "10.0.0.0/24");
        assert_eq!(body["on_busy"], "queue");
        assert!(body.get("external_ref").is_none());

        // 跨题参数不是“过滤掉”：契约可构造即合法，必须直接拒绝。
        let cross_topic = normalize_center_investigation_payload(&serde_json::json!({
            "agent_id": "a",
            "topic": "logins",
            "top": 5,
        }))
        .expect_err("cross-topic param must be rejected");
        assert!(cross_topic.contains("top"), "{cross_topic}");
        assert!(cross_topic.contains("logins"), "{cross_topic}");
        let unknown = normalize_center_investigation_payload(&serde_json::json!({
            "agent_id": "a",
            "topic": "disk",
            "nope": 1,
        }))
        .expect_err("unknown param must be rejected");
        assert!(unknown.contains("nope"), "{unknown}");

        let disk = normalize_center_investigation_payload(&serde_json::json!({
            "agent_id": "a",
            "topic": "disk",
            "top": 3,
        }))
        .expect("disk");
        assert_eq!(disk["top"], 3);
        assert_eq!(disk["on_busy"], serde_json::Value::Null);

        let logins = normalize_center_investigation_payload(&serde_json::json!({
            "agent_id": "a",
            "topic": "logins",
            "source": " 10.0.0.0/24 ",
        }))
        .expect("logins source normalized");
        assert_eq!(logins["source"], "10.0.0.0/24");

        for bad in [
            serde_json::json!({"agent_id": "a", "topic": "disk", "path": "/var"}),
            serde_json::json!({"agent_id": "a", "topic": "memory"}),
            serde_json::json!({"agent_id": " ", "topic": "disk"}),
            serde_json::json!({"agent_id": "a", "topic": "disk", "on_busy": "wait"}),
            serde_json::json!({"agent_id": "a", "topic": "logins", "source": "bad"}),
            serde_json::json!({"agent_id": "a", "topic": "logins", "source": 1}),
            serde_json::json!({"agent_id": "a", "topic": "disk", "top": "5"}),
            serde_json::json!({"agent_id": "a", "topic": "disk", "top": -1}),
        ] {
            assert!(
                normalize_center_investigation_payload(&bad).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn investigation_param_validation_is_per_topic() {
        assert!(validate_investigation_params("disk", ["top", "path"]).is_ok());
        assert!(validate_investigation_params("logins", ["since", "limit", "source"]).is_ok());
        assert!(validate_investigation_params("load", []).is_ok());

        let err = validate_investigation_params("logins", ["top"]).expect_err("logins/top");
        assert!(err.contains("top") && err.contains("logins"), "{err}");
        let err = validate_investigation_params("disk", ["source"]).expect_err("disk/source");
        assert!(err.contains("source") && err.contains("disk"), "{err}");
        let err = validate_investigation_params("load", ["top"]).expect_err("load/top");
        assert!(err.contains("top") && err.contains("load"), "{err}");
        assert!(validate_investigation_params("weak-passwords", ["limit", "max_seconds"]).is_ok());
        let err = validate_investigation_params("weak-passwords", ["source"])
            .expect_err("weak-passwords/source");
        assert!(
            err.contains("source") && err.contains("weak-passwords"),
            "{err}"
        );
        assert!(validate_investigation_params("memory", []).is_err());
    }

    #[test]
    fn investigation_source_parsing_is_shared() {
        assert_eq!(
            normalize_investigation_source(" 10.0.0.0/24 ").unwrap(),
            "10.0.0.0/24"
        );
        assert_eq!(
            normalize_investigation_source("2001:db8::/32").unwrap(),
            "2001:db8::/32"
        );
        assert_eq!(
            parse_investigation_source("::ffff:10.0.0.0/120").unwrap(),
            (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 24)
        );
        for bad in ["", "bad", "10.0.0.0/33", "2001:db8::/129", "10.0.0.0/x"] {
            let err = normalize_investigation_source(bad).expect_err(bad);
            assert!(err.contains("source"), "{err}");
        }
    }

    #[test]
    fn on_busy_closed_set_is_shared() {
        assert_eq!(normalize_investigation_on_busy(None), Ok(None));
        assert_eq!(
            normalize_investigation_on_busy(Some(" reject ")),
            Ok(Some("reject"))
        );
        assert_eq!(
            normalize_investigation_on_busy(Some("queue")),
            Ok(Some("queue"))
        );
        assert!(normalize_investigation_on_busy(Some("wait")).is_err());
    }

    #[test]
    fn topic_lookup_and_schema_helpers_work() {
        assert_eq!(investigation_topic("disk").map(|s| s.id), Some("disk"));
        assert!(investigation_topic("process").is_none());
        assert!(investigation_topic("flow-watch").is_none());
        assert_eq!(
            investigation_report_schema("telemetry-health"),
            "wist.investigation.telemetry-health/v1"
        );
    }
}
