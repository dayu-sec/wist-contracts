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

// ── 客户外部地址快照（Atlas → Center，见 exposure-reachability-lighthouse.md §18.2）─

/// 客户外部地址快照 schema 版本闸门。
pub const EXTERNAL_ADDRESSES_SCHEMA_V1: &str = "wist.external_addresses/v1";

/// 单份快照最多接受的地址条目数（超过截断并记 warning）。
pub const EXTERNAL_ADDRESSES_MAX_ENTRIES: usize = 1024;
/// 单地址最多接受的 `port_hints` 数（超过截断并记 warning）。
pub const EXTERNAL_ADDRESS_MAX_PORT_HINTS: usize = 64;
/// 单地址最多接受的 `port_mappings` 数（超过截断并记 warning）。
pub const EXTERNAL_ADDRESS_MAX_PORT_MAPPINGS: usize = 64;

/// 外部地址类型闭集。
pub const EXTERNAL_ADDRESS_KINDS: &[&str] = &[
    "eip",
    "wan_ip",
    "eni_public_ip",
    "nat_public_ip",
    "load_balancer_vip",
    "unknown",
];

/// 共享属性闭集。
pub const ADDRESS_SHARING_VALUES: &[&str] = &["dedicated", "shared", "unknown"];

/// 地址族闭集（本期仅 IPv4）。
pub const EXTERNAL_ADDRESS_FAMILIES: &[&str] = &["v4"];

/// 端口映射协议闭集。
pub const PORT_MAPPING_PROTO_VALUES: &[&str] = &["tcp", "udp"];

/// 外部目标端口来源闭集（每个地址只取单一来源，不合并）。
pub const EXTERNAL_PORT_SOURCES: &[&str] = &["atlas_hint", "scan_cache", "scan_fresh"];

/// 外部端口扫描状态闭集（未扫描时省略整个 `scan`）。
pub const EXTERNAL_SCAN_STATES: &[&str] = &["cache_hit", "scanned", "partial", "failed", "pending"];

/// 外部目标终止归属判定闭集：确认到达本机 / 无法确认 / 未到达本机（无暴露）。
pub const EXTERNAL_TERMINATED_AT_HOST: &[&str] = &["confirmed", "unconfirmed", "not_exposed"];

/// 本机入站观测结论的固定 token；命中时用 `syn_from_<src_ip>:<src_port>` 前缀。
pub const EXTERNAL_LOCAL_INBOUND_TOKENS: &[&str] = &["not_observed", "unavailable"];
pub const EXTERNAL_LOCAL_INBOUND_SYN_PREFIX: &str = "syn_from_";

/// 外部目标本机入站 SYN 的归属依据闭集（与报告行 `inbound_match` token 一致）。
pub const EXTERNAL_INBOUND_MATCH_VALUES: &[&str] = &["source_tuple", "probe_marker", "legacy"];

/// 外部扫描策略的默认值（Center `[light]` 配置与 `external_target_policy` 共用口径）。
pub const EXTERNAL_SCAN_DEFAULT_TTL_SECONDS: u64 = 3600;
pub const EXTERNAL_SCAN_DEFAULT_MAX_ADDRESSES: usize = 16;
pub const EXTERNAL_SCAN_DEFAULT_MAX_PORTS_PER_ADDRESS: usize = 64;
pub const EXTERNAL_SCAN_DEFAULT_MAX_EXTERNAL_TARGETS: usize = 256;
pub const EXTERNAL_SCAN_DEFAULT_PORT_SCAN_ENABLED: bool = true;

/// 外部地址类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExternalAddressKind {
    Eip,
    WanIp,
    EniPublicIp,
    NatPublicIp,
    LoadBalancerVip,
    #[default]
    Unknown,
}

impl ExternalAddressKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Eip => "eip",
            Self::WanIp => "wan_ip",
            Self::EniPublicIp => "eni_public_ip",
            Self::NatPublicIp => "nat_public_ip",
            Self::LoadBalancerVip => "load_balancer_vip",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.trim() {
            "eip" => Self::Eip,
            "wan_ip" => Self::WanIp,
            "eni_public_ip" => Self::EniPublicIp,
            "nat_public_ip" => Self::NatPublicIp,
            "load_balancer_vip" => Self::LoadBalancerVip,
            "unknown" => Self::Unknown,
            _ => return None,
        })
    }
}

/// 共享属性（缺省 `unknown`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AddressSharing {
    Dedicated,
    Shared,
    #[default]
    Unknown,
}

impl AddressSharing {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dedicated => "dedicated",
            Self::Shared => "shared",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.trim() {
            "dedicated" => Self::Dedicated,
            "shared" => Self::Shared,
            "unknown" => Self::Unknown,
            _ => return None,
        })
    }

    /// 合并两条来源时取更保守的一方（`shared` > `unknown` > `dedicated`）。
    pub fn conservative(self, other: Self) -> Self {
        fn rank(sharing: AddressSharing) -> u8 {
            match sharing {
                AddressSharing::Dedicated => 0,
                AddressSharing::Unknown => 1,
                AddressSharing::Shared => 2,
            }
        }
        if rank(self) >= rank(other) {
            self
        } else {
            other
        }
    }
}

/// 地址族（本期仅 IPv4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum ExternalAddressFamily {
    #[serde(rename = "v4")]
    #[default]
    V4,
}

impl ExternalAddressFamily {
    pub const fn as_str(self) -> &'static str {
        "v4"
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "v4" => Some(Self::V4),
            _ => None,
        }
    }
}

/// 端口映射协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PortMappingProto {
    #[default]
    Tcp,
    Udp,
}

impl PortMappingProto {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            _ => None,
        }
    }
}

/// 端口映射提示（LB listener / NAT 规则；只作本机端口匹配提示，不是归属证明）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortMapping {
    pub proto: PortMappingProto,
    pub external_port: u16,
    pub internal_ip: String,
    pub internal_port: u16,
}

/// 一条外部地址。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalAddress {
    pub ip: String,
    #[serde(default)]
    pub family: ExternalAddressFamily,
    #[serde(default)]
    pub kind: ExternalAddressKind,
    #[serde(default)]
    pub sharing: AddressSharing,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_hints: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_mappings: Vec<PortMapping>,
}

/// 客户外部地址快照（`wist.external_addresses/v1`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalAddressSnapshot {
    pub schema: String,
    pub observed_at: String,
    #[serde(default)]
    pub addresses: Vec<ExternalAddress>,
}

/// Center → Light 的外部目标策略（`external_target_policy`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalTargetPolicy {
    #[serde(default = "default_external_scan_ttl_seconds")]
    pub scan_ttl_seconds: u64,
    #[serde(default = "default_external_max_addresses")]
    pub max_addresses: usize,
    #[serde(default = "default_external_max_ports_per_address")]
    pub max_ports_per_address: usize,
    #[serde(default = "default_external_max_external_targets")]
    pub max_external_targets: usize,
    #[serde(default = "default_external_port_scan_enabled")]
    pub port_scan_enabled: bool,
}

fn default_external_scan_ttl_seconds() -> u64 {
    EXTERNAL_SCAN_DEFAULT_TTL_SECONDS
}

fn default_external_max_addresses() -> usize {
    EXTERNAL_SCAN_DEFAULT_MAX_ADDRESSES
}

fn default_external_max_ports_per_address() -> usize {
    EXTERNAL_SCAN_DEFAULT_MAX_PORTS_PER_ADDRESS
}

fn default_external_max_external_targets() -> usize {
    EXTERNAL_SCAN_DEFAULT_MAX_EXTERNAL_TARGETS
}

fn default_external_port_scan_enabled() -> bool {
    EXTERNAL_SCAN_DEFAULT_PORT_SCAN_ENABLED
}

impl Default for ExternalTargetPolicy {
    fn default() -> Self {
        Self {
            scan_ttl_seconds: EXTERNAL_SCAN_DEFAULT_TTL_SECONDS,
            max_addresses: EXTERNAL_SCAN_DEFAULT_MAX_ADDRESSES,
            max_ports_per_address: EXTERNAL_SCAN_DEFAULT_MAX_PORTS_PER_ADDRESS,
            max_external_targets: EXTERNAL_SCAN_DEFAULT_MAX_EXTERNAL_TARGETS,
            port_scan_enabled: EXTERNAL_SCAN_DEFAULT_PORT_SCAN_ENABLED,
        }
    }
}

/// 单个地址的端口来源（闭集；每个地址只取单一来源）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalPortSource {
    AtlasHint,
    ScanCache,
    ScanFresh,
}

impl ExternalPortSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AtlasHint => "atlas_hint",
            Self::ScanCache => "scan_cache",
            Self::ScanFresh => "scan_fresh",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.trim() {
            "atlas_hint" => Self::AtlasHint,
            "scan_cache" => Self::ScanCache,
            "scan_fresh" => Self::ScanFresh,
            _ => return None,
        })
    }
}

/// 外部端口扫描状态（闭集；未扫描时省略整个 `scan`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalScanState {
    CacheHit,
    Scanned,
    Partial,
    Failed,
    Pending,
}

impl ExternalScanState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CacheHit => "cache_hit",
            Self::Scanned => "scanned",
            Self::Partial => "partial",
            Self::Failed => "failed",
            Self::Pending => "pending",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.trim() {
            "cache_hit" => Self::CacheHit,
            "scanned" => Self::Scanned,
            "partial" => Self::Partial,
            "failed" => Self::Failed,
            "pending" => Self::Pending,
            _ => return None,
        })
    }
}

/// 外部目标探测结果闭集（与既有 `TargetOutcome` 同口径）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExternalTargetOutcome {
    Reachable,
    Refused,
    Timeout,
    Unreachable,
    #[default]
    Unknown,
}

impl ExternalTargetOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reachable => "reachable",
            Self::Refused => "refused",
            Self::Timeout => "timeout",
            Self::Unreachable => "unreachable",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.trim() {
            "reachable" => Self::Reachable,
            "refused" => Self::Refused,
            "timeout" => Self::Timeout,
            "unreachable" => Self::Unreachable,
            "unknown" => Self::Unknown,
            _ => return None,
        })
    }
}

/// 单个外部地址的扫描摘要（`ProbeResult.external_targets[].scan`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalTargetScan {
    pub state: ExternalScanState,
    pub scanned_at: String,
    pub expires_at: String,
    pub open_ports_count: usize,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub detail: String,
}

/// 单个外部 `ip:port` 的探测结果（`ProbeResult.external_targets[].results[]`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalTargetResult {
    pub proto: String,
    #[serde(default)]
    pub family: ExternalAddressFamily,
    pub port: u16,
    pub outcome: ExternalTargetOutcome,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// 灯塔发起本次探测时使用的本地源端口（可选；用于本机入站 SYN 唯一归属）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_port: Option<u16>,
    pub started_at: String,
    pub finished_at: String,
}

/// 灯塔返回的外部地址探测单元（`ProbeResult.external_targets[]`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalTarget {
    pub ip: String,
    #[serde(default)]
    pub family: ExternalAddressFamily,
    #[serde(default)]
    pub kind: ExternalAddressKind,
    #[serde(default)]
    pub sharing: AddressSharing,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    pub port_source: ExternalPortSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan: Option<ExternalTargetScan>,
    /// 端口映射提示（仅作本机端口匹配提示，不是归属证明）；无映射时省略。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_mappings: Vec<PortMapping>,
    #[serde(default)]
    pub results: Vec<ExternalTargetResult>,
}

/// 快照解析结果：顶层校验通过后，逐条地址校验；坏条目跳过并记入 `warnings`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalAddressSnapshotParse {
    pub snapshot: ExternalAddressSnapshot,
    pub warnings: Vec<String>,
}

/// 解析并校验客户外部地址快照。
///
/// - 顶层（JSON 对象 / schema 字面量 / `observed_at` 非空 / `addresses` 为数组）不满足直接返回 `Err`；
/// - 逐条地址校验 IPv4、闭集、端口范围与数组上限：非法条目/子项跳过并记 warning，
///   不因单条坏数据拒绝整份快照；
/// - `addresses` 缺失按空列表处理。
pub fn parse_external_address_snapshot(
    bytes: &[u8],
) -> Result<ExternalAddressSnapshotParse, String> {
    let raw: Value =
        serde_json::from_slice(bytes).map_err(|err| format!("外部地址快照不是合法 JSON：{err}"))?;
    parse_external_address_value(raw)
}

/// 同 [`parse_external_address_snapshot`]，接收已解析的 JSON 值。
pub fn parse_external_address_value(raw: Value) -> Result<ExternalAddressSnapshotParse, String> {
    let object = raw
        .as_object()
        .ok_or_else(|| "外部地址快照必须是 JSON 对象".to_string())?;
    let schema = object
        .get("schema")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    if schema != EXTERNAL_ADDRESSES_SCHEMA_V1 {
        return Err(format!(
            "外部地址快照 schema 必须是 {EXTERNAL_ADDRESSES_SCHEMA_V1}，实际是 {schema:?}"
        ));
    }
    let observed_at = object
        .get("observed_at")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "外部地址快照 observed_at 必须是非空字符串".to_string())?
        .to_string();
    let mut warnings: Vec<String> = Vec::new();
    let raw_addresses = match object.get("addresses") {
        None | Some(Value::Null) => &[][..],
        Some(Value::Array(items)) => items.as_slice(),
        Some(_) => return Err("外部地址快照 addresses 必须是数组".to_string()),
    };
    let mut addresses = Vec::with_capacity(raw_addresses.len().min(EXTERNAL_ADDRESSES_MAX_ENTRIES));
    for (index, item) in raw_addresses.iter().enumerate() {
        if index >= EXTERNAL_ADDRESSES_MAX_ENTRIES {
            warnings.push(format!(
                "addresses 超过上限 {EXTERNAL_ADDRESSES_MAX_ENTRIES}，已忽略剩余条目"
            ));
            break;
        }
        match parse_external_address_entry(item) {
            Ok((address, entry_warnings)) => {
                for warning in entry_warnings {
                    warnings.push(format!("addresses[{index}]: {warning}"));
                }
                addresses.push(address);
            }
            Err(reason) => warnings.push(format!("addresses[{index}] 已跳过：{reason}")),
        }
    }
    Ok(ExternalAddressSnapshotParse {
        snapshot: ExternalAddressSnapshot {
            schema: EXTERNAL_ADDRESSES_SCHEMA_V1.to_string(),
            observed_at,
            addresses,
        },
        warnings,
    })
}

fn parse_external_address_entry(item: &Value) -> Result<(ExternalAddress, Vec<String>), String> {
    let object = item
        .as_object()
        .ok_or_else(|| "条目必须是 JSON 对象".to_string())?;
    let mut warnings = Vec::new();
    let raw_ip = object
        .get("ip")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "ip 必须是非空字符串".to_string())?;
    let ip: Ipv4Addr = raw_ip
        .parse()
        .map_err(|_| format!("ip {raw_ip:?} 不是合法 IPv4 地址"))?;
    let family = match object.get("family") {
        None | Some(Value::Null) => ExternalAddressFamily::V4,
        Some(value) => {
            let text = value
                .as_str()
                .ok_or_else(|| "family 必须是字符串".to_string())?;
            ExternalAddressFamily::parse(text).ok_or_else(|| {
                format!("family {text:?} 不在闭集 {EXTERNAL_ADDRESS_FAMILIES:?} 内")
            })?
        }
    };
    let kind = match object.get("kind") {
        None | Some(Value::Null) => ExternalAddressKind::Unknown,
        Some(value) => {
            let text = value
                .as_str()
                .ok_or_else(|| "kind 必须是字符串".to_string())?;
            ExternalAddressKind::parse(text)
                .ok_or_else(|| format!("kind {text:?} 不在闭集 {EXTERNAL_ADDRESS_KINDS:?} 内"))?
        }
    };
    let sharing = match object.get("sharing") {
        None | Some(Value::Null) => AddressSharing::Unknown,
        Some(value) => {
            let text = value
                .as_str()
                .ok_or_else(|| "sharing 必须是字符串".to_string())?;
            AddressSharing::parse(text)
                .ok_or_else(|| format!("sharing {text:?} 不在闭集 {ADDRESS_SHARING_VALUES:?} 内"))?
        }
    };
    let optional_text = |field: &str| -> Result<Option<String>, String> {
        match object.get(field) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) => {
                let text = text.trim();
                if text.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(text.to_string()))
                }
            }
            Some(_) => Err(format!("{field} 必须是字符串")),
        }
    };
    let provider = optional_text("provider")?;
    let external_ref = optional_text("external_ref")?;
    let mut port_hints = Vec::new();
    if let Some(raw_hints) = object.get("port_hints").filter(|value| !value.is_null()) {
        let items = raw_hints
            .as_array()
            .ok_or_else(|| "port_hints 必须是数组".to_string())?;
        for (index, value) in items.iter().enumerate() {
            if index >= EXTERNAL_ADDRESS_MAX_PORT_HINTS {
                warnings.push(format!(
                    "port_hints 超过上限 {EXTERNAL_ADDRESS_MAX_PORT_HINTS}，已忽略剩余项"
                ));
                break;
            }
            match parse_port_number(value) {
                Some(port) => port_hints.push(port),
                None => warnings.push(format!(
                    "port_hints[{index}] 非法（必须 1..=65535），已忽略"
                )),
            }
        }
        port_hints.sort_unstable();
        port_hints.dedup();
    }
    let mut port_mappings = Vec::new();
    if let Some(raw_mappings) = object.get("port_mappings").filter(|value| !value.is_null()) {
        let items = raw_mappings
            .as_array()
            .ok_or_else(|| "port_mappings 必须是数组".to_string())?;
        for (index, value) in items.iter().enumerate() {
            if index >= EXTERNAL_ADDRESS_MAX_PORT_MAPPINGS {
                warnings.push(format!(
                    "port_mappings 超过上限 {EXTERNAL_ADDRESS_MAX_PORT_MAPPINGS}，已忽略剩余项"
                ));
                break;
            }
            match parse_port_mapping(value) {
                Ok(mapping) => port_mappings.push(mapping),
                Err(reason) => {
                    warnings.push(format!("port_mappings[{index}] 已跳过：{reason}"));
                }
            }
        }
        port_mappings.sort_by(|left, right| {
            (
                left.proto.as_str(),
                left.external_port,
                left.internal_ip.as_str(),
                left.internal_port,
            )
                .cmp(&(
                    right.proto.as_str(),
                    right.external_port,
                    right.internal_ip.as_str(),
                    right.internal_port,
                ))
        });
        port_mappings.dedup();
    }
    Ok((
        ExternalAddress {
            ip: ip.to_string(),
            family,
            kind,
            sharing,
            provider,
            external_ref,
            port_hints,
            port_mappings,
        },
        warnings,
    ))
}

fn parse_port_number(value: &Value) -> Option<u16> {
    let port = value.as_u64()?;
    if (1..=65535).contains(&port) {
        Some(port as u16)
    } else {
        None
    }
}

fn parse_port_mapping(value: &Value) -> Result<PortMapping, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "条目必须是 JSON 对象".to_string())?;
    let proto_text = object
        .get("proto")
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or_else(|| "proto 必须是字符串".to_string())?;
    let proto = PortMappingProto::parse(proto_text)
        .ok_or_else(|| format!("proto {proto_text:?} 不在闭集 {PORT_MAPPING_PROTO_VALUES:?} 内"))?;
    let external_port = object
        .get("external_port")
        .and_then(parse_port_number)
        .ok_or_else(|| "external_port 必须是 1..=65535 的整数".to_string())?;
    let internal_ip_text = object
        .get("internal_ip")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "internal_ip 必须是非空字符串".to_string())?;
    let internal_ip: Ipv4Addr = internal_ip_text
        .parse()
        .map_err(|_| format!("internal_ip {internal_ip_text:?} 不是合法 IPv4 地址"))?;
    let internal_port = object
        .get("internal_port")
        .and_then(parse_port_number)
        .ok_or_else(|| "internal_port 必须是 1..=65535 的整数".to_string())?;
    Ok(PortMapping {
        proto,
        external_port,
        internal_ip: internal_ip.to_string(),
        internal_port,
    })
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

    #[test]
    fn external_address_snapshot_accepts_the_contract_shape() {
        let raw = serde_json::json!({
            "schema": "wist.external_addresses/v1",
            "observed_at": "2026-12-28T07:00:00Z",
            "addresses": [
                {
                    "ip": "203.0.113.10",
                    "family": "v4",
                    "kind": "eip",
                    "sharing": "dedicated",
                    "provider": "tencentcloud",
                    "external_ref": "eip-xxxx",
                    "port_hints": [443, 80, 443],
                    "port_mappings": [
                        { "proto": "tcp", "external_port": 443, "internal_ip": "10.0.0.5", "internal_port": 8443 }
                    ]
                }
            ]
        });
        let parsed = parse_external_address_value(raw).expect("snapshot");
        assert!(parsed.warnings.is_empty(), "{:?}", parsed.warnings);
        assert_eq!(parsed.snapshot.schema, EXTERNAL_ADDRESSES_SCHEMA_V1);
        assert_eq!(parsed.snapshot.observed_at, "2026-12-28T07:00:00Z");
        let address = &parsed.snapshot.addresses[0];
        assert_eq!(address.ip, "203.0.113.10");
        assert_eq!(address.family, ExternalAddressFamily::V4);
        assert_eq!(address.kind, ExternalAddressKind::Eip);
        assert_eq!(address.sharing, AddressSharing::Dedicated);
        assert_eq!(address.provider.as_deref(), Some("tencentcloud"));
        assert_eq!(address.external_ref.as_deref(), Some("eip-xxxx"));
        assert_eq!(address.port_hints, vec![80, 443]);
        assert_eq!(address.port_mappings.len(), 1);
        assert_eq!(address.port_mappings[0].proto, PortMappingProto::Tcp);
        assert_eq!(address.port_mappings[0].external_port, 443);
        assert_eq!(address.port_mappings[0].internal_ip, "10.0.0.5");
        assert_eq!(address.port_mappings[0].internal_port, 8443);
    }

    #[test]
    fn external_address_snapshot_rejects_bad_top_level() {
        for bad in [
            b"not-json".as_slice(),
            br#"[]"#.as_slice(),
            br#"{"schema":"wist.external_addresses/v2","observed_at":"2026-12-28T07:00:00Z","addresses":[]}"#.as_slice(),
            br#"{"schema":"wist.external_addresses/v1","observed_at":"","addresses":[]}"#.as_slice(),
            br#"{"schema":"wist.external_addresses/v1","observed_at":"2026-12-28T07:00:00Z","addresses":{}}"#.as_slice(),
        ] {
            assert!(parse_external_address_snapshot(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn external_address_snapshot_allows_empty_and_missing_addresses() {
        let empty = parse_external_address_snapshot(
            br#"{"schema":"wist.external_addresses/v1","observed_at":"2026-12-28T07:00:00Z","addresses":[]}"#,
        )
        .expect("empty");
        assert!(empty.snapshot.addresses.is_empty());
        assert!(empty.warnings.is_empty());

        let missing = parse_external_address_snapshot(
            br#"{"schema":"wist.external_addresses/v1","observed_at":"2026-12-28T07:00:00Z"}"#,
        )
        .expect("missing addresses");
        assert!(missing.snapshot.addresses.is_empty());
    }

    #[test]
    fn external_address_snapshot_skips_bad_entries_with_warnings() {
        let raw = serde_json::json!({
            "schema": "wist.external_addresses/v1",
            "observed_at": "2026-12-28T07:00:00Z",
            "addresses": [
                { "ip": "2001:db8::1", "family": "v4", "kind": "eip" },
                { "ip": "203.0.113.20", "family": "v6", "kind": "eip" },
                { "ip": "203.0.113.30", "kind": "bogus" },
                { "ip": "203.0.113.40", "sharing": "sometimes" },
                {
                    "ip": "203.0.113.50",
                    "kind": "wan_ip",
                    "port_hints": [0, 65536, 22],
                    "port_mappings": [
                        { "proto": "tcp", "external_port": 70000, "internal_ip": "10.0.0.1", "internal_port": 80 },
                        { "proto": "sctp", "external_port": 80, "internal_ip": "10.0.0.1", "internal_port": 8080 },
                        { "proto": "tcp", "external_port": 80, "internal_ip": "bad", "internal_port": 8080 },
                        { "proto": "udp", "external_port": 53, "internal_ip": "10.0.0.2", "internal_port": 5353 }
                    ]
                },
                { "ip": "203.0.113.60" }
            ]
        });
        let parsed = parse_external_address_value(raw).expect("snapshot");
        assert_eq!(parsed.snapshot.addresses.len(), 2);
        let wan = &parsed.snapshot.addresses[0];
        assert_eq!(wan.ip, "203.0.113.50");
        assert_eq!(wan.kind, ExternalAddressKind::WanIp);
        assert_eq!(wan.sharing, AddressSharing::Unknown);
        assert_eq!(wan.port_hints, vec![22]);
        assert_eq!(wan.port_mappings.len(), 1);
        assert_eq!(wan.port_mappings[0].proto, PortMappingProto::Udp);
        assert_eq!(wan.port_mappings[0].internal_port, 5353);
        let bare = &parsed.snapshot.addresses[1];
        assert_eq!(bare.ip, "203.0.113.60");
        assert_eq!(bare.kind, ExternalAddressKind::Unknown);
        // 4 条坏条目 + 2 条 port_hints 坏项 + 3 条 port_mappings 坏项。
        assert_eq!(parsed.warnings.len(), 9, "{:?}", parsed.warnings);
        assert!(parsed.warnings.iter().any(|w| w.contains("addresses[0]")));
        assert!(parsed.warnings.iter().any(|w| w.contains("port_hints[0]")));
    }

    #[test]
    fn external_address_snapshot_truncates_arrays_with_warnings() {
        let hints: Vec<u16> = (1..=(EXTERNAL_ADDRESS_MAX_PORT_HINTS as u16 + 1)).collect();
        let entries: Vec<serde_json::Value> = (0..(EXTERNAL_ADDRESSES_MAX_ENTRIES + 1))
            .map(|index| {
                let octet_a = (index / 250 + 1) as u8;
                let octet_d = (index % 250 + 1) as u8;
                serde_json::json!({ "ip": format!("203.0.{octet_a}.{octet_d}") })
            })
            .collect();
        let raw = serde_json::json!({
            "schema": "wist.external_addresses/v1",
            "observed_at": "2026-12-28T07:00:00Z",
            "addresses": [{
                "ip": "203.0.113.10",
                "port_hints": hints,
            }]
        });
        let parsed = parse_external_address_value(raw).expect("snapshot");
        assert_eq!(
            parsed.snapshot.addresses[0].port_hints.len(),
            EXTERNAL_ADDRESS_MAX_PORT_HINTS
        );
        assert!(
            parsed
                .warnings
                .iter()
                .any(|w| w.contains("port_hints 超过上限"))
        );

        let many = serde_json::json!({
            "schema": "wist.external_addresses/v1",
            "observed_at": "2026-12-28T07:00:00Z",
            "addresses": entries
        });
        let parsed = parse_external_address_value(many).expect("many");
        assert_eq!(
            parsed.snapshot.addresses.len(),
            EXTERNAL_ADDRESSES_MAX_ENTRIES
        );
        assert!(
            parsed
                .warnings
                .iter()
                .any(|w| w.contains("addresses 超过上限"))
        );
    }

    #[test]
    fn external_target_policy_defaults_and_serde_shape() {
        let policy = ExternalTargetPolicy::default();
        assert_eq!(policy.scan_ttl_seconds, 3600);
        assert_eq!(policy.max_addresses, 16);
        assert_eq!(policy.max_ports_per_address, 64);
        assert_eq!(policy.max_external_targets, 256);
        assert!(policy.port_scan_enabled);
        let json = serde_json::to_value(&policy).expect("json");
        assert_eq!(
            json,
            serde_json::json!({
                "scan_ttl_seconds": 3600,
                "max_addresses": 16,
                "max_ports_per_address": 64,
                "max_external_targets": 256,
                "port_scan_enabled": true
            })
        );
        // 缺省字段回落默认值；旧 payload 可解码。
        let decoded: ExternalTargetPolicy =
            serde_json::from_value(serde_json::json!({ "max_external_targets": 8 }))
                .expect("decode");
        assert_eq!(decoded.max_external_targets, 8);
        assert_eq!(decoded.scan_ttl_seconds, 3600);
        assert_eq!(
            AddressSharing::Dedicated.conservative(AddressSharing::Shared),
            AddressSharing::Shared
        );
        assert_eq!(
            AddressSharing::Shared.conservative(AddressSharing::Unknown),
            AddressSharing::Shared
        );
    }

    #[test]
    fn external_address_snapshot_serializes_minimal_shape_and_round_trips() {
        let parsed = parse_external_address_value(serde_json::json!({
            "schema": "wist.external_addresses/v1",
            "observed_at": "2026-12-28T07:00:00Z",
            "addresses": [{ "ip": "203.0.113.7" }]
        }))
        .expect("snapshot");
        let value = serde_json::to_value(&parsed.snapshot).expect("json");
        assert_eq!(
            value,
            serde_json::json!({
                "schema": "wist.external_addresses/v1",
                "observed_at": "2026-12-28T07:00:00Z",
                "addresses": [{
                    "ip": "203.0.113.7",
                    "family": "v4",
                    "kind": "unknown",
                    "sharing": "unknown"
                }]
            }),
            "空的可选字段必须省略"
        );
        let decoded: ExternalAddressSnapshot = serde_json::from_value(value).expect("decode");
        assert_eq!(decoded, parsed.snapshot);
    }

    #[test]
    fn external_address_snapshot_allows_null_addresses_and_skips_malformed_fields() {
        let null_addresses = parse_external_address_value(serde_json::json!({
            "schema": "wist.external_addresses/v1",
            "observed_at": "2026-12-28T07:00:00Z",
            "addresses": null
        }))
        .expect("null addresses");
        assert!(null_addresses.snapshot.addresses.is_empty());
        assert!(null_addresses.warnings.is_empty());

        let parsed = parse_external_address_value(serde_json::json!({
            "schema": "wist.external_addresses/v1",
            "observed_at": "2026-12-28T07:00:00Z",
            "addresses": [
                { "ip": "203.0.113.1", "provider": 7 },
                { "ip": "203.0.113.2", "port_hints": "443" },
                { "ip": "203.0.113.3", "port_mappings": {} },
                {
                    "ip": "203.0.113.4",
                    "kind": "load_balancer_vip",
                    "sharing": "shared",
                    "port_mappings": [
                        { "proto": "tcp", "external_port": 443, "internal_ip": "10.0.0.2", "internal_port": 8443 },
                        { "proto": "tcp", "external_port": 443, "internal_ip": "10.0.0.1", "internal_port": 8443 },
                        { "proto": "tcp", "external_port": 443, "internal_ip": "10.0.0.2", "internal_port": 8443 }
                    ]
                }
            ]
        }))
        .expect("snapshot");
        assert_eq!(parsed.snapshot.addresses.len(), 1, "坏字段条目必须跳过");
        let kept = &parsed.snapshot.addresses[0];
        assert_eq!(kept.ip, "203.0.113.4");
        assert_eq!(kept.kind, ExternalAddressKind::LoadBalancerVip);
        assert_eq!(kept.sharing, AddressSharing::Shared);
        assert_eq!(kept.port_mappings.len(), 2, "重复映射去重");
        assert_eq!(
            kept.port_mappings
                .iter()
                .map(|mapping| mapping.internal_ip.as_str())
                .collect::<Vec<_>>(),
            vec!["10.0.0.1", "10.0.0.2"],
            "映射按 (proto, external_port, internal_ip, internal_port) 排序"
        );
        assert_eq!(parsed.warnings.len(), 3, "{:?}", parsed.warnings);
    }

    #[test]
    fn external_address_closed_sets_are_unique_and_match_their_parsers() {
        for (list, parse, as_str) in [
            (
                EXTERNAL_ADDRESS_KINDS,
                (|s: &str| ExternalAddressKind::parse(s).map(ExternalAddressKind::as_str))
                    as fn(&str) -> Option<&'static str>,
                "kind",
            ),
            (
                ADDRESS_SHARING_VALUES,
                (|s: &str| AddressSharing::parse(s).map(AddressSharing::as_str))
                    as fn(&str) -> Option<&'static str>,
                "sharing",
            ),
            (
                EXTERNAL_ADDRESS_FAMILIES,
                (|s: &str| ExternalAddressFamily::parse(s).map(ExternalAddressFamily::as_str))
                    as fn(&str) -> Option<&'static str>,
                "family",
            ),
            (
                PORT_MAPPING_PROTO_VALUES,
                (|s: &str| PortMappingProto::parse(s).map(PortMappingProto::as_str))
                    as fn(&str) -> Option<&'static str>,
                "proto",
            ),
        ] {
            let unique: std::collections::BTreeSet<&str> = list.iter().copied().collect();
            assert_eq!(unique.len(), list.len(), "{as_str} 闭集不能重复");
            for value in list {
                assert_eq!(parse(value), Some(*value), "{as_str}: {value}");
            }
            assert!(parse("__nope__").is_none(), "{as_str} 不接受闭集外值");
        }
    }

    #[test]
    fn external_target_closed_sets_are_unique_and_match_their_parsers() {
        for (list, parse, label) in [
            (
                EXTERNAL_PORT_SOURCES,
                (|s: &str| ExternalPortSource::parse(s).map(ExternalPortSource::as_str))
                    as fn(&str) -> Option<&'static str>,
                "port_source",
            ),
            (
                EXTERNAL_SCAN_STATES,
                (|s: &str| ExternalScanState::parse(s).map(ExternalScanState::as_str))
                    as fn(&str) -> Option<&'static str>,
                "scan_state",
            ),
            (
                crate::extended_fact::REACHABILITY_OUTCOMES,
                (|s: &str| ExternalTargetOutcome::parse(s).map(ExternalTargetOutcome::as_str))
                    as fn(&str) -> Option<&'static str>,
                "outcome",
            ),
        ] {
            let unique: std::collections::BTreeSet<&str> = list.iter().copied().collect();
            assert_eq!(unique.len(), list.len(), "{label} 闭集不能重复");
            for value in list {
                assert_eq!(parse(value), Some(*value), "{label}: {value}");
            }
            assert!(parse("__nope__").is_none(), "{label} 不接受闭集外值");
        }
        assert_eq!(
            EXTERNAL_TERMINATED_AT_HOST,
            &["confirmed", "unconfirmed", "not_exposed"]
        );
        assert_eq!(
            EXTERNAL_LOCAL_INBOUND_TOKENS,
            &["not_observed", "unavailable"]
        );
    }

    #[test]
    fn external_target_wire_shape_round_trips() {
        let raw = serde_json::json!({
            "ip": "203.0.113.10",
            "family": "v4",
            "kind": "eip",
            "sharing": "dedicated",
            "provider": "tencentcloud",
            "external_ref": "eip-xxxx",
            "port_source": "scan_fresh",
            "scan": {
                "state": "scanned",
                "scanned_at": "2026-12-28T07:40:00Z",
                "expires_at": "2026-12-28T08:40:00Z",
                "open_ports_count": 1,
                "truncated": false,
                "detail": ""
            },
            "results": [{
                "proto": "tcp",
                "family": "v4",
                "port": 443,
                "outcome": "reachable",
                "latency_ms": 3,
                "source_port": 51234,
                "started_at": "2026-12-28T07:42:55.120Z",
                "finished_at": "2026-12-28T07:42:55.123Z"
            }]
        });
        let target: ExternalTarget = serde_json::from_value(raw.clone()).expect("decode");
        assert_eq!(target.port_source, ExternalPortSource::ScanFresh);
        assert_eq!(target.kind, ExternalAddressKind::Eip);
        assert_eq!(target.sharing, AddressSharing::Dedicated);
        assert_eq!(target.results[0].outcome, ExternalTargetOutcome::Reachable);
        assert_eq!(target.results[0].port, 443);
        assert_eq!(target.results[0].source_port, Some(51234));
        assert_eq!(serde_json::to_value(&target).expect("encode"), raw);

        let bare: ExternalTarget = serde_json::from_value(serde_json::json!({
            "ip": "203.0.113.11",
            "port_source": "atlas_hint"
        }))
        .expect("bare target");
        assert!(bare.scan.is_none());
        assert!(bare.results.is_empty());
        assert_eq!(bare.kind, ExternalAddressKind::Unknown);

        // port_mappings 为可选追加字段；有值可往返，未知键整份拒收。
        let with_mappings: ExternalTarget = serde_json::from_value(serde_json::json!({
            "ip": "203.0.113.10",
            "port_source": "atlas_hint",
            "port_mappings": [{
                "proto": "tcp",
                "external_port": 443,
                "internal_ip": "10.0.0.5",
                "internal_port": 8443
            }]
        }))
        .expect("target with mappings");
        assert_eq!(with_mappings.port_mappings.len(), 1);
        assert_eq!(with_mappings.port_mappings[0].internal_port, 8443);
        let mut unknown = raw.clone();
        unknown
            .as_object_mut()
            .expect("object")
            .insert("extra".to_string(), serde_json::json!(1));
        assert!(
            serde_json::from_value::<ExternalTarget>(unknown).is_err(),
            "ExternalTarget 未知键必须拒收"
        );
    }

    #[test]
    fn address_sharing_conservative_matrix_is_total_and_commutative() {
        let all = [
            AddressSharing::Dedicated,
            AddressSharing::Unknown,
            AddressSharing::Shared,
        ];
        for left in all {
            for right in all {
                let merged = left.conservative(right);
                assert_eq!(merged, right.conservative(left), "可交换");
                assert_eq!(merged.conservative(left), merged, "幂等");
            }
        }
        assert_eq!(
            AddressSharing::Dedicated.conservative(AddressSharing::Unknown),
            AddressSharing::Unknown
        );
        assert_eq!(
            AddressSharing::Unknown.conservative(AddressSharing::Dedicated),
            AddressSharing::Unknown
        );
        assert_eq!(
            AddressSharing::Dedicated.conservative(AddressSharing::Shared),
            AddressSharing::Shared
        );
        assert_eq!(
            AddressSharing::Shared.conservative(AddressSharing::Shared),
            AddressSharing::Shared
        );
    }
}
