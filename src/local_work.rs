//! agentd 上报的**本机工作内容视图**（`state/work.json` 的同形子集）。
//!
//! 为什么要有它：网关知道自己**授权**了什么（`StandingWork.spec`），但那不等于「agent 真的在采
//! 哪些文件」—— 本机配置里手工加的输入、工作被暂停、某条来源今天接不接得了，都只有 agent 自己
//! 知道。`state/work.json` 就是这份本机事实，但它只落在目标机上；把它的**必要子集**随状态上报
//! 带上来，页面上才能回答「这台机器现在到底在干什么」。
//!
//! 刻意**不带**工作内容（`units`）：那是网关发下去的，网关自己有 —— 本机再抄一份只会诱使人拿它
//! 当第二份真相（与 `state_store::work` 的取舍一致）。

use serde::{Deserialize, Serialize};

/// 本机一条**采集任务**：一个任务 id 盯一个路径。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Protocol")]
#[serde(deny_unknown_fields)]
pub struct AgentLocalTask {
    /// 任务 id：同时是本机 `state/logs/file_inputs/<input_id>/` 与 spool 的目录名。
    pub input_id: String,
    /// 盯的文件路径（今天只实现显式绝对路径）。
    pub path: String,
    /// `head` | `tail`：起读位置。授权采集一律 `tail`（不重放历史）。
    pub startup_position: String,
}

/// 一个采集面的**采集结果**（agentd 本机观测，随工作视图上报）。
///
/// 为什么需要它：`status` / `acknowledged_version` / `tasks` 只能回答「工作收到没、
/// 准备采哪些文件」，回答不了「**到底采成没采成**」—— 文件不存在、没权限、导出器没装、
/// 指标目标全部失败，都不会改变前三个字段。
///
/// 旧 agentd 的 `status` / `detail` 兼容字段已从类型上删除；反序列化仍接受旧报文
/// 并映射到本模型（见 `Deserialize` 实现）。
///
/// **模型是多字段、正变的**（不要把它们折回单一状态）：
///   · [`prerequisites`](Self::prerequisites)：前置条件是否具备（工具 / 依赖 / 来源 / 目标）；
///   · [`result`](Self::result)：执行结果（成功 / 部分 / 失败 / 取消 / 待定）；
///   · [`reasons`](Self::reasons)：为什么不是成功（结构化，不参与判定）。
///
/// 判定规则见 wist-agentd `docs/design/collection-status.md`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Protocol")]
pub struct AgentLocalCollection {
    /// 前置条件：见 [`collection_prerequisites`]。
    #[serde(default)]
    pub prerequisites: String,
    /// 执行结果：见 [`collection_result`]。
    #[serde(default)]
    pub result: String,
    /// 原因（有序，页面按顺序展示）。
    #[serde(default)]
    pub reasons: Vec<CollectionReason>,
    /// 本机时钟：得出这个结论的那一轮采集。
    pub observed_at: String,
    /// 指标类采集的**逐目标结果**；日志类为空。
    ///
    /// 与 `result` / `reasons` 的分工：那两项是按**采集面**聚合的，回答不了
    /// 「这台实例到底采没采上」。网关按 `target_ref` 把结果 join 回关键服务实例。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<AgentLocalCollectionTarget>,
}

impl<'de> Deserialize<'de> for AgentLocalCollection {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // 旧 agentd 仍会带 `status` / `detail`：接收它们并把旧状态映射到新模型，
        // 但新类型不再携带/写出这两个兼容字段。
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            #[serde(default)]
            prerequisites: String,
            #[serde(default)]
            result: String,
            #[serde(default)]
            reasons: Vec<CollectionReason>,
            observed_at: String,
            #[serde(default)]
            targets: Vec<AgentLocalCollectionTarget>,
            #[serde(default)]
            status: String,
            #[serde(default)]
            #[allow(dead_code)]
            detail: String,
        }
        let wire = Wire::deserialize(deserializer)?;
        let mut prerequisites = wire.prerequisites;
        let mut result = wire.result;
        if result.trim().is_empty()
            && !wire.status.trim().is_empty()
            && let Some((legacy_prereq, legacy_result)) = legacy_status_to_result(&wire.status)
        {
            if prerequisites.trim().is_empty() {
                prerequisites = legacy_prereq.to_string();
            }
            result = legacy_result.to_string();
        }
        Ok(Self {
            prerequisites,
            result,
            reasons: wire.reasons,
            observed_at: wire.observed_at,
            targets: wire.targets,
        })
    }
}

/// 旧 agentd `status` → 新模型 `(prerequisites, result)`（只在读取旧上报时使用）。
fn legacy_status_to_result(status: &str) -> Option<(&'static str, &'static str)> {
    Some(match status.trim() {
        "ok" => (collection_prerequisites::READY, collection_result::SUCCESS),
        "degraded" => (collection_prerequisites::READY, collection_result::PARTIAL),
        "failed" => (collection_prerequisites::READY, collection_result::FAILURE),
        "paused" => (
            collection_prerequisites::READY,
            collection_result::CANCELLED,
        ),
        "" => return None,
        // `unknown` / 未来未知取值按“未观测”处理，不拒收旧上报。
        _ => (collection_prerequisites::READY, collection_result::PENDING),
    })
}

/// 单个采集目标的采集结果（指标类采集才有）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Protocol")]
#[serde(deny_unknown_fields)]
pub struct AgentLocalCollectionTarget {
    /// 采集器眼里的目标身份：`postgres:127.0.0.1:55432` / `postgres:container-<id>`。
    pub target_ref: String,
    /// 资源引用（与目标视图一致）；旧采集器可能为空。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resource_ref: String,
    /// `succeeded` | `failed` | `pending`（采集器原样给的）。
    pub status: String,
    /// 失败原因；只有失败时通常才有。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// 一条采集原因：不参与状态判定，只回答「为什么」。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Protocol")]
#[serde(deny_unknown_fields)]
pub struct CollectionReason {
    /// 见 [`collection_reason_kind`]。
    pub kind: String,
    /// 具体对象：工具名 / 输入 id / 指标域。
    #[serde(default)]
    pub subject: String,
    /// 人看的说明。
    #[serde(default)]
    pub detail: String,
}

impl CollectionReason {
    /// 校验原因码在 canonical 闭集内。
    pub fn validate(&self) -> Result<(), String> {
        if !collection_reason_kind::is_valid(&self.kind) {
            return Err(format!(
                "CollectionReason.kind {:?} 不在 canonical 闭集",
                self.kind
            ));
        }
        Ok(())
    }
}

impl AgentLocalCollectionTarget {
    /// 校验逐目标结果字段。
    pub fn validate(&self) -> Result<(), String> {
        if self.target_ref.trim().is_empty() {
            return Err("AgentLocalCollectionTarget.target_ref 不能为空".to_string());
        }
        if !collection_target_status::is_valid(&self.status) {
            return Err(format!(
                "AgentLocalCollectionTarget.status {:?} 不在闭集 {:?}",
                self.status,
                collection_target_status::ALL
            ));
        }
        Ok(())
    }
}

impl AgentLocalCollection {
    /// 校验运行时结果模型：空值仅在未知/过渡期允许；非空必须在闭集内。
    pub fn validate(&self) -> Result<(), String> {
        if !self.prerequisites.trim().is_empty()
            && !collection_prerequisites::is_valid(&self.prerequisites)
        {
            return Err(format!(
                "AgentLocalCollection.prerequisites {:?} 不在闭集 {:?}",
                self.prerequisites,
                collection_prerequisites::ALL
            ));
        }
        if !self.result.trim().is_empty() && !collection_result::is_valid(&self.result) {
            return Err(format!(
                "AgentLocalCollection.result {:?} 不在闭集 {:?}",
                self.result,
                collection_result::ALL
            ));
        }
        for reason in &self.reasons {
            reason.validate()?;
        }
        for target in &self.targets {
            target.validate()?;
        }
        Ok(())
    }
}

/// [`AgentLocalCollection::prerequisites`] 的取值（闭集）。
pub mod collection_prerequisites {
    /// 工具、依赖、来源、目标都已具备。
    pub const READY: &str = "ready";
    /// 至少一个必备条件缺失；具体原因见 `reasons`。
    pub const BLOCKED: &str = "blocked";

    pub const ALL: &[&str] = &[READY, BLOCKED];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value.trim())
    }
}

/// [`AgentLocalCollection::result`] 的取值（闭集）。
pub mod collection_result {
    /// 尝试过的单元全部成功，且没有软缺陷。
    pub const SUCCESS: &str = "success";
    /// 有内容采到，但部分单元失败/被阻塞，或有软缺陷（如截断）。
    pub const PARTIAL: &str = "partial";
    /// 尝试过但全部失败，或结构性错误（参数解析失败 / 零单元）。
    pub const FAILURE: &str = "failure";
    /// 未执行：工作暂停 / 上送关闸 / 前置条件不满足。
    pub const CANCELLED: &str = "cancelled";
    /// 还没有可判定的观测（首轮未完成）；不是错误，也不是取消。
    pub const PENDING: &str = "pending";

    pub const ALL: &[&str] = &[SUCCESS, PARTIAL, FAILURE, CANCELLED, PENDING];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value.trim())
    }
}

/// [`AgentLocalCollectionTarget::status`] 的取值（闭集）。
pub mod collection_target_status {
    pub const SUCCEEDED: &str = "succeeded";
    pub const FAILED: &str = "failed";
    pub const PENDING: &str = "pending";
    pub const ALL: &[&str] = &[SUCCEEDED, FAILED, PENDING];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value.trim())
    }
}

/// [`CollectionReason::kind`] 的取值（闭集；D10 单一 canonical 闭集）。
///
/// 同时覆盖运行时（agentd 观测）与预检/选中排除（gateway 展开）：后者经同一闭集
/// 进入前端/接口，不再另造同义词。
pub mod collection_reason_kind {
    pub const MISSING_TOOL: &str = "missing_tool";
    pub const MISSING_DEPENDENCY: &str = "missing_dependency";
    pub const SOURCE_NOT_READY: &str = "source_not_ready";
    pub const TARGET_NOT_READY: &str = "target_not_ready";
    pub const PERMISSION: &str = "permission";
    pub const MISSING_INPUT: &str = "missing_input";
    pub const RUN_FAILED: &str = "run_failed";
    pub const UNSUPPORTED: &str = "unsupported";
    pub const TRUNCATED: &str = "truncated";
    pub const INVALID_SPEC: &str = "invalid_spec";
    pub const NO_UNITS: &str = "no_units";
    pub const NO_CONTENT: &str = "no_content";
    pub const INCOMPLETE_DATA: &str = "incomplete_data";
    pub const PAUSED: &str = "paused";
    pub const STANDBY: &str = "standby";
    pub const METRIC_PARTIAL: &str = "metric_partial";
    /// 这个采集域**本轮一个目标都没有**，而且本机也说不出原因（如这台机器上没跑容器）。
    ///
    /// 与 [`TARGET_NOT_READY`] 的分界：那是「该采而采不了」（有目标但没结果，或者有目标
    /// 却一个都没选出来 —— 后者本机一定带得出原因）；这里是「本来就没有」，不算阻塞项，
    /// 不得把整个面拉成 `partial`。
    pub const NO_TARGETS: &str = "no_targets";

    /// **WEC / 审计策略未开启**：通道读得到、权限也够，但目标事件**根本不会被产生**。
    ///
    /// 与 [`NO_CONTENT`] 的分界：那是"这一轮没有"，这是"永远不会有"。Windows 的
    /// Security 通道在默认审计策略下就是这样——把它报成 `no_content`，现场会得出
    /// "这台机器很干净"的相反结论。
    pub const AUDIT_POLICY_OFF: &str = "audit_policy_off";
    /// **通道不存在**：角色未安装 / 镜像被裁剪 / 通道名拼错。
    ///
    /// 与 [`NO_CONTENT`]、[`PERMISSION`] 是三个不同结论：通道在但没有事件、通道在但没有权限、
    /// 通道根本不在。混成一个值，排障第一步就会走错方向。
    pub const CHANNEL_MISSING: &str = "channel_missing";
    /// **进程受保护（PPL）**：连 LocalSystem 也打不开句柄（Defender、LSA 等）。
    ///
    /// 与 [`PERMISSION`] 的分界：那是"提权就能读"，这是"永远读不到"。并成 `permission`
    /// 会让现场一遍遍尝试加权限。
    pub const PROTECTED_PROCESS: &str = "protected_process";
    /// **通道被关闭**：通道存在、权限也够，但管理员把它关了。
    ///
    /// 与 [`CHANNEL_MISSING`] 的分界：那是"通道不在"（装角色），这是"通道在但关着"
    /// （改配置）。与 [`NO_CONTENT`] 的分界同 [`AUDIT_POLICY_OFF`]：关着的通道只回空集，
    /// 与"这段时间没有事件"看起来一模一样。
    pub const CHANNEL_DISABLED: &str = "channel_disabled";
    /// **共享冲突**：文件被写方以独占方式打开（`ERROR_SHARING_VIOLATION` = 32）。
    ///
    /// 与 [`PERMISSION`]（`ERROR_ACCESS_DENIED` = 5）是**不同错误码**：前者要请对方放开共享，
    /// 后者要提权。混用会让排障方向完全反过来。
    pub const SHARING_VIOLATION: &str = "sharing_violation";

    // ── 预检 / 选中排除（D10 canonical，非运行时观测）─────────────────────
    /// 该面的单元还没 `active`（策展进度问题，不是本机失败）。
    pub const COLLECT_NOT_READY: &str = "collect_not_ready";
    /// 本机 agentd 版本低于单元要求的最低版本。
    pub const AGENT_TOO_OLD: &str = "agent_too_old";
    /// 本机 agentd 版本高于单元声明的最高版本（旧单元只服务旧 agent）。
    pub const AGENT_TOO_NEW: &str = "agent_too_new";
    /// `match` 条件判为不满足（本机确实不需要/没有）。
    pub const MATCH_UNSATISFIED: &str = "match_unsatisfied";
    /// 事实没采到，无法判定（未探测 ≠ 不满足）。
    pub const FACT_NOT_COLLECTED: &str = "fact_not_collected";
    /// 路径/文件不可读（权限不足/探测为不可读）。
    pub const UNREADABLE: &str = "unreadable";
    /// 服务存在，但未解析到可用日志目录/来源。
    pub const SOURCE_NOT_RESOLVED: &str = "source_not_resolved";

    pub const ALL: &[&str] = &[
        MISSING_TOOL,
        MISSING_DEPENDENCY,
        SOURCE_NOT_READY,
        TARGET_NOT_READY,
        PERMISSION,
        MISSING_INPUT,
        RUN_FAILED,
        UNSUPPORTED,
        TRUNCATED,
        INVALID_SPEC,
        NO_UNITS,
        NO_CONTENT,
        INCOMPLETE_DATA,
        PAUSED,
        STANDBY,
        METRIC_PARTIAL,
        NO_TARGETS,
        AUDIT_POLICY_OFF,
        CHANNEL_MISSING,
        CHANNEL_DISABLED,
        PROTECTED_PROCESS,
        SHARING_VIOLATION,
        COLLECT_NOT_READY,
        AGENT_TOO_OLD,
        AGENT_TOO_NEW,
        MATCH_UNSATISFIED,
        FACT_NOT_COLLECTED,
        UNREADABLE,
        SOURCE_NOT_RESOLVED,
    ];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value.trim())
    }
}

/// 一份**常驻工作**在本机的样子。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Protocol")]
#[serde(deny_unknown_fields)]
pub struct AgentLocalStandingWork {
    pub work_id: String,
    /// 采集面（`CollectionFamily`）。
    pub family: String,
    /// `active` | `paused`（被撤回 / 被取代的不算「我手里的工作」）。
    pub status: String,
    /// 网关的期望版本。
    pub plan_version: i64,
    /// 我回报过的版本；`None` = 还没回报（网关那边看到的就是漂移）。
    #[serde(default)]
    pub acknowledged_version: Option<i64>,
    pub effective_from: String,
    /// 折算成的本机采集任务（指标类工作没有任务）。
    #[serde(default)]
    pub tasks: Vec<AgentLocalTask>,
    /// 本机对这份工作的**采集结果**。
    ///
    /// `None` = 旧版 agentd 没报（或还没跑过一轮采集）—— 与 `unknown` 不同：
    /// 前者是「本机根本不说」，后者是「说了，但还没有可判定的观测」。
    ///
    /// 部署顺序：**gateway 先于 agentd** —— 父结构是 `deny_unknown_fields`，
    /// 旧网关遇到新字段会直接解析失败（与本文件其他新增字段同一条规则）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection: Option<AgentLocalCollection>,
}

/// 一件**一次性工作**在本机的样子。
///
/// 两个状态轴分开：`status` 是**网关侧**的派发状态（dispatched / accepted / …），`execution` 是
/// **本机执行状态**（现在一律 `unexecuted`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Protocol")]
#[serde(deny_unknown_fields)]
pub struct AgentLocalOneShotWork {
    pub work_id: String,
    /// 动作面：upgrade / snapshot / exec / …。
    pub action: String,
    pub status: String,
    /// `unexecuted`（本机尚未执行）。
    pub execution: String,
    pub scheduled_at: String,
    pub deadline_at: String,
    pub timeout_seconds: i64,
}

/// agentd 上报的**本机工作视图**。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Protocol")]
#[serde(deny_unknown_fields)]
pub struct AgentLocalWork {
    /// 这份视图是什么时候算出来的（**本机时钟**）。
    pub recorded_at: String,
    /// 溯源：本视图对应网关的授权序号。**不是授权副本** —— 只用来把本机视图与网关那一版对上号。
    pub gateway_sequence: i64,
    /// 手里生效或暂停的常驻工作。
    #[serde(default)]
    pub standing: Vec<AgentLocalStandingWork>,
    /// 手里未了结的一次性工作。
    #[serde(default)]
    pub one_shot: Vec<AgentLocalOneShotWork>,
    /// 本机配置里手工加的日志输入（运维逃生舱）：**不来自任何采集面**，网关无从得知。
    #[serde(default)]
    pub local_inputs: Vec<AgentLocalTask>,
    /// 汇总：指标上送周期（秒）；`None` = 不上送。
    #[serde(default)]
    pub metrics_interval_seconds: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_minimal_report_decodes_with_empty_collections() {
        // 只报「我算过一份视图」时，四类列表与周期都不写也应能解析。
        let json = r#"{"recorded_at":"2026-09-27T00:00:00Z","gateway_sequence":4}"#;
        let work: AgentLocalWork = serde_json::from_str(json).expect("decode");
        assert!(work.standing.is_empty());
        assert!(work.one_shot.is_empty());
        assert!(work.local_inputs.is_empty());
        assert_eq!(work.metrics_interval_seconds, None);
    }

    #[test]
    fn a_full_report_round_trips_and_rejects_unknown_fields() {
        let work = AgentLocalWork {
            recorded_at: "2026-09-27T00:00:00Z".to_string(),
            gateway_sequence: 9,
            standing: vec![AgentLocalStandingWork {
                work_id: "work-1".to_string(),
                family: "ServiceLifecycle".to_string(),
                status: "active".to_string(),
                plan_version: 2,
                acknowledged_version: Some(2),
                effective_from: "2026-09-27T00:00:00Z".to_string(),
                tasks: vec![AgentLocalTask {
                    input_id: "app".to_string(),
                    path: "/var/log/app.log".to_string(),
                    startup_position: "tail".to_string(),
                }],
                collection: Some(AgentLocalCollection {
                    prerequisites: collection_prerequisites::READY.to_string(),
                    result: collection_result::SUCCESS.to_string(),
                    reasons: Vec::new(),
                    observed_at: "2026-09-27T00:00:00Z".to_string(),
                    targets: Vec::new(),
                }),
            }],
            one_shot: vec![AgentLocalOneShotWork {
                work_id: "work-2".to_string(),
                action: "upgrade".to_string(),
                status: "dispatched".to_string(),
                execution: "unexecuted".to_string(),
                scheduled_at: "2026-09-27T00:00:00Z".to_string(),
                deadline_at: "2026-09-28T00:00:00Z".to_string(),
                timeout_seconds: 600,
            }],
            local_inputs: Vec::new(),
            metrics_interval_seconds: Some(15),
        };
        let json = serde_json::to_string(&work).expect("encode");
        let back: AgentLocalWork = serde_json::from_str(&json).expect("decode");
        assert_eq!(back, work);

        let mutated = json.replacen('{', "{\"extra\":1,", 1);
        assert!(serde_json::from_str::<AgentLocalWork>(&mutated).is_err());
    }

    #[test]
    fn a_standing_work_without_collection_stays_decodable_and_omits_the_key() {
        // 旧 agentd（或还没跑过采集）不带这个字段：必须照常解析，且编码时不凭空编一个。
        let json = r#"{"work_id":"w","family":"LoginSession","status":"active",
                       "plan_version":1,"acknowledged_version":1,
                       "effective_from":"2026-09-27T00:00:00Z"}"#;
        let work: AgentLocalStandingWork = serde_json::from_str(json).expect("decode");
        assert!(work.tasks.is_empty());
        assert!(work.collection.is_none());

        let encoded = serde_json::to_string(&work).expect("encode");
        assert!(!encoded.contains("collection"), "{encoded}");

        // `null` 与缺键同义（旧 agentd / 未观测）：都不能让解码失败。
        let with_null = r#"{"work_id":"w","family":"LoginSession","status":"active",
                            "plan_version":1,"acknowledged_version":1,
                            "effective_from":"2026-09-27T00:00:00Z","collection":null}"#;
        let work: AgentLocalStandingWork = serde_json::from_str(with_null).expect("null decodes");
        assert!(work.collection.is_none());
    }

    #[test]
    fn collection_results_round_trip_and_reject_unknown_fields() {
        let collection = AgentLocalCollection {
            prerequisites: collection_prerequisites::READY.to_string(),
            result: collection_result::PARTIAL.to_string(),
            reasons: vec![CollectionReason {
                kind: collection_reason_kind::MISSING_INPUT.to_string(),
                subject: "/var/log/app.log".to_string(),
                detail: "source path does not exist".to_string(),
            }],
            observed_at: "2026-09-27T00:00:00Z".to_string(),
            targets: vec![AgentLocalCollectionTarget {
                target_ref: "postgres:127.0.0.1:55432".to_string(),
                resource_ref: "postgres:127.0.0.1:55432".to_string(),
                status: "failed".to_string(),
                last_error: Some("connection refused".to_string()),
            }],
        };
        let json = serde_json::to_string(&collection).expect("encode");
        let back: AgentLocalCollection = serde_json::from_str(&json).expect("decode");
        assert_eq!(back, collection);

        let mutated = json.replacen('{', "{\"extra\":1,", 1);
        assert!(serde_json::from_str::<AgentLocalCollection>(&mutated).is_err());
    }

    #[test]
    fn legacy_collection_reports_still_decode_into_the_new_model() {
        // 旧 agentd 只报 `status` / `detail`：新类型不携带兼容字段，但必须能把旧上报
        // 映射到新模型，不能因此拒收整份上报。
        let json =
            r#"{"status":"degraded","detail":"1/2 failed","observed_at":"2026-09-27T00:00:00Z"}"#;
        let collection: AgentLocalCollection = serde_json::from_str(json).expect("decode");
        assert_eq!(collection.prerequisites, collection_prerequisites::READY);
        assert_eq!(collection.result, collection_result::PARTIAL);
        assert!(collection.reasons.is_empty());
        assert!(collection.targets.is_empty());
        let encoded = serde_json::to_string(&collection).expect("encode");
        assert!(!encoded.contains("\"status\""), "{encoded}");
        assert!(!encoded.contains("\"detail\""), "{encoded}");

        // 旧 status 是开放字符串：未知取值不拒收整份报文（映射为 pending）。
        let json = r#"{"status":"future_state","observed_at":"t"}"#;
        let collection: AgentLocalCollection = serde_json::from_str(json).expect("open status");
        assert_eq!(collection.prerequisites, collection_prerequisites::READY);
        assert_eq!(collection.result, collection_result::PENDING);
    }

    #[test]
    fn new_collection_reports_decode_without_the_legacy_status() {
        // 新 agentd 只报三字段；旧 `status` / `detail` 可缺。
        let json = r#"{
            "prerequisites":"blocked",
            "result":"cancelled",
            "reasons":[{"kind":"missing_tool","subject":"smartctl",
                        "detail":"工具缺失：/usr/sbin/smartctl"}],
            "observed_at":"2026-11-10T00:00:00Z"
        }"#;
        let collection: AgentLocalCollection = serde_json::from_str(json).expect("decode");
        assert_eq!(collection.prerequisites, collection_prerequisites::BLOCKED);
        assert_eq!(collection.result, collection_result::CANCELLED);
        assert_eq!(collection.reasons.len(), 1);
        assert_eq!(
            collection.reasons[0].kind,
            collection_reason_kind::MISSING_TOOL
        );
    }

    #[test]
    fn new_collection_constants_are_closed_and_unique() {
        for (name, all) in [
            ("prerequisites", collection_prerequisites::ALL),
            ("result", collection_result::ALL),
            ("reason_kind", collection_reason_kind::ALL),
        ] {
            let mut sorted = all.to_vec();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(sorted.len(), all.len(), "{name} 常量不得重复");
            for value in all {
                assert!(!value.is_empty(), "{name} 不得有空值");
                assert!(
                    value
                        .chars()
                        .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_'),
                    "{name} 必须是 snake_case：{value}"
                );
            }
        }
        for expected in ["ready", "blocked"] {
            assert!(collection_prerequisites::ALL.contains(&expected));
        }
        for expected in ["success", "partial", "failure", "cancelled", "pending"] {
            assert!(collection_result::ALL.contains(&expected));
        }
        // Windows 采集面依赖这四个值把"为什么没有数据"分开；缺一个就会退化成
        // `no_content` / `permission` 的糊状结论（见各自的文档注释）。
        for expected in [
            "audit_policy_off",
            "channel_missing",
            "channel_disabled",
            "protected_process",
            "sharing_violation",
        ] {
            assert!(
                collection_reason_kind::ALL.contains(&expected),
                "{expected} 必须在闭集里：Windows 采集面用它区分「没权限」与「永远不会有」"
            );
        }
        // 预检/选中排除的 canonical 值（D10）：缺一个就会在页面/接口里各造同义词。
        for expected in [
            "collect_not_ready",
            "agent_too_old",
            "match_unsatisfied",
            "fact_not_collected",
            "unreadable",
            "source_not_resolved",
        ] {
            assert!(
                collection_reason_kind::ALL.contains(&expected),
                "{expected} 必须在 canonical 闭集里（预检/选中排除同源）"
            );
        }
    }

    #[test]
    fn nested_collection_rejects_unknown_fields() {
        // 父结构与子结构都是 deny_unknown_fields：两侧各自演进时，多出来的键要响亮地失败。
        let json = r#"{"work_id":"w","family":"LoginSession","status":"active",
                       "plan_version":1,"acknowledged_version":1,
                       "effective_from":"2026-09-27T00:00:00Z",
                       "collection":{"prerequisites":"ready","result":"success","observed_at":"t","extra":1}}"#;
        assert!(serde_json::from_str::<AgentLocalStandingWork>(json).is_err());
    }

    #[test]
    fn local_collection_validate_checks_prerequisites_result_reasons_and_targets() {
        let valid = AgentLocalCollection {
            prerequisites: collection_prerequisites::READY.to_string(),
            result: collection_result::PARTIAL.to_string(),
            reasons: vec![CollectionReason {
                kind: collection_reason_kind::TRUNCATED.to_string(),
                subject: "input".to_string(),
                detail: String::new(),
            }],
            observed_at: "t".to_string(),
            targets: vec![AgentLocalCollectionTarget {
                target_ref: "pg:127.0.0.1:5432".to_string(),
                resource_ref: String::new(),
                status: collection_target_status::SUCCEEDED.to_string(),
                last_error: None,
            }],
        };
        assert!(valid.validate().is_ok());

        // 旧 agentd 的 status/detail 已不在类型上；空 prerequisites/result 仍允许解码。
        let empty = AgentLocalCollection {
            prerequisites: String::new(),
            result: String::new(),
            observed_at: "t".to_string(),
            ..valid.clone()
        };
        assert!(empty.validate().is_ok());
        // reasons/targets 仍会校验。
        let mut bad = empty;
        bad.reasons[0].kind = "bogus".to_string();
        assert!(bad.validate().is_err());
        let mut bad = valid.clone();
        bad.targets[0].status = "bogus".to_string();
        assert!(bad.validate().is_err());
        let mut bad = valid.clone();
        bad.result = "bogus".to_string();
        assert!(bad.validate().is_err());
        let mut bad = valid.clone();
        bad.prerequisites = "bogus".to_string();
        assert!(bad.validate().is_err());
        let mut bad = valid;
        bad.targets[0].target_ref.clear();
        assert!(bad.validate().is_err());
    }
}
