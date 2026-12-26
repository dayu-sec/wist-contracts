//! **工作授权快照**：网关授权（grant）、agentd 拉取（`WorkGrant`）并确认。
//!
//! ## 为什么是「快照」而不是「指令流」
//!
//! 常驻工作（`StandingWork`）表达的是**期望状态**：某个采集面应当持续执行什么。
//! 期望状态天然是幂等的（同一份重复拉取不产生副作用），断了网、重启了进程，
//! 再拉一次就回到期望 —— 不必让网关记住「上次推到哪条」。
//! 这跟 `PollControlCommands` 的长轮询指令流是两种东西：那条要求**不重放**，这条要求**可重拉**。
//!
//! 一次性工作（`OneShotWork`）是命令式的，但它也搭这份快照回来：
//! 决定「现在还该做吗」的是它的状态（未了结才出现在快照里），不是「推没推过」。
//!
//! ## 为什么在契约 crate
//!
//! 这是**两侧都要解析**的字节：网关写授权、agentd 读并执行。各写一份结构体，
//! 迟早出现「网关发了 `plan_version`、agentd 读的是 `version`」这种只能在真机联调时才发现的分叉。
//! 与 `DiscoveryAspectPolicySet` 同一个理由。
//!
//! ## 与本地保护暂停的区别
//!
//! agentd 自己也会暂停（如 `spool over limit`），那是**本地保护**：自动、临时、本机可见。
//! 这里下发的 `paused` 是**授权层状态**：人工、持久、跨重启。两者在观测里必须能分辨，
//! 不要合并成一个 paused —— 合并之后「谁把采集停了」就再也说不清。

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::capability_report::LogsCapabilities;

/// 常驻工作的状态取值（对应模型 `StandingWork.status`）。
///
/// `superseded` 与 `revoked` 都不出现在 `WorkGrant.standing` 里：前者是「被新版本取代」，
/// 后者是「授权被撤」。两者都要留痕，所以还是要有状态而不是删行。
pub const STANDING_WORK_STATUSES: [&str; 4] = ["active", "paused", "superseded", "revoked"];

/// 一次性工作的状态取值（对应模型 `OneShotWork.status`）。
pub const ONE_SHOT_WORK_STATUSES: [&str; 9] = [
    "dispatched",
    "accepted",
    "running",
    "paused",
    "succeeded",
    "failed",
    "timed_out",
    "canceled",
    "expired",
];

/// Agent **允许上报**的一次性工作状态（[`ONE_SHOT_WORK_STATUSES`] 的真子集）。
///
/// 为什么不是全集：`dispatched` 是网关自己写的（派下去那一刻），`paused` / `canceled` / `expired`
/// 归**控制面与期限**管（运维暂停撤回、或过了截止）—— agent 无权把它们写回去。
/// 剩下的问题只有一种：「这件活做完了没有」，答案就这三种。
pub const AGENT_REPORTABLE_WORK_STATUSES: [&str; 3] = ["running", "succeeded", "failed"];

/// 一次性工作的**终态**：到了这几个状态就了结了，不再出现在快照里。
pub const ONE_SHOT_TERMINAL_STATUSES: [&str; 5] =
    ["succeeded", "failed", "timed_out", "canceled", "expired"];

/// 工作类型：常驻（持续到被替换或撤回）与一次性（有期限与终态）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "state", domain = "Control", module = "Control.Agent.Work")]
#[serde(rename_all = "PascalCase")]
pub enum WorkKind {
    /// 常驻工作：按**采集面**授权，一个面一份。
    Standing,
    /// 一次性工作：按**动作**授权。
    OneShot,
}

/// 授权来源闭集（D6）：谁发起的这份常驻工作授权。
///
/// 暂停 / 恢复 / 撤回**不改写**原始来源；优先级：`admin`（含 `template`）> `key_service` > `auto_baseline`。
/// `spec_origin` 与它分工：`spec_origin` 记内容规格从哪来（配置刷新可记 `host_config`），
/// 不改 `grant_origin`。
pub mod grant_origin {
    pub const ADMIN: &str = "admin";
    pub const TEMPLATE: &str = "template";
    pub const KEY_SERVICE: &str = "key_service";
    pub const AUTO_BASELINE: &str = "auto_baseline";
    pub const ALL: [&str; 4] = [ADMIN, TEMPLATE, KEY_SERVICE, AUTO_BASELINE];

    /// 旧数据缺 `grant_origin` 时按 `updated_by` 兼容推断。
    pub fn from_actor(actor: &str) -> &'static str {
        match actor.trim() {
            "auto:baseline" => AUTO_BASELINE,
            "key-service" => KEY_SERVICE,
            "template" => TEMPLATE,
            _ => ADMIN,
        }
    }

    /// 来源优先级：人工/模板 > 关键服务 > 自动基线。用于重复授权时避免降级原始来源。
    pub fn priority(origin: &str) -> u8 {
        match origin.trim() {
            ADMIN | TEMPLATE => 3,
            KEY_SERVICE => 2,
            AUTO_BASELINE => 1,
            _ => 0,
        }
    }

    pub fn is_valid(origin: &str) -> bool {
        ALL.contains(&origin.trim())
    }
}

/// 内容规格来源（D6/D8）：`grant_origin` 之外单独记“这份 spec 从哪来”。
///
/// 配置刷新（自定义采集目录变更）只改 `spec` 与 `spec_origin=host_config`，不改 `grant_origin`。
pub mod spec_origin {
    pub const CURATED: &str = "curated";
    pub const HOST_CONFIG: &str = "host_config";
    pub const MANUAL: &str = "manual";
    pub const ALL: [&str; 3] = [CURATED, HOST_CONFIG, MANUAL];

    pub fn is_valid(origin: &str) -> bool {
        ALL.contains(&origin.trim())
    }
}

/// `SelectionBasis.mode` 的闭集（D6）。
pub mod selection_mode {
    pub const TEMPLATE: &str = "template";
    pub const DERIVED: &str = "derived";
    pub const MANUAL: &str = "manual";
    pub const RECOMMENDED: &str = "recommended";
    pub const ALL: &[&str] = &[TEMPLATE, DERIVED, MANUAL, RECOMMENDED];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value.trim())
    }
}

/// `SelectionBasis.catalog_origin` 的闭集（与模型 `CatalogOrigin` 一致）。
pub mod catalog_origin {
    pub const CENTER: &str = "Center";
    pub const GATEWAY: &str = "Gateway";
    pub const ALL: &[&str] = &[CENTER, GATEWAY];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value.trim())
    }
}

/// `SelectionFact.source` 的闭集（事实来源）。
pub mod selection_fact_source {
    pub const PROCESS: &str = "process";
    pub const PROCESS_PATH: &str = "process_path";
    pub const PACKAGE: &str = "package";
    pub const LISTEN_PORT: &str = "listen_port";
    pub const DEVICE: &str = "device";
    pub const RESOURCE: &str = "resource";
    pub const DECLARATION: &str = "declaration";
    pub const ALL: &[&str] = &[
        PROCESS,
        PROCESS_PATH,
        PACKAGE,
        LISTEN_PORT,
        DEVICE,
        RESOURCE,
        DECLARATION,
    ];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value.trim())
    }
}

/// 选中依据（D6/D4）：回答“这份采集内容凭什么选中/排除这些单元”。
///
/// 与 `ContentSet::expand` 同源；G1 授权/重新授权时持久化并可查询。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Control", module = "Control.Agent.Content")]
#[serde(deny_unknown_fields)]
pub struct SelectionBasis {
    /// `template` | `derived` | `manual` | `recommended`
    pub mode: String,
    pub catalog_version: i64,
    /// `Center` | `Gateway`
    #[serde(default)]
    pub catalog_origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_version: Option<i64>,
    #[serde(default)]
    pub facts_used: Vec<SelectionFact>,
    #[serde(default)]
    pub selected_units: Vec<String>,
    /// 选中单元的 origin（D8）：`curated` | `host_config`，与 `selected_units` 一一对应。
    /// 旧快照没有该字段时为空，消费方按 catalog 单元 origin 或 `curated` 兼容。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selected_unit_origins: Vec<SelectionUnitOrigin>,
    #[serde(default)]
    pub excluded_units: Vec<SelectionExclusion>,
    /// 容器选择器展开结果（D4）：选中的容器标识（容器名）。
    ///
    /// 只存展开结果作审计，不存执行参数（过滤器本身在 `WorkSpec` source 里）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selected_targets: Vec<String>,
    /// 容器选择器展开结果（D4）：排除的容器标识与原因。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_targets: Vec<SelectionTargetExclusion>,
    #[serde(default)]
    pub required_privileges: Vec<String>,
    #[serde(default)]
    pub decided_by: String,
    pub decided_at: String,
}

/// 选中单元及其来源（D8 审计）：同一份 `SelectionBasis` 内必须唯一。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Control", module = "Control.Agent.Content")]
#[serde(deny_unknown_fields)]
pub struct SelectionUnitOrigin {
    pub unit_id: String,
    /// `curated` | `host_config`（见 [`unit_origin`]）。
    pub origin: String,
}

/// 一条事实依据（`source`: process / process_path / package / listen_port / device / resource / declaration）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Control", module = "Control.Agent.Content")]
#[serde(deny_unknown_fields)]
pub struct SelectionFact {
    pub source: String,
    pub key: String,
    pub value: String,
}

/// 没进 spec 的单元及原因（`reason_code` 与 `collection_reason_kind` canonical 闭集同源）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Control", module = "Control.Agent.Content")]
#[serde(deny_unknown_fields)]
pub struct SelectionExclusion {
    pub unit_id: String,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
}

/// 容器选择器展开后没被选中的目标及原因（D4 审计）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Control", module = "Control.Agent.Content")]
#[serde(deny_unknown_fields)]
pub struct SelectionTargetExclusion {
    /// 容器标识（容器名）。
    pub target: String,
    /// 与 `collection_reason_kind` canonical 闭集同源。
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
}

impl SelectionUnitOrigin {
    pub fn validate(&self) -> Result<(), String> {
        if self.unit_id.trim().is_empty() {
            return Err("SelectionUnitOrigin.unit_id 不能为空".to_string());
        }
        if !unit_origin::is_valid(&self.origin) {
            return Err(format!(
                "SelectionUnitOrigin.origin {:?} 不在闭集 {:?}",
                self.origin,
                unit_origin::ALL
            ));
        }
        Ok(())
    }
}

impl SelectionFact {
    /// 校验事实来源在闭集内。
    pub fn validate(&self) -> Result<(), String> {
        if !selection_fact_source::is_valid(&self.source) {
            return Err(format!(
                "SelectionFact.source {:?} 不在闭集 {:?}",
                self.source,
                selection_fact_source::ALL
            ));
        }
        Ok(())
    }
}

impl SelectionExclusion {
    /// 校验排除原因与对象标识。
    pub fn validate(&self) -> Result<(), String> {
        if self.unit_id.trim().is_empty() {
            return Err("SelectionExclusion.unit_id 不能为空".to_string());
        }
        if !crate::local_work::collection_reason_kind::is_valid(&self.reason_code) {
            return Err(format!(
                "SelectionExclusion.reason_code {:?} 不在 canonical 闭集",
                self.reason_code
            ));
        }
        Ok(())
    }
}

impl SelectionTargetExclusion {
    /// 校验目标排除项。
    pub fn validate(&self) -> Result<(), String> {
        if self.target.trim().is_empty() {
            return Err("SelectionTargetExclusion.target 不能为空".to_string());
        }
        if !crate::local_work::collection_reason_kind::is_valid(&self.reason_code) {
            return Err(format!(
                "SelectionTargetExclusion.reason_code {:?} 不在 canonical 闭集",
                self.reason_code
            ));
        }
        Ok(())
    }
}

impl SelectionBasis {
    /// 校验选中依据的所有闭集字段与嵌套条目（D4/D6/D9）。
    pub fn validate(&self) -> Result<(), String> {
        if !selection_mode::is_valid(&self.mode) {
            return Err(format!(
                "SelectionBasis.mode {:?} 不在闭集 {:?}",
                self.mode,
                selection_mode::ALL
            ));
        }
        if !self.catalog_origin.trim().is_empty() && !catalog_origin::is_valid(&self.catalog_origin)
        {
            return Err(format!(
                "SelectionBasis.catalog_origin {:?} 不在闭集 {:?}",
                self.catalog_origin,
                catalog_origin::ALL
            ));
        }
        for fact in &self.facts_used {
            fact.validate()?;
        }
        let mut origins: BTreeSet<&str> = BTreeSet::new();
        for entry in &self.selected_unit_origins {
            entry.validate()?;
            if !origins.insert(entry.unit_id.as_str()) {
                return Err(format!(
                    "SelectionBasis.selected_unit_origins 重复 unit_id {:?}",
                    entry.unit_id
                ));
            }
        }
        for exclusion in &self.excluded_units {
            exclusion.validate()?;
        }
        for exclusion in &self.excluded_targets {
            exclusion.validate()?;
        }
        Ok(())
    }
}

/// 常驻工作：网关声明该 Agent 应当持续执行的工作。
///
/// 粒度是**采集面**（一个面 = 一份工作），不是 capability：一份 `collect_logs` 会裹住十几个面，
/// 那样「按面暂停 / 限流 / 审计」全都无从下手。面由模板的 `family_scope` 展开而来，
/// **不携带 capability** —— 该面由哪个采集器承接，由 `spec` 里的单元各自决定。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Control", module = "Control.Agent.Work")]
#[serde(deny_unknown_fields)]
pub struct StandingWork {
    pub work_id: String,
    pub agent_id: String,
    /// 采集面（`CollectionFamily`）。
    pub family: String,
    /// 工作参数：由采集目录的条目组合而成（**不是自由文本**），随 `plan_version` 整体替换。
    pub spec: String,
    /// 本工作按哪一版目录展开：目录换版**不追改**已授权工作（要跟新版得走重新授权）。
    pub catalog_version: i64,
    /// 期望版本：网关每次改动 +1；agentd 回报实际版本，与它比对即得漂移。
    pub plan_version: i64,
    pub effective_from: String,
    /// 见 [`STANDING_WORK_STATUSES`]。
    pub status: String,
    /// 授权来源闭集（见 [`grant_origin`]，D6）。
    ///
    /// 存储/管理面会保留该字段；下发给 agentd 的 `WorkGrant` 必须通过
    /// [`serialize_standing_works_wire`] 裁掉它（旧 agentd 的 `StandingWork` 是
    /// `deny_unknown_fields`，直接序列化带新字段会整份拒收）。
    #[serde(default)]
    pub grant_origin: String,
    /// 内容规格来源（见 [`spec_origin`]，D6/D8）；同样仅网关内部管理面使用。
    #[serde(default)]
    pub spec_origin: String,
    pub updated_by: String,
    pub updated_at: String,
}

impl StandingWork {
    /// 校验授权来源 / 规格来源闭集（空串 = 旧数据未回填，允许）。
    pub fn validate_origins(&self) -> Result<(), String> {
        if !self.grant_origin.trim().is_empty() && !grant_origin::is_valid(&self.grant_origin) {
            return Err(format!(
                "StandingWork.grant_origin {:?} 不在闭集 {:?}",
                self.grant_origin,
                grant_origin::ALL
            ));
        }
        if !self.spec_origin.trim().is_empty() && !spec_origin::is_valid(&self.spec_origin) {
            return Err(format!(
                "StandingWork.spec_origin {:?} 不在闭集 {:?}",
                self.spec_origin,
                spec_origin::ALL
            ));
        }
        Ok(())
    }
}

/// 下发给 agentd 的常驻工作投影：只包含 `WorkGrant` 线上已有的字段。
///
/// 单独定义投影而不是给 [`StandingWork`] 加 `skip_serializing`：后者会让同一类型
/// 在存储/导出时也静默丢字段；`wist-api` 的 `WorkGrant.standing` 用
/// `serialize_with = "wist_contracts::work::serialize_standing_works_wire"` 调用本投影。
#[derive(Debug, Clone, Serialize)]
pub struct StandingWorkWire<'a> {
    pub work_id: &'a str,
    pub agent_id: &'a str,
    pub family: &'a str,
    pub spec: &'a str,
    pub catalog_version: i64,
    pub plan_version: i64,
    pub effective_from: &'a str,
    pub status: &'a str,
    pub updated_by: &'a str,
    pub updated_at: &'a str,
}

impl<'a> From<&'a StandingWork> for StandingWorkWire<'a> {
    fn from(work: &'a StandingWork) -> Self {
        Self {
            work_id: &work.work_id,
            agent_id: &work.agent_id,
            family: &work.family,
            spec: &work.spec,
            catalog_version: work.catalog_version,
            plan_version: work.plan_version,
            effective_from: &work.effective_from,
            status: &work.status,
            updated_by: &work.updated_by,
            updated_at: &work.updated_at,
        }
    }
}

/// 用于 `WorkGrant.standing` 的 `serialize_with`：裁掉网关内部字段，线格式与旧版一致。
pub fn serialize_standing_works_wire<S>(
    works: &[StandingWork],
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let wire: Vec<StandingWorkWire<'_>> = works.iter().map(StandingWorkWire::from).collect();
    serde::Serialize::serialize(&wire, serializer)
}

/// 一次性工作：有计划开始时间与期限，有明确终态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Control", module = "Control.Agent.Work")]
#[serde(deny_unknown_fields)]
pub struct OneShotWork {
    pub work_id: String,
    pub agent_id: String,
    /// 动作面：upgrade / snapshot / exec / ...（执行载体是 Reporting 域的 ActionPlan）。
    pub action: String,
    pub spec: String,
    /// 计划开始时间：到点前不应执行（与「立即派发」区分开）。
    pub scheduled_at: String,
    /// 绝对截止：业务要求的时间点，**暂停也照走**（不由暂停顺延）。
    pub deadline_at: String,
    /// 执行预算（秒）：**只在实际执行时消耗**，暂停期间不计。
    pub timeout_seconds: i64,
    /// 可中断性：只有可中断的动作才允许运行中暂停。
    pub interruptible: bool,
    /// 见 [`ONE_SHOT_WORK_STATUSES`]。
    pub status: String,
    /// 当前暂停的起点（运行中暂停才有；恢复后清空）。
    #[serde(default)]
    pub paused_at: Option<String>,
    /// 累计暂停时长（秒）：用于审计与「预算未被暂停消耗」的核对。
    pub paused_total_seconds: i64,
    /// 步级断点：已完成步骤保留、`current_step` 在恢复时重做。
    #[serde(default)]
    pub current_step: Option<String>,
    #[serde(default)]
    pub completed_steps: Vec<String>,
    /// 已尝试次数（含恢复后的重做）。
    pub attempt: i64,
    pub issued_by: String,
    pub issued_at: String,
}

impl OneShotWork {
    /// 是否**未了结**（快照里只带未了结的活）。
    pub fn is_outstanding(&self) -> bool {
        !ONE_SHOT_TERMINAL_STATUSES.contains(&self.status.as_str())
    }

    /// 是否允许在运行期间暂停。
    ///
    /// 两条都要满足：动作声明了 `interruptible`，且此刻确实在做（`accepted`/`running`）。
    /// 不可中断的动作**拒绝**而不是「尽力暂停」—— 挂起半个升级进程比不暂停更危险。
    pub fn can_pause(&self) -> bool {
        self.interruptible && matches!(self.status.as_str(), "accepted" | "running")
    }
}

/// 管理面授权或撤回工作的回执：一份工作一次。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Control", module = "Control.Agent.Work")]
#[serde(deny_unknown_fields)]
pub struct WorkReceipt {
    pub work_id: String,
    pub agent_id: String,
    pub work_kind: WorkKind,
    /// accepted | paused | resumed | revoked | rejected。
    pub status: String,
    pub plan_version: i64,
    pub created_at: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// 工作参数（`StandingWork.spec` 的内容）
// ─────────────────────────────────────────────────────────────────────────────
//
// 模型里 `StandingWork.spec` 是一个 `String`，语义是「工作参数：由采集目录的条目
// 组合而成，**不是自由文本**」。这里的三个类型就是它的**编码**：一串已物化的采集单元。
//
// 为什么必须带上来源与规则标识，而不是只给一串 `unit_id`：agentd 拿到工作要能
// **直接照做**。单元的采集来源（`sources`）与数据面规则标识（`rule_ref`）本来都只
// 存在于网关的采集目录里，只发 id 等于发了一张自己去不了的地址 —— 于是要么再去网关
// 拉一次目录（多一条必须鉴权的路径），要么两边各维护一份目录（必然漂移）。
//
// 为什么不把它们塞成 `StandingWork` 的字段：那会把「工作」与「内容目录」的边界糊掉；
// 模型里这个字段就是**不透明的工作参数**，保持它不透明是两侧能独立演进的前提。

/// 一份常驻工作的工作参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkSpec {
    /// 本工作包含的采集单元（已按该机器的事实裁剪过）。
    #[serde(default)]
    pub units: Vec<WorkSpecUnit>,
}

/// 一个已物化的采集单元：只说「采什么、怎么落地」，不复述策展元信息。
///
/// 刻意不带 `status` / `match` / `catalog_version`：那些是网关策展与裁剪的输入，
/// 工作一旦发出去就已经裁剪完了。带上它们会让 agentd 有「再判断一次」的空间，
/// 而 agentd 不是第二个策展器。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkSpecUnit {
    pub unit_id: String,
    /// `collect_logs` | `collect_metrics` | `collect_flows`：该单元由哪类采集器承接。
    /// 派生关系见 [`content_kind`]（旧流单元可能仍带 `collect_logs`，兼容到迁移收口）。
    pub capability: String,
    /// 数据面 rule/oml 标识（空 = 该单元还没接上规则，理论不会入工作）。
    #[serde(default)]
    pub rule_ref: String,
    /// `none` | `root` | `fda`：要采到这东西得有什么权限 —— 缺权限时应**说清缺什么**，
    /// 而不是安静地采不到。
    #[serde(default)]
    pub requires_privilege: String,
    #[serde(default)]
    pub sources: Vec<WorkSpecSource>,
    /// 网关物化的有效敏感度元数据（D9/P6）：v1/v2 不带；v3 携带。
    /// 旧消费者忽略它（`skip_serializing_if` 保证编码 v1 时不出现）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitivity: Option<UnitSensitivity>,
}

/// 采集来源：`kind` 取值见 [`CollectionSourceKind`]
/// （`FileGlob` | `Exporter` | `UnifiedLogPredicate` | `MetricInterval`，
/// 以及外部系统指标的 `KafkaCluster` | `MysqlInstance` | `PostgresInstance` | `DorisCluster`）。
///
/// 与模型 `CollectionSource` 同形：`target` 的含义由 `kind` 决定
/// （路径通配 / 导出器标识 / 谓词 / 周期）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkSpecSource {
    pub kind: String,
    pub target: String,
    /// 文件指标来源（`kind = FileMetrics`）的完整参数。
    ///
    /// v1 的 `kind`/`target` 平铺结构装不下 `name_field` / `value_field` /
    /// `label_fields` 等参数，所以用一个可选子对象承载；其它 kind 为 `None`。
    /// 空值不序列化：旧 agent 的 `WorkSpecSource` 是 `deny_unknown_fields` 的。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_metrics: Option<FileMetricsSource>,
    /// Windows 事件日志导出器的 Event ID 过滤（白名单/黑名单）。
    ///
    /// 这是**来源参数**（轴 G），不是新的面/来源 kind。空（`None`）不序列化：
    /// `WorkSpecSource` 是 `deny_unknown_fields` 的，只有真正需要过滤的新单元才会带它。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_filter: Option<ExporterEventFilter>,
    /// 怎么读这条来源：`none`（一行一条）| `indented`（行首缩进是上一条的续行）|
    /// `mysql_slow`（`# Time:` 起块）| `postgres_csv`（**引号外**的换行才切记录）。
    ///
    /// 只对可 tail 的 `FileGlob` 有意义，其余 kind 恒为 `none`。**不是**"要不要多行"这个偏好，
    /// 而是这条日志的**固有格式**：说错了要么把多行记录拆散、要么把独立记录粘成一条。
    #[serde(default = "default_multiline")]
    pub multiline: String,
    /// 从 `target` 匹配集合里剔掉的**绝对路径 glob**（默认空）。
    ///
    /// 只对 `FileGlob` 有意义，按**展开后的完整路径**匹配（不是文件名）。为什么需要它：
    /// 容器日志的选源根是 `/var/log/containers/*.log`，而目录里同时有不该采的容器
    /// （sidecar / init / 平台自身的 pod）；没有排除项就只能把业务服务名写进 pattern，
    /// 而服务名会随集群漂移。
    ///
    /// 空数组**不序列化**：旧 agent 的 `WorkSpecSource` 是 `deny_unknown_fields` 的，
    /// 发一个空字段过去只会给旧机队添一种没必要的解析失败。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_globs: Vec<String>,
    /// 只采文件名以这些**后缀**结尾的文件（默认空 = 不按后缀筛）。只对 `FileGlob` 有意义。
    ///
    /// 用途：`target` 是**目录**时（`/data/logs/myproj`），目录里往往同时有 `.gz` 归档、
    /// `.pid`、`.sock`、子目录。`exclude_globs` 是**减法**（列全所有非目标形态永远列不全），
    /// 这里给一个**加法**：只收命中后缀的普通文件，其余一律不采。
    ///
    /// 语义固定：
    /// * 大小写敏感（`.log` 与 `.LOG` 是两个值，与容器名过滤同一口径）；
    /// * 后缀可带前导点也可不带（`log` / `.log` 等价），比较时按去掉前导点后的值；
    /// * 只影响**文件族**（目录 / glob）的发现：显式单文件目标不按后缀筛
    ///   （那是“我就要这个文件”，不是“在这个目录里挑”）；
    /// * **非普通文件永远不采**（子目录 / FIFO / socket / 断链 symlink），与后缀无关。
    ///
    /// 空数组不序列化：与 `exclude_globs` 同一个理由。非空时要求 agent 支持
    /// `LogsCapabilities.suffixes`（`literal`），网关据此**裁源** ——
    /// 去掉后缀等于“整个目录都采”，那是放大采集面，不能替策展做这个决定。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suffixes: Vec<String>,
    /// 容器选源的结构化过滤器（默认空）。只对 `FileGlob` 有意义。
    ///
    /// 空（两个列表都空）**不序列化**：与 `exclude_globs` 同一个理由 —— 旧 agent 的
    /// `WorkSpecSource` 是 `deny_unknown_fields` 的，发一个空字段过去只会给旧机队
    /// 添一种没必要的解析失败。
    ///
    /// ⚠ 非空时**要求 agent 支持**（与 glob 单元同一条纪律）：能力轴是
    /// `LogsCapabilities.filters`（`namespace_in` / `pod_not_in`），网关在派活时裁掉
    /// 不支持的来源；旧 agent 收到非空 `filters` 会拒收整份 spec。
    #[serde(default, skip_serializing_if = "ContainerFilters::is_empty")]
    pub filters: ContainerFilters,
    /// 读进来的记录里，含这些**子串**的整条丢掉（默认空 = 不丢）。只对 `FileGlob` 有意义。
    ///
    /// 为什么是子串、不是正则：这是**噪音行**的白名单（`pam_unix(cron:session)` 这类
    /// 每分钟一条、信息量为零的行），不是解析。正则意味着在采集端维护一套可执行表达式
    /// （回溯、超时、误匹配都是新故障面），而子串能做到的事不需要它。
    ///
    /// 语义是“整条记录”：子串命中就丢整条，**不会只删命中那一行**而留下半条多行记录。
    /// 丢弃数进 agentd 自观测（`telemetry noise dropped …`），不然“怎么少了”无处可查。
    ///
    /// 空数组**不序列化**：旧 agent 的 `WorkSpecSource` 是 `deny_unknown_fields` 的。
    /// 非空时要求 agent 支持 `LogsCapabilities.drop_if_contains`（`substring`），网关据此裁源。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drop_if_contains: Vec<String>,
}

// ── WorkSpec v2（D5，2026-12-19）────────────────────────────────────────────
//
// v1（上面的 `WorkSpec`/`WorkSpecSource`）保留解析/编码兼容到下线：它是平铺并集，
// 跨 kind 的非法组合也能构造。v2 显式带 `schema_version="v2"`，`sources[]` 按来源
// kind 做 internally-tagged 强类型枚举（`kind` 字段在 JSON 顶层），每种 kind 只暴露
// 自己的参数：契约可构造即合法。
//
// 版本通过 agentd 能力上报协商（D5）：只认识 v1 的旧 agentd 永远收不到 v2。
// 知识库装载 / 网关授权与物化 / agentd apply 共用 `WorkSpecV2::from_v1` 与类型本身的校验。
//
// 下线窗口（2026-12-20 定）：v1 wire 格式仅为未升级 agentd 保留；待 fleet 全部
// agentd >= 0.71.0（支持 v2/v3）且库内存量 v1 spec 重编码后，计划在 contracts 0.24 /
// api 0.24 / gateway 0.90 / agentd 0.73 删除 v1 编码/解析（见 migration-plan P6）。

/// `WorkSpec` 的旧 schema（平铺来源字段，无 `schema_version` 字段）。
///
/// **已弃用（D5，2026-12-20）**：仅为未升级的旧 agentd 保留编码，以及读取库内历史 v1 spec；
/// 计划在 contracts 0.24 / gateway 0.90 / agentd 0.73 删除。
pub const WORK_SPEC_SCHEMA_VERSION_V1: &str = "v1";
/// 强类型 `WorkSpec` schema（带 `schema_version` 与 kind-tagged 的来源）。
pub const WORK_SPEC_SCHEMA_VERSION_V2: &str = "v2";
/// 带每单元有效敏感度元数据的 `WorkSpec` schema（P6/D9）。
pub const WORK_SPEC_SCHEMA_VERSION_V3: &str = "v3";
/// 可协商的 `WorkSpec` schema 版本闭集（按兼容顺序排列）。
pub const WORK_SPEC_SCHEMA_VERSIONS: &[&str] = &[
    WORK_SPEC_SCHEMA_VERSION_V1,
    WORK_SPEC_SCHEMA_VERSION_V2,
    WORK_SPEC_SCHEMA_VERSION_V3,
];

/// 一个采集单元的有效敏感度元数据（D9/P6）。
///
/// 由 gateway 在物化 `WorkSpec` 时按面/单元默认 + 租户覆盖计算；agentd 只透传/携带，
/// 具体脱敏与保留在数据面执行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitSensitivity {
    pub impact_scope: String,
    pub exploitability: String,
    pub policy_tier: String,
    #[serde(default)]
    pub redaction_groups: Vec<String>,
}

impl UnitSensitivity {
    pub fn validate(&self) -> Result<(), String> {
        if !crate::sensitivity::impact_scope::is_valid(&self.impact_scope) {
            return Err(format!(
                "UnitSensitivity.impact_scope {:?} 不在闭集 {:?}",
                self.impact_scope,
                crate::sensitivity::impact_scope::ALL
            ));
        }
        if !crate::sensitivity::exploitability::is_valid(&self.exploitability) {
            return Err(format!(
                "UnitSensitivity.exploitability {:?} 不在闭集 {:?}",
                self.exploitability,
                crate::sensitivity::exploitability::ALL
            ));
        }
        if !crate::sensitivity::policy_tier::is_valid(&self.policy_tier) {
            return Err(format!(
                "UnitSensitivity.policy_tier {:?} 不在闭集 {:?}",
                self.policy_tier,
                crate::sensitivity::policy_tier::ALL
            ));
        }
        let derived =
            crate::sensitivity::derive_policy_tier(&self.impact_scope, &self.exploitability);
        if crate::sensitivity::policy_tier::rank(&self.policy_tier)
            < crate::sensitivity::policy_tier::rank(derived)
        {
            return Err(format!(
                "UnitSensitivity.policy_tier {:?} 不能比两维派生档 {:?} 更宽",
                self.policy_tier, derived
            ));
        }
        for group in &self.redaction_groups {
            if !crate::sensitivity::REDACTION_GROUPS.contains(&group.as_str()) {
                return Err(format!(
                    "UnitSensitivity.redaction_groups 含未知规则组 {group:?}（允许：{:?}）",
                    crate::sensitivity::REDACTION_GROUPS
                ));
            }
        }
        Ok(())
    }

    /// 按两维构造有效敏感度（归一到闭集并派生 `policy_tier`；`redaction_groups` 由调用方给出）。
    pub fn from_dims(
        impact_scope: &str,
        exploitability: &str,
        redaction_groups: Vec<String>,
    ) -> Self {
        let impact_scope = crate::sensitivity::normalize_impact_scope(impact_scope).to_string();
        let exploitability =
            crate::sensitivity::normalize_exploitability(exploitability).to_string();
        let policy_tier =
            crate::sensitivity::derive_policy_tier(&impact_scope, &exploitability).to_string();
        Self {
            impact_scope,
            exploitability,
            policy_tier,
            redaction_groups,
        }
    }

    /// 缺失元数据（旧 v1/v2 产物、旧帧）的保守默认：`(organization, high_cost)` → `restricted`。
    ///
    /// `redaction_groups` 留空：脱敏组由消费方按 `policy_tier` 查知识库策略表，不在这里复制。
    pub fn conservative() -> Self {
        Self::from_dims(
            crate::sensitivity::CONSERVATIVE_IMPACT_SCOPE,
            crate::sensitivity::CONSERVATIVE_EXPLOITABILITY,
            Vec::new(),
        )
    }
}

/// `WorkSpec` 解析/转换/编码错误：区分 JSON 语法错误与 schema 语义错误。
///
/// 不再把版本不匹配 / 跨 kind 参数错误伪装成 `serde_json::Error::io`，
/// 让调用方能分别处理解析失败与契约不合法。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkSpecError {
    /// JSON 语法/结构解析错误。
    Json(String),
    /// schema 语义错误（版本、跨 kind 参数、目标形态等）。
    Schema(String),
}

impl WorkSpecError {
    pub fn schema(message: impl Into<String>) -> Self {
        Self::Schema(message.into())
    }
}

impl std::fmt::Display for WorkSpecError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(message) | Self::Schema(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for WorkSpecError {}

impl From<serde_json::Error> for WorkSpecError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err.to_string())
    }
}

/// 一份常驻工作的 v2 工作参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkSpecV2 {
    /// 必须为 [`WORK_SPEC_SCHEMA_VERSION_V2`]。
    pub schema_version: String,
    /// 本工作包含的采集单元（已按该机器的事实裁剪过）。
    #[serde(default)]
    pub units: Vec<WorkSpecUnitV2>,
}

/// v2 的一个已物化采集单元。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkSpecUnitV2 {
    pub unit_id: String,
    /// `collect_logs` | `collect_metrics` | `collect_flows`（由内容形态派生）。
    pub capability: String,
    #[serde(default)]
    pub rule_ref: String,
    #[serde(default)]
    pub requires_privilege: String,
    #[serde(default)]
    pub sources: Vec<WorkSpecSourceV2>,
}

/// v2 的采集来源：按 `kind` 强类型，禁止跨 kind 参数。
///
/// JSON 形如 `{"kind":"FileGlob","target":"/var/log/x.log"}`；
/// 自探/自动目标类（Kafka / MySQL / PG / Doris / 容器指标 / HostFlow）
/// 在 v2 不带 `target`（"只能 auto" 由类型直接保证）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum WorkSpecSourceV2 {
    FileGlob {
        target: String,
        #[serde(
            default = "default_multiline",
            skip_serializing_if = "is_default_multiline"
        )]
        multiline: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        exclude_globs: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        suffixes: Vec<String>,
        #[serde(default, skip_serializing_if = "ContainerFilters::is_empty")]
        filters: ContainerFilters,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        drop_if_contains: Vec<String>,
    },
    Exporter {
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        arg: Option<String>,
        /// Event ID 过滤参数（只对 Windows 事件日志导出器有效）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        event_filter: Option<ExporterEventFilter>,
    },
    UnifiedLogPredicate {
        predicate: String,
    },
    MetricInterval {
        interval: String,
    },
    KafkaCluster {},
    MysqlInstance {},
    PostgresInstance {},
    DorisCluster {},
    KeyProcessMetrics {
        target: String,
    },
    ContainerMetrics {},
    HostFlow {},
    InterfaceFlow {
        target: String,
    },
    WatchFlow {
        target: String,
    },
    /// Sysmon 网络连接事件（Windows）：`target` 是事件日志通道名
    /// （只认 `Microsoft-Windows-Sysmon/Operational`）。
    SysmonFlow {
        target: String,
    },
    /// 本地文件指标来源：周期增量读取一个指标记录文件，按记录原样透传
    /// `name` / `value` / `timestamp` / 允许的 label。
    FileMetrics {
        path: String,
        interval: String,
        #[serde(default = "default_file_metrics_format")]
        format: String,
        #[serde(default = "default_file_metrics_name_field")]
        name_field: String,
        #[serde(default = "default_file_metrics_value_field")]
        value_field: String,
        #[serde(
            default = "default_file_metrics_timestamp_field",
            skip_serializing_if = "is_default_file_metrics_timestamp_field"
        )]
        timestamp_field: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        label_fields: Vec<String>,
        #[serde(default = "default_file_metrics_startup_position")]
        startup_position: String,
    },
}

/// 文件指标来源参数（`WorkSpecSource.file_metrics` 与 `WorkSpecSourceV2::FileMetrics` 共用形状）。
///
/// 这是机制参数：agentd 只负责按字段读取和透传，不解释指标名和值语义。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileMetricsSource {
    /// 绝对路径文件（不支持 glob；轮转由采集端按 inode 跟随）。
    pub path: String,
    /// 读取周期（如 `15s` / `5m`）。
    pub interval: String,
    /// 文件格式；首期只支持 `jsonl`。
    #[serde(default = "default_file_metrics_format")]
    pub format: String,
    /// 指标名字段名。
    #[serde(default = "default_file_metrics_name_field")]
    pub name_field: String,
    /// 指标值字段名。
    #[serde(default = "default_file_metrics_value_field")]
    pub value_field: String,
    /// 时间戳字段名（Unix 毫秒）；`None` = 不带时间戳。
    #[serde(default = "default_file_metrics_timestamp_field")]
    pub timestamp_field: Option<String>,
    /// 允许透传为 label 的记录字段名。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub label_fields: Vec<String>,
    /// 首次读到文件时从哪开始：`tail`（默认，只采新增）| `head`（从头读）。
    #[serde(default = "default_file_metrics_startup_position")]
    pub startup_position: String,
}

fn default_file_metrics_format() -> String {
    "jsonl".to_string()
}

fn default_file_metrics_name_field() -> String {
    "__name__".to_string()
}

fn default_file_metrics_value_field() -> String {
    "values".to_string()
}

fn default_file_metrics_timestamp_field() -> Option<String> {
    Some("ts".to_string())
}

fn is_default_file_metrics_timestamp_field(value: &Option<String>) -> bool {
    value.as_deref() == Some("ts")
}

fn default_file_metrics_startup_position() -> String {
    "tail".to_string()
}

impl FileMetricsSource {
    /// 形状校验：路径必须是绝对显式文件、周期合法、格式/字段名合法。
    pub fn validate(&self) -> Result<(), String> {
        if !is_explicit_path(&self.path) {
            return Err(format!(
                "FileMetrics.path {:?} 必须是绝对文件路径（不支持 glob / 相对路径）",
                self.path
            ));
        }
        if parse_interval_seconds(&self.interval).is_none() {
            return Err(format!(
                "FileMetrics.interval {:?} 不是合法周期（如 15s / 5m）",
                self.interval
            ));
        }
        if self.format != "jsonl" {
            return Err(format!(
                "FileMetrics.format {:?} 暂不支持（首期只支持 jsonl）",
                self.format
            ));
        }
        for (name, value) in [
            ("name_field", &self.name_field),
            ("value_field", &self.value_field),
        ] {
            if value.trim().is_empty() || value.chars().any(char::is_control) {
                return Err(format!("FileMetrics.{name} 不能为空或含控制字符"));
            }
        }
        if let Some(field) = &self.timestamp_field
            && (field.trim().is_empty() || field.chars().any(char::is_control))
        {
            return Err("FileMetrics.timestamp_field 不能为空或含控制字符".to_string());
        }
        for field in &self.label_fields {
            if field.trim().is_empty() || field.chars().any(char::is_control) {
                return Err("FileMetrics.label_fields 不能含空值或控制字符".to_string());
            }
        }
        if !matches!(self.startup_position.as_str(), "tail" | "head") {
            return Err(format!(
                "FileMetrics.startup_position {:?} 不在词表 [tail, head] 里",
                self.startup_position
            ));
        }
        Ok(())
    }
}

/// Windows 事件日志导出器的 Event ID 白名单/黑名单。
///
/// 位置：`Exporter` 来源的**参数**，由 contracts 统一定义形状；知识库/网关/agentd 共用
/// 同一份校验。它不是新的 family、source kind 或授权单位。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExporterEventFilter {
    /// 只保留这些 Event ID；空 = 不设白名单。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_event_ids: Vec<u32>,
    /// 去掉这些 Event ID；空 = 不设黑名单。与白名单同时存在时先按白名单、再去黑名单。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_event_ids: Vec<u32>,
}

impl ExporterEventFilter {
    /// 是否没有任何过滤条件（空过滤器不能表达"全部"以外的东西，解析时应当归一成 None）。
    pub fn is_empty(&self) -> bool {
        self.include_event_ids.is_empty() && self.exclude_event_ids.is_empty()
    }

    /// 形状校验：非空、无重复、无重叠、Event ID 在 Windows 的 0..=65535 范围内。
    pub fn validate(&self) -> Result<(), String> {
        if self.is_empty() {
            return Err("event_filter 的 include_event_ids / exclude_event_ids 不能都为空".into());
        }
        for (name, ids) in [
            ("include_event_ids", &self.include_event_ids),
            ("exclude_event_ids", &self.exclude_event_ids),
        ] {
            let mut seen = std::collections::BTreeSet::new();
            for id in ids {
                if *id > u32::from(u16::MAX) {
                    return Err(format!("{name} 含超出 Windows EventID 范围的取值 {id}"));
                }
                if !seen.insert(*id) {
                    return Err(format!("{name} 含重复的 EventID {id}"));
                }
            }
        }
        for id in &self.include_event_ids {
            if self.exclude_event_ids.contains(id) {
                return Err(format!(
                    "EventID {id} 同时在 include_event_ids 和 exclude_event_ids 里"
                ));
            }
        }
        Ok(())
    }
}

fn validate_event_filter_for_exporter(
    id: &str,
    filter: Option<&ExporterEventFilter>,
) -> Result<(), String> {
    let Some(filter) = filter else {
        return Ok(());
    };
    if !matches!(
        id,
        WIN_EVTX_SYSTEM | WIN_EVTX_APPLICATION | WIN_EVTX_CHANNEL
    ) {
        return Err(format!(
            "event_filter 只允许用于 Windows 事件日志导出器（win-evtx-*），不能用于 {id:?}"
        ));
    }
    filter.validate()
}

impl WorkSpecSourceV2 {
    /// 对应的 `CollectionSourceKind`：kind 名与内容形态都从它派生，避免多处手写。
    pub const fn source_kind(&self) -> CollectionSourceKind {
        match self {
            Self::FileGlob { .. } => CollectionSourceKind::FileGlob,
            Self::Exporter { .. } => CollectionSourceKind::Exporter,
            Self::UnifiedLogPredicate { .. } => CollectionSourceKind::UnifiedLogPredicate,
            Self::MetricInterval { .. } => CollectionSourceKind::MetricInterval,
            Self::KafkaCluster {} => CollectionSourceKind::KafkaCluster,
            Self::MysqlInstance {} => CollectionSourceKind::MysqlInstance,
            Self::PostgresInstance {} => CollectionSourceKind::PostgresInstance,
            Self::DorisCluster {} => CollectionSourceKind::DorisCluster,
            Self::KeyProcessMetrics { .. } => CollectionSourceKind::KeyProcessMetrics,
            Self::ContainerMetrics {} => CollectionSourceKind::ContainerMetrics,
            Self::HostFlow {} => CollectionSourceKind::HostFlow,
            Self::InterfaceFlow { .. } => CollectionSourceKind::InterfaceFlow,
            Self::WatchFlow { .. } => CollectionSourceKind::WatchFlow,
            Self::SysmonFlow { .. } => CollectionSourceKind::SysmonFlow,
            Self::FileMetrics { .. } => CollectionSourceKind::FileMetrics,
        }
    }

    /// 协议 kind 名（与 [`CollectionSourceKind::as_str`] 一致）。
    pub const fn kind_name(&self) -> &'static str {
        self.source_kind().as_str()
    }

    /// 这条来源对应的内容形态（与 [`CollectionSourceKind::content_kind`] 同源）。
    pub const fn content_kind(&self) -> &'static str {
        self.source_kind().content_kind()
    }

    /// 校验来源参数里不能由类型系统单独保证的部分（Event ID 过滤 / 文件指标参数）。
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Exporter {
                id, event_filter, ..
            } => validate_event_filter_for_exporter(id, event_filter.as_ref())?,
            Self::FileMetrics {
                path,
                interval,
                format,
                name_field,
                value_field,
                timestamp_field,
                label_fields,
                startup_position,
            } => FileMetricsSource {
                path: path.clone(),
                interval: interval.clone(),
                format: format.clone(),
                name_field: name_field.clone(),
                value_field: value_field.clone(),
                timestamp_field: timestamp_field.clone(),
                label_fields: label_fields.clone(),
                startup_position: startup_position.clone(),
            }
            .validate()?,
            _ => {}
        }
        Ok(())
    }
}

fn is_default_multiline(value: &String) -> bool {
    value == "none"
}

fn source_has_file_only_options(source: &WorkSpecSource) -> bool {
    source.multiline != "none"
        || !source.exclude_globs.is_empty()
        || !source.suffixes.is_empty()
        || !source.filters.is_empty()
        || !source.drop_if_contains.is_empty()
}

fn source_v1_to_v2(source: &WorkSpecSource) -> Result<WorkSpecSourceV2, String> {
    let kind = CollectionSourceKind::parse(&source.kind)
        .ok_or_else(|| format!("未知来源 kind {:?}", source.kind))?;
    if kind != CollectionSourceKind::FileGlob && source_has_file_only_options(source) {
        return Err(format!(
            "来源 kind {} 不能携带 FileGlob 专属参数（multiline / exclude_globs / suffixes / filters / drop_if_contains）",
            kind.as_str()
        ));
    }
    let reject_target = |reason: &str| -> Result<WorkSpecSourceV2, String> {
        Err(format!(
            "来源 {} 的 target {:?} 不合法：{reason}",
            kind.as_str(),
            source.target
        ))
    };
    match kind {
        CollectionSourceKind::FileGlob => Ok(WorkSpecSourceV2::FileGlob {
            target: source.target.clone(),
            multiline: source.multiline.clone(),
            exclude_globs: source.exclude_globs.clone(),
            suffixes: source.suffixes.clone(),
            filters: source.filters.clone(),
            drop_if_contains: source.drop_if_contains.clone(),
        }),
        CollectionSourceKind::Exporter => {
            let (id, arg) = parse_exporter_target(&source.target).ok_or_else(|| {
                format!(
                    "Exporter target {:?} 不是合法的 id 或 id:arg",
                    source.target
                )
            })?;
            validate_event_filter_for_exporter(id, source.event_filter.as_ref())?;
            Ok(WorkSpecSourceV2::Exporter {
                id: id.to_string(),
                arg: arg.map(str::to_string),
                event_filter: source.event_filter.clone(),
            })
        }
        CollectionSourceKind::UnifiedLogPredicate => {
            if source.target.trim().is_empty() {
                return reject_target("predicate 不能为空");
            }
            Ok(WorkSpecSourceV2::UnifiedLogPredicate {
                predicate: source.target.clone(),
            })
        }
        CollectionSourceKind::MetricInterval => {
            if parse_interval_seconds(&source.target).is_none() {
                return reject_target("不是合法的周期（如 15s / 5m）");
            }
            Ok(WorkSpecSourceV2::MetricInterval {
                interval: source.target.clone(),
            })
        }
        CollectionSourceKind::KafkaCluster => {
            if !kind.accepts_target(&source.target) {
                return reject_target("target 只认空或 auto");
            }
            Ok(WorkSpecSourceV2::KafkaCluster {})
        }
        CollectionSourceKind::MysqlInstance => {
            if !kind.accepts_target(&source.target) {
                return reject_target("target 只认空或 auto");
            }
            Ok(WorkSpecSourceV2::MysqlInstance {})
        }
        CollectionSourceKind::PostgresInstance => {
            if !kind.accepts_target(&source.target) {
                return reject_target("target 只认空或 auto");
            }
            Ok(WorkSpecSourceV2::PostgresInstance {})
        }
        CollectionSourceKind::DorisCluster => {
            if !kind.accepts_target(&source.target) {
                return reject_target("target 只认空或 auto");
            }
            Ok(WorkSpecSourceV2::DorisCluster {})
        }
        CollectionSourceKind::KeyProcessMetrics => {
            if !kind.accepts_target(&source.target) {
                return reject_target("不是合法的关键进程签名列表");
            }
            Ok(WorkSpecSourceV2::KeyProcessMetrics {
                target: source.target.clone(),
            })
        }
        CollectionSourceKind::ContainerMetrics => {
            if !kind.accepts_target(&source.target) {
                return reject_target("target 只认空或 auto");
            }
            Ok(WorkSpecSourceV2::ContainerMetrics {})
        }
        CollectionSourceKind::HostFlow => {
            if !kind.accepts_target(&source.target) {
                return reject_target("target 只认空或 auto");
            }
            Ok(WorkSpecSourceV2::HostFlow {})
        }
        CollectionSourceKind::InterfaceFlow => {
            if !kind.accepts_target(&source.target)
                && !is_platform_interface_flow_target(&source.target)
            {
                return reject_target("应为 iface:<name>、platform 或合法目标");
            }
            Ok(WorkSpecSourceV2::InterfaceFlow {
                target: source.target.clone(),
            })
        }
        CollectionSourceKind::WatchFlow => {
            if !kind.accepts_target(&source.target) {
                return reject_target("不是合法的 WatchFlow 规则");
            }
            Ok(WorkSpecSourceV2::WatchFlow {
                target: source.target.clone(),
            })
        }
        CollectionSourceKind::SysmonFlow => {
            if !kind.accepts_target(&source.target) {
                return reject_target("应为 Microsoft-Windows-Sysmon/Operational");
            }
            Ok(WorkSpecSourceV2::SysmonFlow {
                target: source.target.clone(),
            })
        }
        CollectionSourceKind::FileMetrics => {
            let config = source.file_metrics.clone().ok_or_else(|| {
                "FileMetrics 来源缺少 file_metrics 参数（path / interval 等）".to_string()
            })?;
            if config.path != source.target {
                return Err(format!(
                    "FileMetrics target {:?} 与 file_metrics.path {:?} 不一致",
                    source.target, config.path
                ));
            }
            config.validate()?;
            Ok(WorkSpecSourceV2::FileMetrics {
                path: config.path,
                interval: config.interval,
                format: config.format,
                name_field: config.name_field,
                value_field: config.value_field,
                timestamp_field: config.timestamp_field,
                label_fields: config.label_fields,
                startup_position: config.startup_position,
            })
        }
    }
}

fn default_v1_source(kind: CollectionSourceKind, target: String) -> WorkSpecSource {
    WorkSpecSource {
        event_filter: None,
        file_metrics: None,
        kind: kind.as_str().to_string(),
        target,
        multiline: default_multiline(),
        exclude_globs: Vec::new(),
        suffixes: Vec::new(),
        filters: ContainerFilters::default(),
        drop_if_contains: Vec::new(),
    }
}

fn source_v2_to_v1(source: &WorkSpecSourceV2) -> WorkSpecSource {
    let kind = source.source_kind();
    match source {
        WorkSpecSourceV2::FileGlob {
            target,
            multiline,
            exclude_globs,
            suffixes,
            filters,
            drop_if_contains,
        } => WorkSpecSource {
            event_filter: None,
            file_metrics: None,
            kind: kind.as_str().to_string(),
            target: target.clone(),
            multiline: multiline.clone(),
            exclude_globs: exclude_globs.clone(),
            suffixes: suffixes.clone(),
            filters: filters.clone(),
            drop_if_contains: drop_if_contains.clone(),
        },
        WorkSpecSourceV2::Exporter {
            id,
            arg,
            event_filter,
        } => {
            let target = match arg {
                Some(arg) => format!("{id}:{arg}"),
                None => id.clone(),
            };
            let mut source = default_v1_source(kind, target);
            source.event_filter = event_filter.clone();
            source
        }
        WorkSpecSourceV2::UnifiedLogPredicate { predicate } => {
            default_v1_source(kind, predicate.clone())
        }
        WorkSpecSourceV2::MetricInterval { interval } => default_v1_source(kind, interval.clone()),
        WorkSpecSourceV2::KafkaCluster {}
        | WorkSpecSourceV2::MysqlInstance {}
        | WorkSpecSourceV2::PostgresInstance {}
        | WorkSpecSourceV2::DorisCluster {}
        | WorkSpecSourceV2::ContainerMetrics {}
        | WorkSpecSourceV2::HostFlow {} => default_v1_source(kind, AUTO_TARGET.to_string()),
        WorkSpecSourceV2::KeyProcessMetrics { target }
        | WorkSpecSourceV2::InterfaceFlow { target }
        | WorkSpecSourceV2::WatchFlow { target }
        | WorkSpecSourceV2::SysmonFlow { target } => default_v1_source(kind, target.clone()),
        WorkSpecSourceV2::FileMetrics {
            path,
            interval,
            format,
            name_field,
            value_field,
            timestamp_field,
            label_fields,
            startup_position,
        } => {
            let mut source = default_v1_source(kind, path.clone());
            source.file_metrics = Some(FileMetricsSource {
                path: path.clone(),
                interval: interval.clone(),
                format: format.clone(),
                name_field: name_field.clone(),
                value_field: value_field.clone(),
                timestamp_field: timestamp_field.clone(),
                label_fields: label_fields.clone(),
                startup_position: startup_position.clone(),
            });
            source
        }
    }
}

impl WorkSpecV2 {
    /// 解析 v2 `WorkSpec`（校验 `schema_version == "v2"`）。
    pub fn parse(spec: &str) -> Result<Self, WorkSpecError> {
        let parsed: Self = serde_json::from_str(spec)?;
        if parsed.schema_version != WORK_SPEC_SCHEMA_VERSION_V2 {
            return Err(WorkSpecError::schema(format!(
                "WorkSpec schema_version {:?} 不是 {:?}",
                parsed.schema_version, WORK_SPEC_SCHEMA_VERSION_V2
            )));
        }
        for unit in &parsed.units {
            for source in &unit.sources {
                source.validate().map_err(WorkSpecError::schema)?;
            }
        }
        Ok(parsed)
    }

    /// 序列化 v2 `WorkSpec`（字段顺序固定）。
    pub fn encode(&self) -> Result<String, WorkSpecError> {
        Ok(serde_json::to_string(self)?)
    }

    /// 从 v1 `WorkSpec` 升级到 v2（校验跨 kind 参数与目标形态）。
    pub fn from_v1(v1: &WorkSpec) -> Result<Self, WorkSpecError> {
        let units = v1
            .units
            .iter()
            .map(|unit| {
                let sources = unit
                    .sources
                    .iter()
                    .map(source_v1_to_v2)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(WorkSpecError::schema)?;
                Ok(WorkSpecUnitV2 {
                    unit_id: unit.unit_id.clone(),
                    capability: unit.capability.clone(),
                    rule_ref: unit.rule_ref.clone(),
                    requires_privilege: unit.requires_privilege.clone(),
                    sources,
                })
            })
            .collect::<Result<Vec<_>, WorkSpecError>>()?;
        Ok(Self {
            schema_version: WORK_SPEC_SCHEMA_VERSION_V2.to_string(),
            units,
        })
    }

    /// 降级/编码为 v1（给只认识 v1 的旧 agentd；D5 协商的裁剪结果）。
    pub fn to_v1(&self) -> WorkSpec {
        WorkSpec {
            units: self
                .units
                .iter()
                .map(|unit| WorkSpecUnit {
                    unit_id: unit.unit_id.clone(),
                    capability: unit.capability.clone(),
                    rule_ref: unit.rule_ref.clone(),
                    requires_privilege: unit.requires_privilege.clone(),
                    sources: unit.sources.iter().map(source_v2_to_v1).collect(),
                    sensitivity: None,
                })
                .collect(),
        }
    }
}

/// 一份常驻工作的 v3 工作参数（v2 强类型来源 + 每单元有效敏感度元数据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkSpecV3 {
    /// 必须为 [`WORK_SPEC_SCHEMA_VERSION_V3`]。
    pub schema_version: String,
    #[serde(default)]
    pub units: Vec<WorkSpecUnitV3>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkSpecUnitV3 {
    pub unit_id: String,
    pub capability: String,
    #[serde(default)]
    pub rule_ref: String,
    #[serde(default)]
    pub requires_privilege: String,
    #[serde(default)]
    pub sources: Vec<WorkSpecSourceV2>,
    pub sensitivity: UnitSensitivity,
}

impl WorkSpecV3 {
    /// 解析 v3 `WorkSpec`（校验 `schema_version == "v3"` 与策略元数据闭集）。
    pub fn parse(spec: &str) -> Result<Self, WorkSpecError> {
        let parsed: Self = serde_json::from_str(spec)?;
        if parsed.schema_version != WORK_SPEC_SCHEMA_VERSION_V3 {
            return Err(WorkSpecError::schema(format!(
                "WorkSpec schema_version {:?} 不是 {:?}",
                parsed.schema_version, WORK_SPEC_SCHEMA_VERSION_V3
            )));
        }
        for unit in &parsed.units {
            unit.sensitivity.validate().map_err(WorkSpecError::schema)?;
            for source in &unit.sources {
                source.validate().map_err(WorkSpecError::schema)?;
            }
        }
        Ok(parsed)
    }

    pub fn encode(&self) -> Result<String, WorkSpecError> {
        Ok(serde_json::to_string(self)?)
    }

    /// 从内存 v1 形状升级为 v3（要求每个单元已带 sensitivity）。
    pub fn from_v1(v1: &WorkSpec) -> Result<Self, WorkSpecError> {
        let units = v1
            .units
            .iter()
            .map(|unit| {
                let sensitivity = unit.sensitivity.clone().ok_or_else(|| {
                    WorkSpecError::schema(format!(
                        "unit {:?} 缺少 sensitivity，不能编码为 WorkSpec v3",
                        unit.unit_id
                    ))
                })?;
                sensitivity.validate().map_err(WorkSpecError::schema)?;
                let sources = unit
                    .sources
                    .iter()
                    .map(source_v1_to_v2)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(WorkSpecError::schema)?;
                Ok(WorkSpecUnitV3 {
                    unit_id: unit.unit_id.clone(),
                    capability: unit.capability.clone(),
                    rule_ref: unit.rule_ref.clone(),
                    requires_privilege: unit.requires_privilege.clone(),
                    sources,
                    sensitivity,
                })
            })
            .collect::<Result<Vec<_>, WorkSpecError>>()?;
        Ok(Self {
            schema_version: WORK_SPEC_SCHEMA_VERSION_V3.to_string(),
            units,
        })
    }

    pub fn to_v1(&self) -> WorkSpec {
        WorkSpec {
            units: self
                .units
                .iter()
                .map(|unit| WorkSpecUnit {
                    unit_id: unit.unit_id.clone(),
                    capability: unit.capability.clone(),
                    rule_ref: unit.rule_ref.clone(),
                    requires_privilege: unit.requires_privilege.clone(),
                    sources: unit.sources.iter().map(source_v2_to_v1).collect(),
                    sensitivity: Some(unit.sensitivity.clone()),
                })
                .collect(),
        }
    }
}

impl WorkSpec {
    /// 升级到 v2（失败返回原因，不静默丢弃非法字段）。
    pub fn to_v2(&self) -> Result<WorkSpecV2, WorkSpecError> {
        WorkSpecV2::from_v1(self)
    }

    /// 从 v2 降级/还原为 v1 内存形状。
    pub fn from_v2(v2: &WorkSpecV2) -> Self {
        v2.to_v1()
    }
}

/// 采集能力（`WorkSpecUnit.capability`）。
///
/// 网关按能力做派单闸门（该面至少一个 `active` 单元），agentd 按能力分派采集器。
pub mod capability {
    pub const COLLECT_LOGS: &str = "collect_logs";
    pub const COLLECT_METRICS: &str = "collect_metrics";
    /// 流记录能力（D3 加性新增）：由 `ContentKind=FlowRecords` 派生。
    /// 旧流单元可能仍写 `collect_logs` 兼容到迁移收口，不再新建。
    pub const COLLECT_FLOWS: &str = "collect_flows";
    pub const ALL: &[&str] = &[COLLECT_LOGS, COLLECT_METRICS, COLLECT_FLOWS];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value.trim())
    }
}

/// 采集内容的形态（轴 A；D3 闭集）。
///
/// 单元继承所属面的 `content_kind`；`capability` 由它派生：
/// `Logs → collect_logs`、`Metrics → collect_metrics`、`FlowRecords → collect_flows`。
pub mod content_kind {
    pub const LOGS: &str = "Logs";
    pub const METRICS: &str = "Metrics";
    pub const FLOW_RECORDS: &str = "FlowRecords";

    pub const ALL: &[&str] = &[LOGS, METRICS, FLOW_RECORDS];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value.trim())
    }

    /// 由形态派生能力（与 [`super::capability`] 对应）。
    ///
    /// 直接匹配常量而不是字节字面量：常量改名/改值时映射会自动跟随。
    pub fn capability_of(value: &str) -> Option<&'static str> {
        if value == LOGS {
            Some(super::capability::COLLECT_LOGS)
        } else if value == METRICS {
            Some(super::capability::COLLECT_METRICS)
        } else if value == FLOW_RECORDS {
            Some(super::capability::COLLECT_FLOWS)
        } else {
            None
        }
    }
}

/// 执行形态（轴 B；D2 闭集）：单元来源怎么持续执行。
///
/// 由来源 kind 派生（见 [`CollectionSourceKind::execution_shape`]），不写进目录。
/// `rule_watch` 是常驻观察（`InternalFlow`），`bounded_watch` 是限时观测（`command_kind=watch_flow`）。
pub mod execution_shape {
    pub const CONTINUOUS_TAIL: &str = "continuous_tail";
    pub const PERIODIC_EXPORT: &str = "periodic_export";
    pub const PERIODIC_METRIC: &str = "periodic_metric";
    pub const WINDOW_AGGREGATE: &str = "window_aggregate";
    pub const RULE_WATCH: &str = "rule_watch";
    pub const BOUNDED_WATCH: &str = "bounded_watch";
    pub const ALL: &[&str] = &[
        CONTINUOUS_TAIL,
        PERIODIC_EXPORT,
        PERIODIC_METRIC,
        WINDOW_AGGREGATE,
        RULE_WATCH,
        BOUNDED_WATCH,
    ];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value.trim())
    }
}

/// 目标寻址模式（轴 C；D2 闭集）：谁决定来源的 `target`。
///
/// 与 `SourceKind` 一样是来源的契约属性（见 [`CollectionSourceKind::target_mode`]），
/// 不在知识库目录里重复声明。
pub mod target_mode {
    pub const CURATED_PATH: &str = "curated_path";
    pub const CURATED_EXPORTER: &str = "curated_exporter";
    pub const CURATED_PREDICATE: &str = "curated_predicate";
    pub const INTERVAL: &str = "interval";
    pub const SELF_DISCOVERED: &str = "self_discovered";
    pub const CURATED_SIGNATURE: &str = "curated_signature";
    pub const PLATFORM_ASSIGNED: &str = "platform_assigned";
    pub const RULE_DSL: &str = "rule_dsl";
    pub const ALL: &[&str] = &[
        CURATED_PATH,
        CURATED_EXPORTER,
        CURATED_PREDICATE,
        INTERVAL,
        SELF_DISCOVERED,
        CURATED_SIGNATURE,
        PLATFORM_ASSIGNED,
        RULE_DSL,
    ];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value.trim())
    }
}

/// 参数 schema 字段类型（轴 G；D2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceParamKind {
    String,
    OptionalString,
    StringList,
    ContainerFilters,
    EventFilter,
}

/// 一种来源的参数 schema 字段描述（与 [`WorkSpecSourceV2`] 的字段一一对应）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceParamSpec {
    pub name: &'static str,
    pub kind: SourceParamKind,
    pub required: bool,
}

impl SourceParamSpec {
    pub const fn new(name: &'static str, kind: SourceParamKind, required: bool) -> Self {
        Self {
            name,
            kind,
            required,
        }
    }
}

const NO_PARAMS: &[SourceParamSpec] = &[];
const FILE_GLOB_PARAMS: &[SourceParamSpec] = &[
    SourceParamSpec::new("target", SourceParamKind::String, true),
    SourceParamSpec::new("multiline", SourceParamKind::String, false),
    SourceParamSpec::new("exclude_globs", SourceParamKind::StringList, false),
    SourceParamSpec::new("suffixes", SourceParamKind::StringList, false),
    SourceParamSpec::new("filters", SourceParamKind::ContainerFilters, false),
    SourceParamSpec::new("drop_if_contains", SourceParamKind::StringList, false),
];
const EXPORTER_PARAMS: &[SourceParamSpec] = &[
    SourceParamSpec::new("id", SourceParamKind::String, true),
    SourceParamSpec::new("arg", SourceParamKind::OptionalString, false),
    SourceParamSpec::new("event_filter", SourceParamKind::EventFilter, false),
];
const PREDICATE_PARAMS: &[SourceParamSpec] = &[SourceParamSpec::new(
    "predicate",
    SourceParamKind::String,
    true,
)];
const INTERVAL_PARAMS: &[SourceParamSpec] = &[SourceParamSpec::new(
    "interval",
    SourceParamKind::String,
    true,
)];
const TARGET_PARAMS: &[SourceParamSpec] = &[SourceParamSpec::new(
    "target",
    SourceParamKind::String,
    true,
)];
const FILE_METRICS_PARAMS: &[SourceParamSpec] = &[
    SourceParamSpec::new("path", SourceParamKind::String, true),
    SourceParamSpec::new("interval", SourceParamKind::String, true),
    SourceParamSpec::new("format", SourceParamKind::String, false),
    SourceParamSpec::new("name_field", SourceParamKind::String, false),
    SourceParamSpec::new("value_field", SourceParamKind::String, false),
    SourceParamSpec::new("timestamp_field", SourceParamKind::OptionalString, false),
    SourceParamSpec::new("label_fields", SourceParamKind::StringList, false),
    SourceParamSpec::new("startup_position", SourceParamKind::String, false),
];

/// 一种来源的参数 schema（轴 G；D2）：契约可构造即合法，未知字段由 `deny_unknown_fields` 拒绝。
pub const fn source_param_schema(kind: CollectionSourceKind) -> &'static [SourceParamSpec] {
    match kind {
        CollectionSourceKind::FileGlob => FILE_GLOB_PARAMS,
        CollectionSourceKind::Exporter => EXPORTER_PARAMS,
        CollectionSourceKind::UnifiedLogPredicate => PREDICATE_PARAMS,
        CollectionSourceKind::MetricInterval => INTERVAL_PARAMS,
        CollectionSourceKind::KafkaCluster
        | CollectionSourceKind::MysqlInstance
        | CollectionSourceKind::PostgresInstance
        | CollectionSourceKind::DorisCluster
        | CollectionSourceKind::ContainerMetrics
        | CollectionSourceKind::HostFlow => NO_PARAMS,
        CollectionSourceKind::KeyProcessMetrics
        | CollectionSourceKind::InterfaceFlow
        | CollectionSourceKind::WatchFlow
        | CollectionSourceKind::SysmonFlow => TARGET_PARAMS,
        CollectionSourceKind::FileMetrics => FILE_METRICS_PARAMS,
    }
}

/// 采集面的作用域（轴 E；D4 闭集）。
pub mod collection_scope {
    pub const HOST: &str = "host";
    pub const CONTAINER: &str = "container";
    pub const SERVICE_INSTANCE: &str = "service_instance";
    pub const ALL: &[&str] = &[HOST, CONTAINER, SERVICE_INSTANCE];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value.trim())
    }
}

// 敏感度两维（轴 F；D9）的唯一真源在 `crate::sensitivity`。
// 这里保留 `work::impact_scope` / `work::exploitability` 的路径兼容，避免同一闭集两处定义。
pub use crate::sensitivity::{exploitability, impact_scope};

/// 单元的来源（D8 闭集）：知识库策展 or 按主机配置物化。
pub mod unit_origin {
    pub const CURATED: &str = "curated";
    pub const HOST_CONFIG: &str = "host_config";
    pub const ALL: &[&str] = &[CURATED, HOST_CONFIG];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value.trim())
    }
}

/// 外部系统采集唯一支持的 `target`：端点**只能**来自 agent 本机自探。
///
/// 写具体地址（`10.0.0.5:5432` / `db.intra:9092`）一律不支持：那等于给网关开一个
/// 「让任意主机去连任意地址」的 SSRF 面。要采远端库需要单独评审，不在本约定里。
pub const AUTO_TARGET: &str = "auto";

/// 采集来源 kind（`WorkSpecSource.kind`）。
///
/// 前四个是日志 / 通用周期来源；后四个是**外部系统指标**，与 agentd 的采集域一一对应：
///
/// | kind | agentd 采集域 | 说明 |
/// |---|---|---|
/// | `KafkaCluster` | `kafka_broker_metrics` | broker 拓扑 / 容量 / 消费组 lag |
/// | `MysqlInstance` | `mysql_metrics` | MySQL / TiDB |
/// | `PostgresInstance` | `pg_metrics` | PostgreSQL |
/// | `DorisCluster` | `doris_metrics` | Doris FE（`SHOW BACKENDS`）|
/// | `KeyProcessMetrics` | `process_metrics` | 按策展签名选出的关键进程 |
/// | `ContainerMetrics` | `container_metrics` | 容器的 cgroup / 运行时读数 |
///
/// 这张表就是 [`Self::metric_domain`]：**域归属由单元的来源声明**，不由面名查表 ——
/// 面是策展概念（“要看见什么”），域是运行时的命名空间；用面名查表就得每加/拆一个面
/// 都改 agentd。
///
/// 自探域（Kafka / MySQL / PG / Doris / 容器）与 `HostFlow` 的 `target` **只认 `auto`**
/// （空也算，兼容旧网关），见 [`Self::accepts_target`]。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CollectionSourceKind {
    FileGlob,
    Exporter,
    UnifiedLogPredicate,
    MetricInterval,
    KafkaCluster,
    MysqlInstance,
    PostgresInstance,
    DorisCluster,
    /// 关键进程指标：`target` 是**匹配签名列表**（`unit:` / `exe:` / `port:` / `cmdline:`），
    /// 具体选哪些进程由 agentd 本机判定（与各外部系统“端点只来自自探”同一条纪律）。
    /// 语法与校验见 [`parse_key_process_target`]。
    KeyProcessMetrics,
    /// 容器运行指标（每容器一条序列，采集域 `container_metrics`）。
    ///
    /// `target` 只认 `auto`（含空）：**采哪些容器是本机事实**（发现侧扫到的容器运行时），
    /// 平台指定不出来。载体差异（Linux 的宿主 `/proc` + cgroup / macOS 的 Docker Engine API）
    /// 落在 agentd 的探针模式（`container.probe.mode`）与缺失项上，不换 kind ——
    /// 两种载体观测的是**同一个对象、同一套指标名**，与 `HostFlow` 那种“换载体换覆盖”不同。
    ContainerMetrics,
    /// 主机流记录：对外网卡上的 TCP/UDP/ICMP 五元组窗口聚合
    /// （设计见 `wist-agentd/docs/design/host-ebpf-flow-collection.md`）。
    ///
    /// `target` 只认 `auto`（含空）：观测哪张网卡是**本机事实**，平台指定不出来。
    /// 载体是 tc + eBPF；换载体（XDP / pod veth / conntrack）应新增 kind，不复用本值 ——
    /// 不同载体的覆盖与计数口径不同，混在一个 kind 里会让数据无法解释。
    HostFlow,
    /// 网卡全流量：指定 netdev 上**不做地址范围过滤**的 TCP/UDP/ICMP 五元组窗口聚合。
    ///
    /// 为什么单开 kind 而不是给 [`Self::HostFlow`] 加 scope 取值 —— 就是上面那条纪律本身：
    /// - **口径不同**：`HostFlow` 的定义是「只留一端是公网」，混采后同一个 kind 下的
    ///   `bytes` 不可加，「对外流量」这个指标失去含义；
    /// - **授权不同**：全流量能看到内网东西向的元数据，必须能单独给、单独撤、单独审计；
    /// - **状态不同**：采集状态按 family 折叠，混在一起就分不出「公网面正常、全流量面 qdisc 冲突」；
    /// - **资源不同**：聚合表 LRU 是整表淘汰，混用会让高频面挤掉公网面的桶。
    ///
    /// 与 `HostFlow` 的关键差别在 `target`：这里**必须**写明网卡（`iface:<name>`），
    /// 不接受 `auto` —— 观测哪张卡是下发方的意图，不是本机的启发式。
    /// 语法与校验见 [`parse_interface_flow_target`]。
    ///
    /// 目录是全网一份、网卡名却是每台机器的事，所以 target 还可以写
    /// [`INTERFACE_FLOW_PLATFORM_TARGET`]（`platform`）：那是一个**声明**——
    /// “网卡由平台按主机指定”——由网关派活前替换成具体名字。
    ///
    /// 记录形状与 `HostFlow` 当前完全相同，但版本闸门不同（`wist.nic_flow/v1`），
    /// 见 [`crate::nic_flow`]。
    InterfaceFlow,
    /// 内网关注流量：按平台下发的规则（CIDR/端口）采集内网到内网的会话级记录。
    ///
    /// 与 `HostFlow` / `InterfaceFlow` 并列的第三个采集面：
    /// - `target` 是**一条规则**，语法与校验见 [`crate::watch_flow_rule::parse_watch_flow_target`]：
    ///   `rule:<id>|cidr:<cidr>[|cidr:...][|port:<n>...][|iface:<name>]`；
    /// - 记录 schema 是 `wist.internal_flow/v1`（会话级、带 `rule_id` 与来源判定），
    ///   不复用 `wist.host_flow/v1` / `wist.nic_flow/v1`（那两个是 `deny_unknown_fields` 的窗口记录）；
    /// - 未授权/未配置时行为与其他面一样：不采、不上送。
    WatchFlow,
    /// Sysmon 网络连接事件（Windows）：读取 `Microsoft-Windows-Sysmon/Operational` 通道的
    /// Event ID 3，映射为 `wist.sysmon_flow/v1` 连接事件记录（设计见
    /// `wist-agentd/docs/design/windows-sysmon-flow-design.md`）。
    ///
    /// 与 `HostFlow` / `WatchFlow` 的关键差别：没有网卡/流量字节（Sysmon 给不了），
    /// 一条记录 = 一次连接事件，不是窗口聚合；因此记录 schema 单独一套。
    SysmonFlow,
    /// 本地文件指标来源：周期增量读取文件里的指标记录，按记录原样透传
    /// `name` / `value` / `timestamp` / label（agentd 不解释指标名与值语义）。
    FileMetrics,
}

impl CollectionSourceKind {
    /// 这条来源的执行形态（轴 B；D2）。
    pub const fn execution_shape(self) -> &'static str {
        match self {
            Self::FileGlob => execution_shape::CONTINUOUS_TAIL,
            Self::Exporter | Self::UnifiedLogPredicate => execution_shape::PERIODIC_EXPORT,
            Self::MetricInterval
            | Self::KafkaCluster
            | Self::MysqlInstance
            | Self::PostgresInstance
            | Self::DorisCluster
            | Self::KeyProcessMetrics
            | Self::ContainerMetrics
            | Self::FileMetrics => execution_shape::PERIODIC_METRIC,
            Self::HostFlow | Self::InterfaceFlow => execution_shape::WINDOW_AGGREGATE,
            Self::WatchFlow => execution_shape::RULE_WATCH,
            Self::SysmonFlow => execution_shape::PERIODIC_EXPORT,
        }
    }

    /// 谁决定这条来源的目标（轴 C；D2）。
    pub const fn target_mode(self) -> &'static str {
        match self {
            Self::FileGlob | Self::FileMetrics => target_mode::CURATED_PATH,
            Self::Exporter => target_mode::CURATED_EXPORTER,
            Self::UnifiedLogPredicate => target_mode::CURATED_PREDICATE,
            Self::MetricInterval => target_mode::INTERVAL,
            Self::KafkaCluster
            | Self::MysqlInstance
            | Self::PostgresInstance
            | Self::DorisCluster
            | Self::ContainerMetrics
            | Self::HostFlow => target_mode::SELF_DISCOVERED,
            Self::KeyProcessMetrics => target_mode::CURATED_SIGNATURE,
            Self::InterfaceFlow => target_mode::PLATFORM_ASSIGNED,
            Self::WatchFlow => target_mode::RULE_DSL,
            Self::SysmonFlow => target_mode::CURATED_EXPORTER,
        }
    }

    /// 这条来源的参数 schema（轴 G；D2）。
    pub const fn param_schema(self) -> &'static [SourceParamSpec] {
        source_param_schema(self)
    }

    pub const ALL: [Self; 15] = [
        Self::FileGlob,
        Self::Exporter,
        Self::UnifiedLogPredicate,
        Self::MetricInterval,
        Self::KafkaCluster,
        Self::MysqlInstance,
        Self::PostgresInstance,
        Self::DorisCluster,
        Self::KeyProcessMetrics,
        Self::ContainerMetrics,
        Self::HostFlow,
        Self::InterfaceFlow,
        Self::WatchFlow,
        Self::SysmonFlow,
        Self::FileMetrics,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FileGlob => "FileGlob",
            Self::Exporter => "Exporter",
            Self::UnifiedLogPredicate => "UnifiedLogPredicate",
            Self::MetricInterval => "MetricInterval",
            Self::KafkaCluster => "KafkaCluster",
            Self::MysqlInstance => "MysqlInstance",
            Self::PostgresInstance => "PostgresInstance",
            Self::DorisCluster => "DorisCluster",
            Self::KeyProcessMetrics => "KeyProcessMetrics",
            Self::ContainerMetrics => "ContainerMetrics",
            Self::HostFlow => "HostFlow",
            Self::InterfaceFlow => "InterfaceFlow",
            Self::WatchFlow => "WatchFlow",
            Self::SysmonFlow => "SysmonFlow",
            Self::FileMetrics => "FileMetrics",
        }
    }

    /// 这条来源形态对应的内容形态（轴 A；来源 kind → `ContentKind` 的闭集映射，D3）。
    ///
    /// 不再用「`metric_domain()` 是否为空」推断日志/流：来源自身声明内容形态。
    pub const fn content_kind(self) -> &'static str {
        match self {
            Self::FileGlob | Self::Exporter | Self::UnifiedLogPredicate => content_kind::LOGS,
            Self::MetricInterval
            | Self::KafkaCluster
            | Self::MysqlInstance
            | Self::PostgresInstance
            | Self::DorisCluster
            | Self::KeyProcessMetrics
            | Self::ContainerMetrics
            | Self::FileMetrics => content_kind::METRICS,
            Self::HostFlow | Self::InterfaceFlow | Self::WatchFlow | Self::SysmonFlow => {
                content_kind::FLOW_RECORDS
            }
        }
    }

    /// 严格匹配（kind 是协议的一部分，不做大小写折叠）。
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == text.trim())
    }

    pub fn from_source(source: &WorkSpecSource) -> Option<Self> {
        Self::parse(&source.kind)
    }

    /// 端点 / 观测对象是否**只**来自 agent 本机自探（`target` 只认 `auto`）。
    ///
    /// 这里包含两类：外部系统的端点（Kafka / MySQL / PG / Doris，写地址等于给网关开
    /// SSRF 面）与主机的本地事实（`HostFlow` 的网卡，平台根本不知道目标机器的接口名）。
    ///
    /// **这不是“target 是否受限”的唯一谓词**：`KeyProcessMetrics` 的 `target` 同样受限
    ///（必须是签名列表），但它不是 `auto` 型。判断“这条来源能不能吃这个 target”
    /// **一律用 [`Self::accepts_target`]**，不要用它。
    pub const fn auto_target_only(self) -> bool {
        matches!(
            self,
            Self::KafkaCluster
                | Self::MysqlInstance
                | Self::PostgresInstance
                | Self::DorisCluster
                | Self::ContainerMetrics
                | Self::HostFlow
        )
    }

    /// 这条来源是否允许采集。
    ///
    /// **网关与 agentd 判定“某个 kind 能不能吃这个 target”只应调这一个函数**，
    /// 不要再旁路用 [`Self::auto_target_only`] 拼条件 —— 那样会漏掉 `KeyProcessMetrics`。
    ///
    /// - 自探域（Kafka / MySQL / PG / Doris / 容器）与 `HostFlow`：`target` 只能空或 `auto`；
    /// - 关键进程指标：`target` 是签名列表，**必须能解析**（未知前缀 / 空值 / 值里带空白一律拒）；
    /// - 网卡全流量：`target` 是 `iface:<name>`（不接受空，也不接受 `auto`）；
    ///   [`INTERFACE_FLOW_PLATFORM_TARGET`]（`platform`）**不算可执行** —— 那是目录里
    ///   给**网关**看的声明，agentd 拿到它解不出网卡名。派发侧的谓词是
    ///   [`is_dispatchable_source`]。
    /// - 其余 kind 不看（文件路径等由 [`is_executable_source`] 判）。
    pub fn accepts_target(self, target: &str) -> bool {
        match self {
            Self::KafkaCluster
            | Self::MysqlInstance
            | Self::PostgresInstance
            | Self::DorisCluster
            | Self::ContainerMetrics
            | Self::HostFlow => {
                let target = target.trim();
                target.is_empty() || target.eq_ignore_ascii_case(AUTO_TARGET)
            }
            Self::KeyProcessMetrics => parse_key_process_target(target).is_ok(),
            Self::InterfaceFlow => parse_interface_flow_target(target).is_ok(),
            Self::WatchFlow => crate::watch_flow_rule::parse_watch_flow_target(target).is_ok(),
            Self::SysmonFlow => target
                .trim()
                .eq_ignore_ascii_case(crate::sysmon_flow::CHANNEL_SYSMON_OPERATIONAL),
            _ => true,
        }
    }

    /// 这个来源 kind 对应的 agentd 采集域；`None` = 它不声明指标域。
    ///
    /// **域归属由单元的来源声明，不由面名查表**（见枚举文档里的那张表）。agentd 的采集记账
    /// 按它把「采成没采成」挂到域上；面改名 / 拆面不再牵动运行时。
    ///
    /// `MetricInterval` 刻意返回 `None`：它是**周期载体**，出现在主机 / 进程 / 容器每个指标单元里。
    /// 主机指标单元只带它（没有别的域声明）—— 那条特例由 agentd `collection_health` 显式成文
    /// （“无域声明的纯周期指标单元 = `host_metrics`”），而不是在这里偷偺。
    pub const fn metric_domain(self) -> Option<&'static str> {
        match self {
            Self::KeyProcessMetrics => Some("process_metrics"),
            Self::ContainerMetrics => Some("container_metrics"),
            Self::KafkaCluster => Some("kafka_broker_metrics"),
            Self::MysqlInstance => Some("mysql_metrics"),
            Self::PostgresInstance => Some("pg_metrics"),
            Self::DorisCluster => Some("doris_metrics"),
            Self::FileMetrics => Some("file_metrics"),
            _ => None,
        }
    }
}

pub use crate::watch_flow_rule::{
    WatchFlowCidr, WatchFlowTarget, WatchFlowTargetError, parse_watch_flow_target,
};

/// 网卡名的上限：`IFNAMSIZ - 1`（内核建不出更长的 netdev，这里就拒）。
pub const IFNAME_MAX_LEN: usize = 15;

/// [`CollectionSourceKind::InterfaceFlow`] 的「**网卡由平台按主机落实**」target。
///
/// 背景：产品内容（采集目录）是全网一份，而**每台主机的网卡名不一样**（NetBird 的
/// 覆盖网接口可能是 `wt0`、`wt1`、`enp1s0`…）。让目录写死一个名字，就等于把某台机器的
/// 局部事实当成了全网事实：写 `wt0` 的主机采不到 `wt1`，反之亦然。
///
/// 所以目录只声明**能力**（“在平台指定的网卡上采全流量”），具体名字由网关按**主机**存一份，
/// 派活前替换成 `iface:<name>`：
///
/// ```text
/// 目录: kind = "InterfaceFlow", target = "platform"
/// 网关: agent-a 配了 eth9 → 下发 target = "iface:eth9"
///        没配           → 这个单元不派（不适用，也不报错）
/// ```
///
/// **agentd 永远不会读到这个值**：它收到 `platform` 就说明网关漏了替换那一步，
/// 应当把它当「不可执行的来源」如实报出来（`unsupported`），而不是自己猜一张网卡。
pub const INTERFACE_FLOW_PLATFORM_TARGET: &str = "platform";

/// 这条 `InterfaceFlow` target 是不是 [`INTERFACE_FLOW_PLATFORM_TARGET`]。
///
/// 与 `auto` 同口径做**大小写不敏感**比较（配置/API 里写成 `Platform` 不该变成
/// “认不出来于是不采”）。
pub fn is_platform_interface_flow_target(target: &str) -> bool {
    target
        .trim()
        .eq_ignore_ascii_case(INTERFACE_FLOW_PLATFORM_TARGET)
}

/// [`CollectionSourceKind::InterfaceFlow`] 的 target 前缀。
const IFACE_TARGET_PREFIX: &str = "iface:";

/// [`parse_interface_flow_target`] 的失败原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceFlowTargetError {
    Empty,
    MissingPrefix,
    EmptyValue,
    /// 超过 `IFNAMSIZ - 1`。
    TooLong,
    /// 含内核不会用、而且会污染后续路径拼接的字符。
    InvalidChar,
    /// `iface:auto` 单列一条：它不是笔误，是选错了采集面。
    AutoIsNotAName,
    ValueContainsWhitespace,
}

impl InterfaceFlowTargetError {
    /// 面向下发方的修复建议（网关转成 422 文案时直接用）。
    pub const fn as_message(self) -> &'static str {
        match self {
            Self::Empty => "target is empty: InterfaceFlow needs `iface:<name>`",
            Self::MissingPrefix => {
                "target must be `iface:<name>` (for the auto-discovered NIC use HostFlow:auto)"
            }
            Self::EmptyValue => "`iface:` needs an interface name after the colon",
            Self::TooLong => "interface name is longer than IFNAMSIZ-1 (15 bytes)",
            Self::InvalidChar => {
                "interface name may only contain ASCII alphanumerics, `_`, `-`, `.`, `@`"
            }
            Self::AutoIsNotAName => {
                "`iface:auto` is not supported: the watched NIC is a platform decision here; \
                 use HostFlow:auto if you meant the self-discovered NIC"
            }
            Self::ValueContainsWhitespace => "interface name must not contain whitespace",
        }
    }
}

/// 解析 [`CollectionSourceKind::InterfaceFlow`] 的 target：`iface:<name>`。
///
/// 宁可比内核严：宽一尺就是在替平台猜网卡，猜错了现场只有「没数据」。
///
/// - 前缀精确 `iface:`（大小写敏感），后跟 1..=15 字节的接口名；
/// - 允许的字符集与内核 netdev 命名的实际用法对齐：`[A-Za-z0-9_.@-]`。
///   这也顺手挡住了 `/`、空白与后续 `format!` 拼接里的路径拐弯；
/// - **`iface:auto` 拒绝**：全流量面的观测对象必须由下发方指定，
///   本机自选网卡请用 `HostFlow:auto`（那是另一个采集面）；
/// - [`INTERFACE_FLOW_PLATFORM_TARGET`] 也拒绝：那是**目录里的声明**，不是网卡名；
///   网关搬着它派活就是漏了“替换成具体名字”那一步。
///
/// # Examples
///
/// ```
/// use wist_contracts::work::parse_interface_flow_target;
///
/// assert_eq!(parse_interface_flow_target("iface:wt0").expect("parse"), "wt0");
/// assert_eq!(parse_interface_flow_target("iface:eth0.100").expect("parse"), "eth0.100");
///
/// // `auto` 不是网卡名：它属于另一个采集面。
/// assert!(parse_interface_flow_target("iface:auto").is_err());
/// assert!(parse_interface_flow_target("wt0").is_err());
/// // `platform` 是目录里的声明，网关必须先落实成具体网卡。
/// assert!(parse_interface_flow_target("platform").is_err());
/// ```
pub fn parse_interface_flow_target(target: &str) -> Result<&str, InterfaceFlowTargetError> {
    let target = target.trim();
    if target.is_empty() {
        return Err(InterfaceFlowTargetError::Empty);
    }
    let Some(name) = target.strip_prefix(IFACE_TARGET_PREFIX) else {
        return Err(InterfaceFlowTargetError::MissingPrefix);
    };
    if name.is_empty() {
        return Err(InterfaceFlowTargetError::EmptyValue);
    }
    if name.chars().any(char::is_whitespace) {
        return Err(InterfaceFlowTargetError::ValueContainsWhitespace);
    }
    if name.eq_ignore_ascii_case(AUTO_TARGET) {
        return Err(InterfaceFlowTargetError::AutoIsNotAName);
    }
    if name.len() > IFNAME_MAX_LEN {
        return Err(InterfaceFlowTargetError::TooLong);
    }
    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '@'))
    {
        return Err(InterfaceFlowTargetError::InvalidChar);
    }
    Ok(name)
}

/// 关键进程指标的匹配签名前缀（**展示用常量**）。
///
/// 真正的事实源是 [`KeyProcessSignaturePrefix::ALL`]；本常量只给网关的报错文案用。
/// 两者由 `key_process_prefix_list_matches_the_enum` 钉住 —— 手写两份必漂。
///
/// 每一种都指向 agentd 本机能读到的一件事，不是一个可以随意解释的词：
///
/// | 前缀 | 比对的本机事实 | 备注 |
/// |---|---|---|
/// | `unit` | systemd 单元名（来自 cgroup） | 只 Linux；macOS 恒为空 |
/// | `exe` | 可执行名 **basename** | 写全路径不合法（永远不会命中） |
/// | `port` | 该进程持有的监听端口 | 两端都有 |
/// | `cmdline` | `argv` 里某个 token **完全相等** | v1 只 Linux；只用于匹配、不落盘 |
///
/// 未知前缀**必须**被拒（返回 [`KeyProcessTargetError`]），不允许“看不懂就跳过”——
/// 那会让一份配错的授权变成静默无数据。
pub const KEY_PROCESS_SIGNATURE_PREFIXES: [&str; 4] = ["unit", "exe", "port", "cmdline"];

/// 一条关键进程匹配签名。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyProcessSignature<'a> {
    pub prefix: KeyProcessSignaturePrefix,
    pub value: &'a str,
}

/// 签名前缀。**严格大小写**：前缀是协议的一部分，不做折叠。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyProcessSignaturePrefix {
    /// systemd 单元名（子串匹配、大小写不敏感）。
    Unit,
    /// 可执行名 basename（相等匹配、大小写不敏感）。**值不得含路径分隔符**。
    Exe,
    /// 监听端口（相等匹配）。
    Port,
    /// `argv` 中的单个 token（相等匹配）。
    Cmdline,
}

impl KeyProcessSignaturePrefix {
    /// 全部前缀（**事实源**）：新增一种前缀只改这里 +
    /// [`Self::as_str`] / [`Self::parse`] 的 `match`。
    pub const ALL: [Self; 4] = [Self::Unit, Self::Exe, Self::Port, Self::Cmdline];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::Exe => "exe",
            Self::Port => "port",
            Self::Cmdline => "cmdline",
        }
    }

    /// 解析前缀（严格大小写）。从 [`Self::ALL`] 派生，不另写一份清单。
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|prefix| prefix.as_str() == text)
    }
}

/// `KeyProcessMetrics` 的 `target` 校验失败的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyProcessTargetError {
    /// 整个 `target` 为空（或只有空白）。
    Empty,
    /// `|` 之间有一段是空的（`a|b||c`、尾部 `a|`）。
    EmptySignature,
    /// 没有 `前缀:值` 的分隔符（例如直接写 `kafka`）。
    MissingPrefix,
    /// 前缀不在 [`KEY_PROCESS_SIGNATURE_PREFIXES`] 里。
    UnknownPrefix,
    /// 值为空（`unit:`）。
    EmptyValue,
    /// 值里含空白（`cmdline:java -jar`）。
    ValueContainsWhitespace,
    /// `exe` 的值写了路径（`exe:/usr/bin/nginx`）：它只按 **basename** 匹配，写路径永远不会命中。
    ExeValueIsAPath,
    /// `port` 的值不是 1..=65535 的十进制数。
    InvalidPort,
}

impl std::fmt::Display for KeyProcessTargetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::Empty => "target 为空：至少写一条 `前缀:值`",
            Self::EmptySignature => "`|` 之间有空段",
            Self::MissingPrefix => "缺少 `前缀:`（合法前缀见 KEY_PROCESS_SIGNATURE_PREFIXES）",
            Self::UnknownPrefix => "未知签名前缀（只认 unit / exe / port / cmdline）",
            Self::EmptyValue => "`前缀:` 后面没有值",
            Self::ValueContainsWhitespace => "值里不许有空白（cmdline 只匹配单个 token）",
            Self::ExeValueIsAPath => "exe 只认 basename：写 `nginx`，不要写 `/usr/bin/nginx`",
            Self::InvalidPort => "port 必须是 1..=65535 的十进制数",
        };
        f.write_str(text)
    }
}

impl std::error::Error for KeyProcessTargetError {}

/// 解析 `KeyProcessMetrics` 的 `target`：`unit:kafka|port:9092|exe:kafka`。
///
/// 语义是**或**：任一签名命中即算采到；返回顺序与书写顺序一致。
///
/// 规则（能把非法状态构造出来的地方一律拒，不留“尽力理解”）：
///
/// - 段之间用 `|`；段内是 `前缀:值`，**第一个**冒号是分隔符（`cmdline` 的值里可以有冒号）；
/// - 段两端的空白忽略，但**值的内部不允许空白** —— `cmdline:java -jar` 是错的，
///   它只匹配单个 token；注意 `unit: kafka`（冒号后带空格）也会被拒；
/// - 前缀必须精确命中闭集（大小写敏感，`Unit:` 也算未知）；
/// - `exe` 的值**不得含 `/`**：匹配按 basename 做，写全路径属于“看上去能匹配、实际永不命中”；
/// - `port` 的值必须是 **纯十进制数字**（`+9092` / `0x2384` 都不接受）且 1..=65535；
/// - 空 target、空段、空值、空前缀一律拒。
///
/// # Examples
///
/// ```
/// use wist_contracts::work::{KeyProcessSignaturePrefix, parse_key_process_target};
///
/// let signatures = parse_key_process_target("unit:kafka|port:9092").expect("parse");
/// assert_eq!(signatures.len(), 2);
/// assert_eq!(signatures[0].prefix, KeyProcessSignaturePrefix::Unit);
/// assert_eq!(signatures[1].value, "9092");
///
/// // 未知前缀不会被“跳过”：整条 target 不合法。
/// assert!(parse_key_process_target("bogus:kafka").is_err());
/// ```
pub fn parse_key_process_target(
    target: &str,
) -> Result<Vec<KeyProcessSignature<'_>>, KeyProcessTargetError> {
    if target.trim().is_empty() {
        return Err(KeyProcessTargetError::Empty);
    }
    let mut signatures = Vec::new();
    for segment in target.split('|') {
        let segment = segment.trim();
        if segment.is_empty() {
            return Err(KeyProcessTargetError::EmptySignature);
        }
        let Some((prefix, value)) = segment.split_once(':') else {
            return Err(KeyProcessTargetError::MissingPrefix);
        };
        // `:kafka` 是“缺前缀”，不是“未知前缀”：报错要能让人知道该补什么。
        if prefix.is_empty() {
            return Err(KeyProcessTargetError::MissingPrefix);
        }
        let Some(prefix) = KeyProcessSignaturePrefix::parse(prefix) else {
            return Err(KeyProcessTargetError::UnknownPrefix);
        };
        if value.is_empty() {
            return Err(KeyProcessTargetError::EmptyValue);
        }
        if value.chars().any(char::is_whitespace) {
            return Err(KeyProcessTargetError::ValueContainsWhitespace);
        }
        if prefix == KeyProcessSignaturePrefix::Exe && value.contains('/') {
            return Err(KeyProcessTargetError::ExeValueIsAPath);
        }
        // 不用 `parse::<u16>()` 单独判：它会接受 `+9092`，而那不是十进制数字序列。
        if prefix == KeyProcessSignaturePrefix::Port
            && !(value.bytes().all(|byte| byte.is_ascii_digit())
                && value.parse::<u16>().is_ok_and(|port| port != 0))
        {
            return Err(KeyProcessTargetError::InvalidPort);
        }
        signatures.push(KeyProcessSignature { prefix, value });
    }
    Ok(signatures)
}

/// 容器日志的选源根（写死，D4）。
///
/// `/var/log/pods` 下有 `0.log` / `1.log` 与重启序号歧义；`/var/log/containers` 里
/// 每个活容器恰好一条 symlink，文件名自带 pod / ns / container。
pub const CONTAINER_LOG_ROOT: &str = "/var/log/containers";

/// 容器选源的结构化过滤器（默认全空 = 不过滤）。
///
/// 为什么不是「再写几条 pattern」：k8s 的容器日志文件名本身就是
/// `<pod>_<namespace>_<container>-<id>.log`，选源要用的三个维度全在里面；纯 Docker 载体
/// 只有 id，名字/镜像要读同目录的 `config.v2.json`。把 namespace 白名单散成 N 条 path
/// pattern 会随集群漂移，而过滤器是**结构化**的、与文件名格式解耦。
///
/// 求值位置：**发现阶段**（agentd 展开 glob、剔完 `exclude_globs` 之后，读之前），
/// 读取器不参与 —— 所以它不影响 tail / checkpoint / 轮转语义。
///
/// 组合语义（四个维度之间）：维度**内**是 OR，维度**间**是 AND；
/// `*_not_in` 是排除（命中即不收），`*_in` 是包含（不在名单里就不收）。
/// 同一个值同时出现在 `name_in` 与 `name_not_in` 时，**排除优先**（结果为空集）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerFilters {
    /// 只采这些 namespace（空 = 不限）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub namespace_in: Vec<String>,
    /// 这些 pod 不采（空 = 不排除）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pod_not_in: Vec<String>,
    /// 只采这些**容器名**（空 = 不限）。
    ///
    /// 两类载体上的含义：
    /// - k8s（`<pod>_<ns>_<container>-<id>.log`）：文件名里的 `<container>` 段；
    /// - 纯 Docker（`<root>/containers/<id>/<id>-json.log`）：文件名里**没有名字**，
    ///   由采集端从同目录的 `config.v2.json` 取（与帧上的 `container.name` 同源）。
    ///   取不到身份的候选**不算命中**（包含式过滤要求“证明确实是它”）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub name_in: Vec<String>,
    /// 这些容器名不采（空 = 不排除）。
    ///
    /// 与 [`Self::name_in`] 相反：取不到身份的候选**保留** —— 排除式只负责“确实是你时才剔”，
    /// 读不到身份不等于“就是它”，丢掉只会静默少采。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub name_not_in: Vec<String>,
}

/// 容器过滤器的维度名（**能力词表**的值）：与 [`ContainerFilters`] 的字段同名。
///
/// 为什么能力名 = 字段名：网关的报错文案（`filters:namespace_in`）与目录里的写法
/// （`filters = { namespace_in = [...] }`）能一一对上，排查时不用再查一份映射表。
pub const FILTER_NAMESPACE_IN: &str = "namespace_in";
/// 见 [`FILTER_NAMESPACE_IN`]。
pub const FILTER_POD_NOT_IN: &str = "pod_not_in";
/// 只采这些容器名（Docker 载体靠 `config.v2.json` 取名）。
pub const FILTER_NAME_IN: &str = "name_in";
/// 这些容器名不采。
pub const FILTER_NAME_NOT_IN: &str = "name_not_in";

/// 协议里**定义**的全部容器过滤维度（与 [`ContainerFilters::used_dimensions`] 同源）。
///
/// 这是**词表**，不是“实现了的清单”：agentd 上报自己支持的维度时必须**显式**列出，
/// 不能直接抄这个常量——否则“契约加了一维”会自动变成“我也支持”（见各 agent 的上报点）。
///
/// 新增一个过滤维度时：先在 [`ContainerFilters`] 里加字段，再往这里加名字 ——
/// 两侧对不上的漂移由 `a_fully_declared_agent_is_missing_nothing_the_contract_calls_executable` 钉住。
pub const CONTAINER_FILTERS: &[&str] = &[
    FILTER_NAMESPACE_IN,
    FILTER_POD_NOT_IN,
    FILTER_NAME_IN,
    FILTER_NAME_NOT_IN,
];

/// 噪音行丢弃的**求值方式**（能力词表的值）。
///
/// 目前只有子串一种 —— 它跟正则不是同一个东西（见 [`WorkSpecSource::drop_if_contains`]）。
/// 以后真要加正则，那是新的一项能力：旧 agent 不该被当成“也懂正则”。
pub const DROP_IF_CONTAINS_SUBSTRING: &str = "substring";
/// agentd 能承接的全部噪音行丢弃方式（目前只有子串）。
pub const DROP_IF_CONTAINS_MODES: &[&str] = &[DROP_IF_CONTAINS_SUBSTRING];

/// `drop_if_contains` 的条数上限（超过就是“在采集端写解析规则”，那条路不该走）。
pub const DROP_IF_CONTAINS_MAX_ITEMS: usize = 8;
/// 单个子串的长度上限（字节）。
pub const DROP_IF_CONTAINS_MAX_BYTES: usize = 200;

/// 校验 `drop_if_contains` 的形状：精确子串，不是 pattern。
///
/// 网关装载期、agentd 配置校验、web 表单三处共用同一口径（否则会出现“页面能填、
/// agentd 不认”）。只拦“一定有意义不明”的形态：空串 / 首尾空白 / 控制字符 / 过长 / 太多 / 重复。
pub fn validate_drop_if_contains(needles: &[String]) -> Result<(), String> {
    if needles.len() > DROP_IF_CONTAINS_MAX_ITEMS {
        return Err(format!(
            "drop_if_contains 条数过多（{}，上限 {DROP_IF_CONTAINS_MAX_ITEMS}）",
            needles.len()
        ));
    }
    for (index, needle) in needles.iter().enumerate() {
        if needle.trim().is_empty() {
            return Err(format!("drop_if_contains[{index}] 是空串"));
        }
        if needle.trim() != needle {
            return Err(format!("drop_if_contains[{index}] {needle:?} 带首尾空白"));
        }
        if needle.chars().any(char::is_control) {
            return Err(format!("drop_if_contains[{index}] {needle:?} 含控制字符"));
        }
        if needle.len() > DROP_IF_CONTAINS_MAX_BYTES {
            return Err(format!(
                "drop_if_contains[{index}] 过长（{} 字节，上限 {DROP_IF_CONTAINS_MAX_BYTES}）",
                needle.len()
            ));
        }
        if needles[..index].contains(needle) {
            return Err(format!("drop_if_contains[{index}] {needle:?} 重复"));
        }
    }
    Ok(())
}

/// 后缀匹配的**求值方式**（能力词表的值）。
///
/// 目前只有字面后缀一种。以后若要支持“按正则挑文件名”，那是新的一项能力 ——
/// 旧 agent 不该被当成“也懂正则”。
pub const SUFFIX_MODE_LITERAL: &str = "literal";
/// agentd 能承接的全部后缀匹配方式（目前只有字面后缀）。
pub const SUFFIX_MODES: &[&str] = &[SUFFIX_MODE_LITERAL];

/// `suffixes` 的条数上限：这是选源口子，不是让采集端维护一张扩展名表。
pub const MAX_SUFFIXES: usize = 8;
/// 单个后缀的长度上限（字节）。
pub const MAX_SUFFIX_BYTES: usize = 32;

/// 去掉前导点后的规范形式：`".log"` 与 `"log"` 是同一个后缀。
fn canonical_suffix(suffix: &str) -> &str {
    suffix.trim_start_matches('.')
}

/// 校验 `suffixes` 的形状：**文件名后缀**，不是 pattern、不是路径。
///
/// 网关装载期、agentd 配置校验、管理 API 三处共用同一口径。只拦“一定有意义不明”的形态：
/// 空串（含只有点）/ 内部空白 / 路径分隔符 / 通配符 / 控制字符 / 过长 / 太多 / 规范化后重复。
pub fn validate_suffixes(suffixes: &[String]) -> Result<(), String> {
    if suffixes.len() > MAX_SUFFIXES {
        return Err(format!(
            "suffixes 条数过多（{}，上限 {MAX_SUFFIXES}）",
            suffixes.len()
        ));
    }
    for (index, suffix) in suffixes.iter().enumerate() {
        if suffix.trim() != suffix {
            return Err(format!("suffixes[{index}] {suffix:?} 带首尾空白"));
        }
        let canonical = canonical_suffix(suffix);
        if canonical.is_empty() {
            return Err(format!("suffixes[{index}] 是空串（只有点也不行）"));
        }
        if canonical.chars().any(char::is_whitespace) {
            return Err(format!("suffixes[{index}] {suffix:?} 含空白"));
        }
        if canonical.contains(['/', '\\']) {
            return Err(format!(
                "suffixes[{index}] {suffix:?} 含路径分隔符（后缀不是路径）"
            ));
        }
        if canonical.contains(['*', '?', '[', ']']) {
            return Err(format!(
                "suffixes[{index}] {suffix:?} 含通配符（这里是字面后缀，不是 pattern）"
            ));
        }
        if canonical.chars().any(char::is_control) {
            return Err(format!("suffixes[{index}] {suffix:?} 含控制字符"));
        }
        if canonical.len() > MAX_SUFFIX_BYTES {
            return Err(format!(
                "suffixes[{index}] 过长（{} 字节，上限 {MAX_SUFFIX_BYTES}）",
                canonical.len()
            ));
        }
        if suffixes[..index]
            .iter()
            .any(|previous| canonical_suffix(previous) == canonical)
        {
            return Err(format!("suffixes[{index}] {suffix:?} 重复"));
        }
    }
    Ok(())
}

/// 这个**文件名**是否命中后缀表；空表 = 不过滤（全收）。
///
/// 大小写敏感、必须整段结尾匹配（`myapp.log` 命中 `log`，`myapp.log.1` 不命中）。
/// 与 [`validate_suffixes`] 成对使用：未校验的值不应进这里（否则 `".log"` 之类的写法
/// 会得到与采集端不一致的结果）。
pub fn file_name_matches_suffixes(name: &str, suffixes: &[String]) -> bool {
    if suffixes.is_empty() {
        return true;
    }
    suffixes.iter().any(|suffix| {
        let canonical = canonical_suffix(suffix);
        // 空后缀不匹配任何东西（`validate_suffixes` 会拒，这里防未校验的调用点）。
        !canonical.is_empty()
            && name.len() > canonical.len()
            && name.ends_with(canonical)
            && name.as_bytes()[name.len() - canonical.len() - 1] == b'.'
    })
}

/// 自定义采集目录（`ApplicationLog` 面）**单元 id 的前缀**。
///
/// 它不在知识库目录里：采集对象（目录 + 后缀）是每台机器单独配的，网关按
/// “本机自定义日志源”物化成工作单元。
///
/// 一个来源一个单元（`application-log-<source_id>`），**而不是**一个单元装多条来源：
/// agentd 的 `input_id` 是 `work-{family}-{unit}`，同一单元里增删一条来源会让其它来源的
/// `input_id` 跟着变（后缀序号/无后缀）——checkpoint 失配、从头 tail，丢停机期间的字节。
/// 按来源拆单元后，增删互不影响其他人的续读位置。
pub const CUSTOM_LOG_UNIT_ID: &str = "application-log";

/// 一条自定义采集目录对应的工作单元 id：`application-log-<source_id>`。
///
/// `source_id` 已在管理 API 上限定为 `[a-z0-9][a-z0-9-]{0,63}`，可直接拼进 id。
pub fn custom_log_unit_id(source_id: &str) -> String {
    format!("{CUSTOM_LOG_UNIT_ID}-{source_id}")
}
/// 自定义采集目录所属的采集面（“数据是什么”）。
///
/// 单开一面而不是塞进系统日志类面；业务应用日志的量级、
/// 保留期与下游消费者都不同，混进系统面会让两者的口径都无法成立。
pub const CUSTOM_LOG_FAMILY: &str = "ApplicationLog";

impl ContainerFilters {
    /// 四个列表都空 = 不过滤（空过滤器不上线，见 [`WorkSpecSource::filters`]）。
    pub fn is_empty(&self) -> bool {
        self.namespace_in.is_empty()
            && self.pod_not_in.is_empty()
            && self.name_in.is_empty()
            && self.name_not_in.is_empty()
    }

    /// 这条来源**实际用到**的过滤器维度（空 = 不过滤）。
    ///
    /// 能力判定（[`missing_log_capabilities`]）与 agentd 的能力上报都从这里取：
    /// 只写一遍字段 → 能力名的对应关系，少一处「新增一个过滤字段、忘了加进能力词表」的漏判。
    pub fn used_dimensions(&self) -> Vec<&'static str> {
        let mut used = Vec::new();
        if !self.namespace_in.is_empty() {
            used.push(FILTER_NAMESPACE_IN);
        }
        if !self.pod_not_in.is_empty() {
            used.push(FILTER_POD_NOT_IN);
        }
        if !self.name_in.is_empty() {
            used.push(FILTER_NAME_IN);
        }
        if !self.name_not_in.is_empty() {
            used.push(FILTER_NAME_NOT_IN);
        }
        used
    }

    /// 形状校验：过滤器里的值是**精确名字**，不是 pattern。
    ///
    /// 网关、web、agentd 三处共用这一份（否则会出现「页面能填、agentd 不认」）。
    /// 不强制 RFC1123：这里只拦“一定对不上”的形态（空串 / 空白 / 通配符 / 超长），
    /// 名字是否真存在由集群决定，不是配置校验能回答的。
    pub fn validate(&self) -> Result<(), String> {
        for (field, values) in [
            (FILTER_NAMESPACE_IN, &self.namespace_in),
            (FILTER_POD_NOT_IN, &self.pod_not_in),
            (FILTER_NAME_IN, &self.name_in),
            (FILTER_NAME_NOT_IN, &self.name_not_in),
        ] {
            for value in values {
                if value.trim().is_empty() {
                    return Err(format!("{field} 里有空值"));
                }
                if value.trim() != value {
                    return Err(format!("{field} 里 {value:?} 带首尾空白"));
                }
                if value.contains(['*', '?', '[', ']']) {
                    return Err(format!(
                        "{field} 里 {value:?} 含通配符（这里是精确名字，不是 pattern）"
                    ));
                }
                if value.len() > 253 {
                    return Err(format!("{field} 里 {value:?} 过长（>253）"));
                }
            }
        }
        Ok(())
    }
}

fn default_multiline() -> String {
    "none".to_string()
}

impl WorkSpec {
    /// 解析 `StandingWork.spec`。
    ///
    /// 解析失败**不当作空工作**：空工作会让「参数坏了」退化成「没事可做」，
    /// 两种情形的运维动作完全不同。
    pub fn parse(spec: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(spec)
    }

    /// 序列化（网关写 `spec` 用）。字段顺序固定 → 同一份工作每次编码都一样，
    /// `plan_version` 之外的字节也稳定，方便对账。
    pub fn encode(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// 解析任意版本的 `WorkSpec`（v1 平铺、v2 强类型或 v3 带策略元数据），统一转成内存里的 v1 形状。
    ///
    /// 用途：消费方（agentd apply、网关 scope 对比）只需一份旧执行路径，
    /// 版本协商已保证它收到的版本在能力范围内。
    pub fn parse_any(spec: &str) -> Result<Self, WorkSpecError> {
        let value: serde_json::Value = serde_json::from_str(spec)?;
        match value.get("schema_version").and_then(|v| v.as_str()) {
            Some(WORK_SPEC_SCHEMA_VERSION_V3) => Ok(WorkSpecV3::parse(spec)?.to_v1()),
            Some(WORK_SPEC_SCHEMA_VERSION_V2) => Ok(WorkSpecV2::parse(spec)?.to_v1()),
            Some(other) => Err(WorkSpecError::schema(format!(
                "未知 WorkSpec schema 版本 {other:?}（允许：{WORK_SPEC_SCHEMA_VERSIONS:?}）"
            ))),
            None => Ok(serde_json::from_str(spec)?),
        }
    }

    /// 按协商出的 schema 版本编码（`v3` 带策略元数据；`v2` 强类型；`v1` 平铺；未知版本拒绝）。
    pub fn encode_for_schema(&self, schema_version: &str) -> Result<String, WorkSpecError> {
        match schema_version {
            WORK_SPEC_SCHEMA_VERSION_V3 => WorkSpecV3::from_v1(self)?.encode(),
            WORK_SPEC_SCHEMA_VERSION_V2 => self.to_v2()?.encode(),
            WORK_SPEC_SCHEMA_VERSION_V1 => {
                let mut stripped = self.clone();
                for unit in &mut stripped.units {
                    unit.sensitivity = None;
                }
                Ok(stripped.encode()?)
            }
            other => Err(WorkSpecError::schema(format!(
                "未知 WorkSpec schema 版本 {other:?}（允许：{WORK_SPEC_SCHEMA_VERSIONS:?}）"
            ))),
        }
    }

    /// 周期类来源声明的间隔（秒）：取所有 `MetricInterval` 里最密的那一个。
    ///
    /// 取最密而不是取第一个：一份工作里若有两个指标单元，采慢的那个会
    /// 静默压掉采密的要求，而“要得最急”的需求才是上送频率的下界。
    pub fn metric_interval_seconds(&self) -> Option<i64> {
        self.units
            .iter()
            .flat_map(|unit| unit.sources.iter())
            .filter(|source| source.kind == "MetricInterval")
            .filter_map(|source| parse_interval_seconds(&source.target))
            .min()
    }

    /// 是否要采日志（有 `collect_logs` 单元；旧流单元兼容期也算）。
    pub fn collects_logs(&self) -> bool {
        self.units
            .iter()
            .any(|unit| unit.capability == "collect_logs")
    }
}

/// agentd **有可能真的执行**的来源 kind（其余 kind 一律 `unsupported`，不当没看见）。
///
/// 注意：kind 对了**还不够** —— 目标形态也有限制，见 [`is_executable_source`]：
/// `FileGlob` 要是**绝对路径**（显式路径或受支持的 glob）、`Exporter` 要是**已知导出器 ID**、
/// `HostFlow` 与自探域的指标（Kafka / MySQL / PG / Doris / 容器）`target` 只能是 `auto`（含空）、
/// `InterfaceFlow` 要是 `iface:<name>`（或网关落实的 `platform`）、`WatchFlow` 要是规则 DSL、
/// `KeyProcessMetrics` 的 `target` 要能解析成签名列表。
/// 只按 kind 判会把「`**` 递归」「`~` 与相对路径」「写错的导出器」「写死的网卡名」
/// 当成可采，而那在采集端落不了地。
pub const EXECUTABLE_SOURCE_KINDS: &[&str] = &[
    "FileGlob",
    "MetricInterval",
    "Exporter",
    "HostFlow",
    // 网卡全流量：`iface:<name>`（目录里的 `platform` 由网关落实后下发）。
    "InterfaceFlow",
    // 外部系统指标（自探域）：端点由 agentd 自己探，`target` 只认 `auto`。
    "KafkaCluster",
    "MysqlInstance",
    "PostgresInstance",
    "DorisCluster",
    // 主机侧指标：采哪些进程 / 容器是**本机事实**，平台指定不出来。
    "KeyProcessMetrics",
    "ContainerMetrics",
    "WatchFlow",
    // Sysmon 网络连接（Windows）：target 必须是 Sysmon Operational 通道名。
    "SysmonFlow",
];

/// 目标里有没有通配元字符 —— 有就说明它不是**显式单路径**。
pub fn has_glob_meta(target: &str) -> bool {
    // Windows 扩展/设备前缀里的 `?` / `.` 是前缀的一部分，不是通配符。
    let normalized = target.replace('\\', "/");
    let body = if normalized.starts_with("//?/") || normalized.starts_with("//./") {
        &normalized[4..]
    } else {
        normalized.as_str()
    };
    body.contains(['*', '?', '['])
}

/// Windows 本地文件目标的绝对形态：盘符、UNC、`\\?\C:\...`、`\\?\UNC\...`。
///
/// 只认路径形状，不做文件系统访问。网关跑在 Linux 上时也要能验证 Windows 单元，
/// 因此这里不能依赖 `cfg!(windows)`。
fn is_windows_absolute_file_target(target: &str) -> bool {
    if target.is_empty() {
        return false;
    }
    let normalized = target.replace('\\', "/");
    let invalid_name = |name: &str| name.is_empty() || has_glob_meta(name);

    if let Some(rest) = normalized.strip_prefix("//?/") {
        let lower = rest.to_ascii_lowercase();
        if lower.starts_with("unc/") {
            let rest = &rest[4..];
            let mut parts = rest.split('/');
            let server = parts.next().unwrap_or_default();
            let share = parts.next().unwrap_or_default();
            return !invalid_name(server) && !invalid_name(share);
        }
        let bytes = rest.as_bytes();
        return bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'/';
    }
    if let Some(stripped) = normalized.strip_prefix("//") {
        // `//server/share/...` 是 UNC；`///` 与设备命名空间 `//./` 拒绝。
        if normalized.starts_with("///") || normalized.starts_with("//./") {
            return false;
        }
        let mut parts = stripped.split('/');
        let server = parts.next().unwrap_or_default();
        let share = parts.next().unwrap_or_default();
        return !invalid_name(server) && !invalid_name(share);
    }
    let bytes = target.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn is_unix_absolute_file_target(target: &str) -> bool {
    // `//?/` / `//./` 是 Windows 扩展/设备前缀；即使写成正斜杠也不能被当成
    // Unix 绝对路径放行（否则 `\\.\` 设备命名空间会绕过 Windows 目标的拒绝）。
    target.starts_with('/') && !target.starts_with("//?/") && !target.starts_with("//./")
}

/// 这个目标是不是采集端今天**真能打开**的路径：**绝对路径、无通配**。
///
/// 采集端（agentd 第一版）只实现显式单路径输入：**不做 glob 展开、也不展开 `~`**
/// （见 `wist/wist-agentd/docs/design/log-file-input-spec.md` §2 的能力边界）。
/// 单层 glob 从 W1 起可采，但那走 [`is_glob_path`]；`~` 与相对路径仍永远不可采。
///
/// 从 W1 起，带通配的目标由 [`is_glob_path`] / [`is_file_target`] 判定 —— 它们才是
/// 「采集端接不接得了」的口径；本函数只留给**单文件**场景（例如「一个显式路径能否参与
/// 存在性裁剪」：那一步只能对显式路径做，探测不到的路径不能当不存在）。
pub fn is_explicit_path(target: &str) -> bool {
    (is_unix_absolute_file_target(target) || is_windows_absolute_file_target(target))
        && !has_glob_meta(target)
}

/// 这个目标是不是**受支持的文件族 glob**：**绝对路径、有通配、不含 `**`**。
///
/// `**` 被拒不是保守，而是口径：采集端只扫 pattern 的固定前缀目录、`*` 不跨目录
/// （`literal_separator`），递归展开既没实现也无法给出上限 —— 让它在目录装载期就被挡住，
/// 比让 agent 每轮报一次 IO 错误好。
pub fn is_glob_path(target: &str) -> bool {
    (is_unix_absolute_file_target(target) || is_windows_absolute_file_target(target))
        && has_glob_meta(target)
        && !target.contains("**")
}

/// 这个目标是不是采集端**能承接的文件目标**：显式绝对路径，或受支持的文件族 glob。
///
/// 不展开 `~`、不接受相对路径：相对路径的结果取决于进程 cwd，同一台机器换一种启动方式
/// 就换一个采集对象，那不是「配置」，是运气。
pub fn is_file_target(target: &str) -> bool {
    is_explicit_path(target) || is_glob_path(target)
}

/// 这个目标是不是**容器日志来源**的形状（k8s 与 Docker 两种载体共用）。
///
/// 判据刻意只要求“路径里有一个 `containers` 段”：
/// * k8s 载体是 `/var/log/containers`（[`CONTAINER_LOG_ROOT`]）；
/// * Docker 载体的根目录可以被 `--data-root` 改掉，写死 `/var/lib/docker` 会误拒现场。
///
/// 代价是同名目录（`/srv/containers/*.log`）也会被认成容器来源 —— 这一层只能靠现场，
/// 装载期不做“猜”。本函数只拦相对路径与完全不像的路径。
pub fn is_container_log_target(target: &str) -> bool {
    target.starts_with('/') && target.split('/').any(|segment| segment == "containers")
}

/// 内核日志导出器（W3）：`journalctl -k -p 4 -o json`，**靠游标续读**。
///
/// 与其余导出器不同，它是**有状态**的：上一轮读到的游标落盘，下一轮从那里接着读。
/// 契约只承诺 ID 与「可执行」；游标怎么存、失效（被 vacuum）怎么回退是采集端的事
/// （见 `linux-server-log-coverage-plan.md` §6 W3 / D6）。
///
/// 为什么单独给个常量：agentd 的 `argv` 与状态处理要**按 ID 分支**，字面量散在两侧
/// 迟早会漂（一处改名、另一处还在按旧名特判，表现就是「游标不生效、每轮重读」）。
pub const KERNEL_LOG_EXPORTER: &str = "journalctl-kernel";

/// 这条来源缺哪些日志能力（空 = 齐了）。
///
/// `None` = 这个 kind 不归 logs 能力管（`MetricInterval` 是指标；未知/不可执行的形态
/// 已经被 [`is_executable_source`] 拦下，不需要第二套说法）。
///
/// 返回值是「桶:值」（`file_inputs:glob` / `multiline_modes:indented` /
/// `filters:namespace_in` / `drop_if_contains:substring` / `exporters:journalctl-kernel`），
/// 可以直接用在拒绝文案与自观测里。
///
/// 为什么收整条来源而不是拆成 `kind` / `target` / `multiline`：每加一个**选源/读法字段**
/// （W2 的 `filters`、W4 的 `drop_if_contains`）都要重新讨论「要不要传」，而“忘了传”
/// 在这里的后果是**整份 spec 被旧 agentd 拒收**（`deny_unknown_fields`），不是少采一条。
/// 收整条来源，新增字段时编译器会直接把所有调用点指出来。
///
/// 为什么把判定放契约：网关（派活时）与 agentd（上报时）必须用**同一份**词表。
/// 两边各写一份的结果是「agent 说自己支持 glob、网关按一套旧名单判它不支持」——
/// 而且这种矛盾只能靠人去两台机器上对日志才能发现。
pub fn missing_log_capabilities(
    source: &WorkSpecSource,
    declared: &LogsCapabilities,
) -> Option<Vec<String>> {
    let declared_has = |bucket: &[String], value: &str| bucket.iter().any(|item| item == value);
    let kind = source.kind.as_str();
    let target = source.target.as_str();

    match kind {
        "FileGlob" => {
            // 不可执行的形态交给 `is_executable_source` 说，不在这里扣一顶“能力不够”的帽子。
            if !is_file_target(target) {
                return None;
            }
            let mut missing = Vec::new();
            let need = if is_glob_path(target) {
                FILE_INPUT_GLOB
            } else {
                FILE_INPUT_ABSOLUTE_PATH
            };
            if !declared_has(&declared.file_inputs, need) {
                missing.push(format!("file_inputs:{need}"));
            }
            // `none` 是老读法（一行一条），不算一项需要协商的能力。
            if source.multiline != "none"
                && !declared_has(&declared.multiline_modes, &source.multiline)
            {
                missing.push(format!("multiline_modes:{}", source.multiline));
            }
            // 过滤器是**选源层**的能力（与读法正交）：旧 agentd 收到 `filters` 会拒收整份
            // spec，所以逐维度点名。
            for dimension in source.filters.used_dimensions() {
                if !declared_has(&declared.filters, dimension) {
                    missing.push(format!("filters:{dimension}"));
                }
            }
            // 噪音行丢弃（W4）：同样是新字段，旧 agentd 会把整份 spec 当未知字段拒收。
            // 注意：网关对这项**不裁源**，而是去掉字段降级（它是减法，少采不如多采）；
            // 这里仍如实报告“缺这项能力”，供其它消费方与诊断使用。
            if !source.drop_if_contains.is_empty()
                && !declared_has(&declared.drop_if_contains, DROP_IF_CONTAINS_SUBSTRING)
            {
                missing.push(format!("drop_if_contains:{DROP_IF_CONTAINS_SUBSTRING}"));
            }
            // 文件名后缀筛选：同样是新字段，旧 agentd 会把整份 spec 当未知字段拒收。
            // 与 `drop_if_contains` 相反：网关对这项**裁源**（去掉后缀 = 整个目录都采，
            // 那是把采集面放大，不能替策展做这个决定）。
            if !source.suffixes.is_empty() && !declared_has(&declared.suffixes, SUFFIX_MODE_LITERAL)
            {
                missing.push(format!("suffixes:{SUFFIX_MODE_LITERAL}"));
            }
            Some(missing)
        }
        "Exporter" => {
            let (id, _) = parse_exporter_target(target)?;
            Some(if declared_has(&declared.exporters, id) {
                Vec::new()
            } else {
                vec![format!("exporters:{id}")]
            })
        }
        _ => None,
    }
}

/// agentd 能承接的**文件输入形态**（能力名）。
///
/// 与 [`is_file_target`] 同源：判定能采的形态，就是这里要声明的形态 —— 两边各写一份必然漂。
pub const FILE_INPUT_ABSOLUTE_PATH: &str = "absolute-path";
/// 见 [`FILE_INPUT_ABSOLUTE_PATH`]。
pub const FILE_INPUT_GLOB: &str = "glob";

/// agentd 支持的 `multiline` 模式（与 [`WorkSpecSource::multiline`] 的取值同源）。
///
/// * `none` / `indented`：W1；
/// * `mysql_slow`：MySQL slow log，`# Time:` 起块（W4）；
/// * `postgres_csv`：PostgreSQL csvlog，**引号外**的换行才切记录（W4）；
/// * `container_cri`：kubelet `/var/log/containers` 的 CRI 日志，按**应用自己的头部**
///   （行首时间戳 / glog / `RuntimeLogger`）切记录 —— CRI 的 `F` 标记（"这一行已写完"）
///   不能用来合并：一次事务状态输出会被写成很多条 `F` 行。
pub const MULTILINE_MODES: &[&str] = &[
    "none",
    "indented",
    "mysql_slow",
    "postgres_csv",
    "container_cri",
];

/// 定时导出器（`Exporter`）的**已知 ID**：协议层词表，网关 / agentd / web 三侧共用。
///
/// 为什么词表放这里：`is_executable_source` 要判「这条 `Exporter` 目标今天真能不能采」，
/// 而网关的采集就绪度与 agentd 的「接不接得了」必须是**同一个判据**（见 [`is_executable_source`]）。
/// 词表只收**已实现**的导出器 —— 收录一个 ID 就等于承诺 agentd 能跑它；未知 ID（旧网关发新 ID、
/// 或写错）一律当不可采，不要「写了就算」。新增能力 = 四侧（本 crate + 网关 + agentd + web）
/// 一起改 + 知识库把对应单元开 `active`。
pub const EXPORTER_IDS: &[&str] = &[
    "journalctl-unit",
    "journalctl-shutdown",
    "last-reboot",
    "nft-ruleset",
    "iptables-save",
    "smartctl",
    "dmesg",
    "auditd-execve",
    KERNEL_LOG_EXPORTER,
    // Windows 事件日志（进程内 EvtApi，不是外部命令）。两个通道分开成两个 id：
    // 权限与噪声完全不同——Security 需要 SeSecurityPrivilege 且依赖审计策略，
    // System/Application 谁都能读；合成一个 id 会让"只派 System"做不到。
    WIN_EVTX_SYSTEM,
    WIN_EVTX_APPLICATION,
    WIN_EVTX_CHANNEL,
];

/// Windows 事件日志 `System` 通道。
pub const WIN_EVTX_SYSTEM: &str = "win-evtx-system";
/// Windows 事件日志 `Application` 通道。
pub const WIN_EVTX_APPLICATION: &str = "win-evtx-application";
/// Windows 事件日志的**任意显式通道**：`win-evtx-channel:<通道名>`。
///
/// 为什么单开一个 id 而不是让上面两个带 arg：`System`/`Application` 是"总是可读"的两个，
/// 语义固定；附加通道是"管理员明确点名才采"，两者混在一个 id 上会让
/// `win-evtx-system:Acme/Operational` 这种写法变得合法——那个 id 不该有别的通道。
///
/// 通道名必须是**显式名字**，不允许通配（`*` / `?`）：一条 `*` 等于把整台机器所有通道
/// 灌进网关，且会随软件安装悄悄变多。
pub const WIN_EVTX_CHANNEL: &str = "win-evtx-channel";

/// 把一个 `Exporter` 目标拆成 `(id, arg)`：`"dmesg:panic"` → `("dmesg", Some("panic"))`。
///
/// 无 `:` 时 `arg` 为 `None`；空 id 或含空白的 id 视为无效（返回 `None`）。`arg` 是**声明式的窄选项**
/// （如 `dmesg` 的过滤键），不是命令行片段 —— 实现侧各自解释，绝不拼进 shell。
pub fn parse_exporter_target(target: &str) -> Option<(&str, Option<&str>)> {
    let (id, arg) = match target.split_once(':') {
        Some((id, arg)) => (id, Some(arg)),
        None => (target, None),
    };
    let id = id.trim();
    if id.is_empty() || id.contains(char::is_whitespace) {
        return None;
    }
    Some((id, arg))
}

/// 这条 `Exporter` 目标的 ID 是不是**已知且已实现**的导出器。
pub fn is_known_exporter(target: &str) -> bool {
    match parse_exporter_target(target) {
        Some((id, _)) => EXPORTER_IDS.contains(&id),
        None => false,
    }
}

/// 一条来源今天**能不能被采**：`kind` 要 agentd 能执行，`target` 还要是它接得住的形态。
///
/// 为什么把两件事放在一个函数里：网关的采集就绪度（「这个面能不能派下去」）与 agentd 的
/// 「这条来源接不接得了」必须是**同一个判据**，否则会出现「网关说可采、agent 拿到后报
/// unsupported」这种没人能发现的矛盾。加一种 kind 支持时**只改这里**。
pub fn is_executable_source(kind: &str, target: &str) -> bool {
    match kind {
        // 本地文件采集：显式绝对路径，或受支持的文件族 glob（无 `**`、无 `~`）。
        "FileGlob" => is_file_target(target),
        // 指标：`target` 是采集周期（如 `15s`、`60s`），不是路径。
        "MetricInterval" => true,
        // 定时导出器：`target` 要是**已知导出器 ID**（可带 `:arg`）。未知 ID 不可执行。
        "Exporter" => is_known_exporter(target),
        // 主机流记录：网卡只能本机自探 —— `target` 只认 `auto`（与自探域同一个谓词，
        // 不在这里另写一份判定）。
        "HostFlow" => CollectionSourceKind::HostFlow.accepts_target(target),
        // 外部系统指标（Kafka / MySQL / PostgreSQL / Doris）与主机侧的关键进程 / 容器指标：
        // 观测对象与端点都来自 agentd 本机自探，`target` 只认空 / `auto`；
        // `KeyProcessMetrics` 的 `target` 是签名列表（`unit:` / `exe:` / `port:` / `cmdline:`），
        // 必须能解析。一律复用 `accepts_target`，不在这里另写一份判定。
        //
        // 漏掉这几个 kind 的后果不是“少一个面”：知识库里 `linux-kafka-metrics` 这类单元
        // 会被判成「status = active 但没有一条来源 agentd 能采」，整包装载直接失败。
        "KafkaCluster" | "MysqlInstance" | "PostgresInstance" | "DorisCluster"
        | "KeyProcessMetrics" | "ContainerMetrics" => {
            CollectionSourceKind::parse(kind).is_some_and(|parsed| parsed.accepts_target(target))
        }
        // 网卡全流量：与 `HostFlow` 刚好相反 —— 网卡由下发方指定（`iface:<name>`）。
        // 与 `HostFlow` 同一个先例：kind 与可执行性一起上线（采集器已接）。
        "InterfaceFlow" => CollectionSourceKind::InterfaceFlow.accepts_target(target),
        // 内网关注：target 是一条可校验规则（`rule:<id>|cidr:<cidr>...`）。
        "WatchFlow" => CollectionSourceKind::WatchFlow.accepts_target(target),
        // Sysmon 网络连接：target 必须是 Sysmon Operational 通道名。
        "SysmonFlow" => CollectionSourceKind::SysmonFlow.accepts_target(target),
        // 文件指标：target 是绝对显式文件路径。
        "FileMetrics" => is_explicit_path(target),
        _ => false,
    }
}

/// 网关视角：一条来源今天**能不能被派下去**。
///
/// 与 [`is_executable_source`] 只差一条：`InterfaceFlow:platform`（[`INTERFACE_FLOW_PLATFORM_TARGET`]）
/// —— 目录里用它是声明「网卡由平台按主机指定」，**网关可派发**（先落实成 `iface:<name>`），
/// 但 **agentd 不可执行**（它拿不到网卡名，也不该猜）。
///
/// 两个问题不能共用一个答案：
/// * 网关用这个 → 目录装载、预检、授权都不会把合法内容判成非法；
/// * agentd 用 [`is_executable_source`] → 真收到未替换的 `platform` 时如实报
///   `unsupported`（那是网关漏了替换的 bug 信号，不是参数写法问题）。
pub fn is_dispatchable_source(kind: &str, target: &str) -> bool {
    if is_executable_source(kind, target) {
        return true;
    }
    kind == "InterfaceFlow" && is_platform_interface_flow_target(target)
}

impl WorkSpecUnit {
    /// 该单元里可以交给本地文件采集器的来源（`FileGlob`）。
    ///
    /// 其它来源（导出器 / 统一日志谓词）不是本地 tail 一个文件能承接的：
    /// 调用方应当把它们当成**还没支持的单元**如实报出来，而不是当没看见。
    pub fn file_sources(&self) -> Vec<&WorkSpecSource> {
        self.sources
            .iter()
            .filter(|source| source.kind == "FileGlob")
            .collect()
    }

    /// 本单元有没有 agentd 目前接不了的来源（kind 不认识，或目标不是可采的绝对路径）。
    pub fn unsupported_sources(&self) -> Vec<&WorkSpecSource> {
        self.sources
            .iter()
            .filter(|source| !is_executable_source(&source.kind, &source.target))
            .collect()
    }

    /// 本单元至少有一条来源是 agentd **今天真能采**的。
    ///
    /// 「能不能采」只看这个：与解析规则（`rule_ref`）无关 —— 采原文不需要规则，
    /// 规则只决定采下来的东西能不能被归类、抽字段。
    pub fn has_executable_source(&self) -> bool {
        self.sources
            .iter()
            .any(|source| is_executable_source(&source.kind, &source.target))
    }
}

/// 解析 `15s` / `60s` / `5m` 这类周期写法（与目录里 `MetricInterval` 的写法一致）。
///
/// 只认秒与分两种后缀：目录里的值是人写的，多一个单位就多一种笔误的可能，
/// 而解析不了时返回 `None` 会让调用方回退到自己的默认值（不静默取 0）。
pub fn parse_interval_seconds(raw: &str) -> Option<i64> {
    let raw = raw.trim();
    if let Some(value) = raw.strip_suffix('s') {
        return value.trim().parse::<i64>().ok().filter(|value| *value > 0);
    }
    if let Some(value) = raw.strip_suffix('m') {
        let minutes = value.trim().parse::<i64>().ok()?;
        // `checked_mul`：`123456789012345678m` 这类输入会让 `minutes * 60` 溢出 i64。
        // 契约是「解析不了返回 None」（调用方回退到自己的默认值），不能让它 panic（debug）
        // 或悄悄回绕成一个错的间隔（release）。
        return minutes.checked_mul(60).filter(|value| *value > 0);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability_report::LogsCapabilities;

    fn one_shot(status: &str, interruptible: bool) -> OneShotWork {
        OneShotWork {
            work_id: "work-1".to_string(),
            agent_id: "agent-1".to_string(),
            action: "upgrade".to_string(),
            spec: "0.1.4".to_string(),
            scheduled_at: "2026-09-23T00:00:00Z".to_string(),
            deadline_at: "2026-09-24T00:00:00Z".to_string(),
            timeout_seconds: 600,
            interruptible,
            status: status.to_string(),
            paused_at: None,
            paused_total_seconds: 0,
            current_step: None,
            completed_steps: vec![],
            attempt: 0,
            issued_by: "admin".to_string(),
            issued_at: "2026-09-23T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn terminal_one_shot_work_is_not_outstanding() {
        // 未了结的活才进快照：终态留在库里供审计，但不必再发给 agent。
        for status in ONE_SHOT_TERMINAL_STATUSES {
            assert!(!one_shot(status, true).is_outstanding(), "{status}");
        }
        for status in ["dispatched", "accepted", "running", "paused"] {
            assert!(one_shot(status, true).is_outstanding(), "{status}");
        }
    }

    #[test]
    fn only_interruptible_running_work_can_pause() {
        // 不可中断：拒绝，而不是「尽力暂停」。
        assert!(!one_shot("running", false).can_pause());
        // 可中断但没在做（还没到点 / 已经了结）：也没什么可暂停的。
        assert!(!one_shot("dispatched", true).can_pause());
        assert!(!one_shot("succeeded", true).can_pause());
        assert!(one_shot("accepted", true).can_pause());
        assert!(one_shot("running", true).can_pause());
    }

    #[test]
    fn work_kind_serializes_as_the_model_names() {
        assert_eq!(
            serde_json::to_string(&WorkKind::Standing).expect("serialize"),
            "\"Standing\""
        );
        assert_eq!(
            serde_json::to_string(&WorkKind::OneShot).expect("serialize"),
            "\"OneShot\""
        );
    }

    #[test]
    fn only_explicit_absolute_paths_are_collectable_file_targets() {
        // `is_explicit_path` 现在只服务「单文件」语义（例如存在性裁剪只能对显式路径做）。
        // 这个判据被两侧共用（网关的采集就绪度 + agentd 的接受逻辑），所以在这里钉死。
        assert!(is_explicit_path("/var/log/install.log"));
        assert!(!is_explicit_path("/var/log/wifi.log*"));
        assert!(!is_explicit_path("/Library/Logs/DiagnosticReports/*.ips"));
        assert!(!is_explicit_path("~/Library/Logs/Homebrew/*"));
        assert!(!is_explicit_path("relative/app.log"));
    }

    #[test]
    fn file_targets_accept_single_level_globs_and_reject_recursion() {
        // W1：`FileGlob` 判据从「显式路径」放宽为「绝对路径，允许通配」。
        assert!(is_glob_path("/var/log/containers/*.log"));
        assert!(is_glob_path("/var/log/pods/*/*/*.log"));
        assert!(is_glob_path("/var/lib/postgresql/*/data/log/*.csv"));
        assert!(is_file_target("/var/log/containers/*.log"));
        // 显式路径仍是合法文件目标（单文件 input 走它）。
        assert!(is_file_target("/var/log/auth.log"));
        // `**` 不展开：采集端只扫固定前缀目录，接受它只会在采集端变成每轮 IO 错误。
        assert!(!is_glob_path("/var/log/**/*.log"));
        assert!(!is_file_target("/var/log/**/*.log"));
        // `~` / 相对路径不展开。
        assert!(!is_glob_path("~/Library/Logs/*.log"));
        assert!(!is_file_target("relative/*.log"));
        // 空目标不是文件目标。
        assert!(!is_file_target(""));
    }

    #[test]
    fn windows_file_targets_accept_drive_unc_and_verbatim_absolute_paths() {
        for target in [
            r"C:\logs\app.log",
            r"C:/logs/app.log",
            r"\\server\share\logs\app.log",
            r"\\?\C:\very\long\logs\app.log",
            r"\\?\UNC\server\share\logs\app.log",
            r"\\?\unc\server\share\logs\app.log",
        ] {
            assert!(is_explicit_path(target), "{target}");
            assert!(is_file_target(target), "{target}");
            assert!(is_executable_source("FileGlob", target), "{target}");
            assert!(!is_glob_path(target), "{target}");
        }
        for target in [
            r"C:\logs\*.log",
            r"C:/logs/*.log",
            r"\\server\share\logs\*.log",
            r"\\?\C:\very\long\logs\*.log",
            r"\\?\UNC\server\share\logs\app?.log",
        ] {
            assert!(is_glob_path(target), "{target}");
            assert!(is_file_target(target), "{target}");
            assert!(is_executable_source("FileGlob", target), "{target}");
            assert!(!is_explicit_path(target), "{target}");
        }
        // 扩展前缀里的 `?` / `.` 是设备前缀，不是通配符。
        assert!(!has_glob_meta(r"\\?\C:\very\long\logs\app.log"));
        assert!(!has_glob_meta(r"\\.\C:\logs\app.log"));
        assert!(has_glob_meta(r"\\?\C:\very\long\logs\*.log"));

        for target in [
            r"logs\*.log",
            r"C:logs\*.log",
            r"\\.\C:\logs\*.log",
            r"//./C:/logs/*.log",
            r"C:\logs\**\*.log",
            r"\\server\share\**\*.log",
            r"\\?\C:\logs\**\app.log",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\*.log",
            r"",
        ] {
            assert!(!is_file_target(target), "{target}");
            assert!(!is_executable_source("FileGlob", target), "{target}");
        }
    }

    #[test]
    fn executability_needs_both_a_supported_kind_and_a_supported_target() {
        // 指标：`target` 是周期不是路径，不管显式路径那一条。
        assert!(is_executable_source("MetricInterval", "15s"));
        // 文件：显式路径与单层 glob 都可执行；`**` / `~` 不可执行（网关不能把它们报成“可采”）。
        assert!(is_executable_source("FileGlob", "/var/log/app.log"));
        assert!(is_executable_source(
            "FileGlob",
            "/var/log/containers/*.log"
        ));
        assert!(!is_executable_source("FileGlob", "/var/log/**/*.log"));
        assert!(!is_executable_source("FileGlob", "~/logs/*.log"));
        // 导出器：kind 对了，ID 还得是**已知的**（`last,lastb` 是 macOS 侧、尚未实现）。
        assert!(is_executable_source("Exporter", "smartctl"));
        assert!(is_executable_source("Exporter", "dmesg:panic"));
        assert!(!is_executable_source("Exporter", "last,lastb"));
        // 还没实现的 kind：一律不可执行。
        assert!(!is_executable_source("UnifiedLogPredicate", "syspolicyd"));
        // 主机流记录：`auto` / 空可执行；写死网卡名不可执行（与 `accepts_target` 同一个谓词）。
        assert!(is_executable_source("HostFlow", "auto"));
        assert!(is_executable_source("HostFlow", ""));
        assert!(!is_executable_source("HostFlow", "eth0"));
        assert!(!is_executable_source("HostFlow", "host_flow:eth0"));
        // 网卡全流量：与 `HostFlow` 刚好相反 —— 必须写明网卡，`auto` / 空 / 裸名字都不可执行。
        assert!(is_executable_source("InterfaceFlow", "iface:wt0"));
        assert!(is_executable_source("InterfaceFlow", "iface:eth0.100"));
        assert!(!is_executable_source("InterfaceFlow", "auto"));
        assert!(!is_executable_source("InterfaceFlow", ""));
        assert!(!is_executable_source("InterfaceFlow", "wt0"));
        // 内网关注：规则必须可解析（rule + 至少一个 cidr）。
        assert!(is_executable_source("WatchFlow", "rule:r1|cidr:10.0.0.0/8"));
        assert!(is_executable_source(
            "WatchFlow",
            "rule:r1|cidr:10.0.0.0/8|port:22|iface:eth0"
        ));
        assert!(!is_executable_source("WatchFlow", "auto"));
        assert!(!is_executable_source("WatchFlow", ""));
        assert!(!is_executable_source("WatchFlow", "rule:r1"));
        assert!(!is_executable_source("WatchFlow", "cidr:10.0.0.0/8"));
    }

    #[test]
    fn sysmon_flow_source_requires_the_sysmon_channel() {
        assert!(is_executable_source(
            "SysmonFlow",
            "Microsoft-Windows-Sysmon/Operational"
        ));
        assert!(!is_executable_source("SysmonFlow", "Security"));
        assert!(!is_executable_source("SysmonFlow", "auto"));
        assert!(!is_executable_source("SysmonFlow", ""));
        let kind = CollectionSourceKind::SysmonFlow;
        assert_eq!(kind.as_str(), "SysmonFlow");
        assert_eq!(kind.content_kind(), "FlowRecords");
        assert_eq!(kind.execution_shape(), execution_shape::PERIODIC_EXPORT);
        assert_eq!(kind.target_mode(), target_mode::CURATED_EXPORTER);
        assert_eq!(
            kind.param_schema()
                .iter()
                .map(|param| param.name)
                .collect::<Vec<_>>(),
            vec!["target"]
        );
    }

    #[test]
    fn sysmon_flow_round_trips_between_v1_and_v2() {
        let v1 = WorkSpec {
            units: vec![WorkSpecUnit {
                unit_id: "windows-sysmon-flow".to_string(),
                capability: "collect_flows".to_string(),
                rule_ref: String::new(),
                requires_privilege: "root".to_string(),
                sources: vec![WorkSpecSource {
                    file_metrics: None,
                    event_filter: None,
                    kind: "SysmonFlow".to_string(),
                    target: "Microsoft-Windows-Sysmon/Operational".to_string(),
                    ..WorkSpecSource {
                        file_metrics: None,
                        event_filter: None,
                        kind: String::new(),
                        target: String::new(),
                        multiline: "none".to_string(),
                        exclude_globs: Vec::new(),
                        suffixes: Vec::new(),
                        filters: ContainerFilters::default(),
                        drop_if_contains: Vec::new(),
                    }
                }],
                sensitivity: None,
            }],
        };
        let v2 = v1.to_v2().expect("v1 with SysmonFlow upgrades to v2");
        assert_eq!(
            v2.units[0].sources,
            vec![WorkSpecSourceV2::SysmonFlow {
                target: "Microsoft-Windows-Sysmon/Operational".to_string(),
            }]
        );
        let back = v2.to_v1();
        assert_eq!(back.units[0].sources[0].kind, "SysmonFlow");
        assert_eq!(
            back.units[0].sources[0].target,
            "Microsoft-Windows-Sysmon/Operational"
        );
    }

    #[test]
    fn file_metrics_source_round_trips_between_v1_and_v2() {
        let v1 = WorkSpec {
            units: vec![WorkSpecUnit {
                unit_id: "file-metrics-wparse".to_string(),
                capability: "collect_metrics".to_string(),
                rule_ref: String::new(),
                requires_privilege: "none".to_string(),
                sources: vec![WorkSpecSource {
                    kind: "FileMetrics".to_string(),
                    target: "/var/lib/wparse/monitor.jsonl".to_string(),
                    file_metrics: Some(FileMetricsSource {
                        path: "/var/lib/wparse/monitor.jsonl".to_string(),
                        interval: "15s".to_string(),
                        format: "jsonl".to_string(),
                        name_field: "__name__".to_string(),
                        value_field: "values".to_string(),
                        timestamp_field: Some("ts".to_string()),
                        label_fields: vec!["sink_group".to_string()],
                        startup_position: "tail".to_string(),
                    }),
                    event_filter: None,
                    multiline: default_multiline(),
                    exclude_globs: Vec::new(),
                    suffixes: Vec::new(),
                    filters: ContainerFilters::default(),
                    drop_if_contains: Vec::new(),
                }],
                sensitivity: None,
            }],
        };
        assert!(is_executable_source(
            "FileMetrics",
            "/var/lib/wparse/monitor.jsonl"
        ));
        assert!(!is_executable_source("FileMetrics", "relative.jsonl"));
        let v2 = v1.to_v2().expect("FileMetrics upgrades to v2");
        assert_eq!(
            v2.units[0].sources,
            vec![WorkSpecSourceV2::FileMetrics {
                path: "/var/lib/wparse/monitor.jsonl".to_string(),
                interval: "15s".to_string(),
                format: "jsonl".to_string(),
                name_field: "__name__".to_string(),
                value_field: "values".to_string(),
                timestamp_field: Some("ts".to_string()),
                label_fields: vec!["sink_group".to_string()],
                startup_position: "tail".to_string(),
            }]
        );
        let back = v2.to_v1();
        assert_eq!(back.units[0].sources[0].kind, "FileMetrics");
        assert_eq!(
            back.units[0].sources[0]
                .file_metrics
                .as_ref()
                .map(|c| c.label_fields.clone()),
            Some(vec!["sink_group".to_string()])
        );
        let bad = FileMetricsSource {
            path: "/var/lib/wparse/monitor.jsonl".to_string(),
            interval: "15s".to_string(),
            format: "csv".to_string(),
            name_field: "__name__".to_string(),
            value_field: "values".to_string(),
            timestamp_field: Some("ts".to_string()),
            label_fields: Vec::new(),
            startup_position: "tail".to_string(),
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn self_probed_metric_sources_are_executable() {
        // 自探域：`target` 只认空 / `auto`。这些 kind 以前一律被判「不可执行」，
        // 网关装载知识包时会把 `linux-kafka-metrics` 这类单元整条拒掉。
        for kind in [
            "KafkaCluster",
            "MysqlInstance",
            "PostgresInstance",
            "DorisCluster",
            "ContainerMetrics",
        ] {
            assert!(is_executable_source(kind, "auto"), "{kind}");
            assert!(is_executable_source(kind, ""), "{kind}");
            assert!(is_executable_source(kind, " AUTO "), "{kind}");
            // 写死地址等于给网关开 SSRF 面：端点只能来自 agent 自探。
            assert!(!is_executable_source(kind, "10.0.0.1:9092"), "{kind}");
        }
        // 关键进程：签名列表必须能解析，未知前缀整条不合法。
        assert!(is_executable_source("KeyProcessMetrics", "exe:kafka"));
        assert!(is_executable_source(
            "KeyProcessMetrics",
            "unit:kafka|port:9092"
        ));
        assert!(!is_executable_source("KeyProcessMetrics", "bogus:kafka"));
        assert!(!is_executable_source("KeyProcessMetrics", ""));
    }

    #[test]
    fn every_executable_kind_has_an_executable_target() {
        // 漂移守卫：往 `EXECUTABLE_SOURCE_KINDS` 里加 kind 却没在 `is_executable_source`
        // 里接上，会让报错文案说「这些都能采」而实现说不能。
        fn sample(kind: &str) -> &'static str {
            match kind {
                "FileGlob" => "/var/log/app.log",
                "Exporter" => "smartctl",
                "MetricInterval" => "15s",
                "KeyProcessMetrics" => "exe:kafka",
                "InterfaceFlow" => "iface:wt0",
                "WatchFlow" => "rule:r1|cidr:10.0.0.0/8",
                "SysmonFlow" => "Microsoft-Windows-Sysmon/Operational",
                _ => "auto",
            }
        }
        for kind in EXECUTABLE_SOURCE_KINDS {
            assert!(is_executable_source(kind, sample(kind)), "{kind}");
        }
    }

    #[test]
    fn exporter_targets_split_into_a_known_id_and_an_optional_arg() {
        assert_eq!(parse_exporter_target("smartctl"), Some(("smartctl", None)));
        assert_eq!(
            parse_exporter_target("dmesg:panic"),
            Some(("dmesg", Some("panic")))
        );
        // 空 id / 含空白的 id 不是合法 ID。
        assert_eq!(parse_exporter_target(":panic"), None);
        assert_eq!(parse_exporter_target(" dm esg"), None);
        // 判定只看冒号前的 ID，`arg` 不参与。
        assert!(is_known_exporter("dmesg:panic"));
        assert!(!is_known_exporter("nope"));
    }

    #[test]
    fn the_kernel_log_exporter_is_in_the_contract_vocabulary() {
        // 词表只增不改名：这一条丢了，网关会把内核单元判成「不可采」（`active` 直接被拦），
        // agentd 也会把它报成 unsupported。
        assert!(EXPORTER_IDS.contains(&KERNEL_LOG_EXPORTER));
        assert!(is_known_exporter(KERNEL_LOG_EXPORTER));
        assert!(is_executable_source("Exporter", KERNEL_LOG_EXPORTER));
        // 前缀相似但不是同一个 ID：不能靠 starts_with 之类的模糊匹配混过去。
        assert!(!is_known_exporter("journalctl-kernelx"));
    }

    #[test]
    fn the_windows_event_log_exporters_are_in_the_vocabulary() {
        // 两个通道是**两个 id**：Security 要 SeSecurityPrivilege 且依赖审计策略，
        // System/Application 谁都能读；合成一个就做不到「只派 System」。
        for id in [WIN_EVTX_SYSTEM, WIN_EVTX_APPLICATION, WIN_EVTX_CHANNEL] {
            assert!(EXPORTER_IDS.contains(&id), "{id} 不在闭集里");
            assert!(
                is_known_exporter(id),
                "{id} 不能被 is_known_exporter 认出来"
            );
            assert!(
                is_executable_source("Exporter", id),
                "{id} 必须可派（平台过滤由能力上报负责，不是这里）"
            );
        }
        // 不带通道后缀的写法不是合法 id：`win-evtx` 这种含糊名会让"派哪个通道"变成猜。
        assert!(!is_known_exporter("win-evtx"));
    }

    // ── 能力协商（D7）：词表与判定同源 ──

    /// 一条测试来源：只关心 kind / target / multiline 时用它（不带 filters / exclude）。
    fn source(kind: &str, target: &str, multiline: &str) -> WorkSpecSource {
        WorkSpecSource {
            file_metrics: None,
            event_filter: None,
            kind: kind.to_string(),
            target: target.to_string(),
            multiline: multiline.to_string(),
            exclude_globs: Vec::new(),
            suffixes: Vec::new(),
            filters: ContainerFilters::default(),
            drop_if_contains: Vec::new(),
        }
    }

    /// 一条容器来源（`FileGlob` + 给定过滤器）。
    fn container_source(target: &str, filters: ContainerFilters) -> WorkSpecSource {
        WorkSpecSource {
            file_metrics: None,
            event_filter: None,
            filters,
            ..source("FileGlob", target, "none")
        }
    }

    /// [`missing_log_capabilities`] 的简写：不带筛选条件的来源。
    fn missing(
        kind: &str,
        target: &str,
        multiline: &str,
        declared: &LogsCapabilities,
    ) -> Option<Vec<String>> {
        missing_log_capabilities(&source(kind, target, multiline), declared)
    }

    /// 一个“什么都支持”的 agent 声明（agentd 上报的就是这一份的全集）。
    fn full_logs() -> LogsCapabilities {
        LogsCapabilities {
            file_inputs: vec![
                FILE_INPUT_ABSOLUTE_PATH.to_string(),
                FILE_INPUT_GLOB.to_string(),
            ],
            multiline_modes: MULTILINE_MODES
                .iter()
                .map(|mode| mode.to_string())
                .collect(),
            exporters: EXPORTER_IDS.iter().map(|id| id.to_string()).collect(),
            filters: CONTAINER_FILTERS.iter().map(|di| di.to_string()).collect(),
            drop_if_contains: DROP_IF_CONTAINS_MODES
                .iter()
                .map(|m| m.to_string())
                .collect(),
            suffixes: SUFFIX_MODES.iter().map(|m| m.to_string()).collect(),
            ..LogsCapabilities::default()
        }
    }

    #[test]
    fn capability_gaps_name_the_bucket_and_value() {
        let old_agent = LogsCapabilities {
            // W1 之前的 agentd：只会显式路径，不认识导出器能力。
            file_inputs: vec![FILE_INPUT_ABSOLUTE_PATH.to_string()],
            ..LogsCapabilities::default()
        };
        assert_eq!(
            missing("FileGlob", "/var/log/app.log", "none", &old_agent),
            Some(Vec::new())
        );
        assert_eq!(
            missing("FileGlob", "/var/log/app/*.log", "none", &old_agent),
            Some(vec!["file_inputs:glob".to_string()])
        );
        // 多行模式也是能力：说错了会把记录拼碎。
        assert_eq!(
            missing("FileGlob", "/var/log/a.log", "indented", &old_agent),
            Some(vec!["multiline_modes:indented".to_string()])
        );
        // 导出器是具名能力：新 ID（如 W3 的内核日志）旧 agent 一定不认识。
        assert_eq!(
            missing("Exporter", KERNEL_LOG_EXPORTER, "none", &old_agent),
            Some(vec![format!("exporters:{KERNEL_LOG_EXPORTER}")])
        );
        // `arg` 不参与判定（与 `is_known_exporter` 同口径）。
        assert_eq!(
            missing("Exporter", "dmesg:panic", "none", &full_logs()),
            Some(Vec::new())
        );
        // 空的过滤器不要求任何能力：它不上线（`skip_serializing_if`）。
        assert_eq!(
            missing("FileGlob", "/var/log/containers/*.log", "none", &old_agent),
            Some(vec!["file_inputs:glob".to_string()])
        );
    }

    #[test]
    fn container_filter_dimensions_are_negotiated_separately() {
        // 0.9.4 的 agentd：已经有 glob / multiline / exporters，但**不认识 `filters`**。
        // 带 filters 的来源必须被点名 —— 否则那份 spec 会被 `deny_unknown_fields` 整份拒收。
        let before_w2 = LogsCapabilities {
            filters: Vec::new(),
            ..full_logs()
        };
        let namespace_only = ContainerFilters {
            namespace_in: vec!["prod".to_string()],
            pod_not_in: Vec::new(),

            name_in: Vec::new(),
            name_not_in: Vec::new(),
        };
        let target = "/var/log/containers/*.log";
        assert_eq!(
            missing_log_capabilities(&container_source(target, namespace_only), &before_w2),
            Some(vec!["filters:namespace_in".to_string()])
        );
        // 两个维度都用到 → 两个都点名（按字段顺序，文案可对账）。
        let both = ContainerFilters {
            namespace_in: vec!["prod".to_string()],
            pod_not_in: vec!["debug-pod".to_string()],

            name_in: Vec::new(),
            name_not_in: Vec::new(),
        };
        assert_eq!(
            missing_log_capabilities(&container_source(target, both.clone()), &before_w2),
            Some(vec![
                "filters:namespace_in".to_string(),
                "filters:pod_not_in".to_string(),
            ])
        );
        // 声明了这两个维度就齐了。
        assert_eq!(
            missing_log_capabilities(&container_source(target, both), &full_logs()),
            Some(Vec::new())
        );
        // 能力名就是过滤器的字段名（网关文案与目录写法能一一对上）。
        assert_eq!(
            ContainerFilters {
                namespace_in: vec!["a".to_string()],
                pod_not_in: vec!["b".to_string()],

                name_in: Vec::new(),
                name_not_in: Vec::new(),
            }
            .used_dimensions(),
            vec![FILTER_NAMESPACE_IN, FILTER_POD_NOT_IN]
        );
        assert!(ContainerFilters::default().used_dimensions().is_empty());
    }

    #[test]
    fn noise_drop_needles_are_a_capability_of_their_own() {
        // W4 之前的 agentd：有 glob / filters，但**不认识 `drop_if_contains`**。
        // 不点名就会把整份 spec 送给一个 `deny_unknown_fields` 的旧版本。
        let before_w4 = LogsCapabilities {
            drop_if_contains: Vec::new(),
            ..full_logs()
        };
        let mut source = source("FileGlob", "/var/log/auth.log", "none");
        source.drop_if_contains = vec!["pam_unix(cron:session)".to_string()];
        assert_eq!(
            missing_log_capabilities(&source, &before_w4),
            Some(vec!["drop_if_contains:substring".to_string()])
        );
        // 声明了（本版只有子串一种）就齐了。
        assert_eq!(
            missing_log_capabilities(&source, &full_logs()),
            Some(Vec::new())
        );
    }

    #[test]
    fn drop_if_contains_is_substring_shaped_and_stays_out_of_the_wire_when_empty() {
        // 空列表不上线（与 `exclude_globs` / `filters` 同一条纪律）。
        let mut source = source("FileGlob", "/var/log/auth.log", "none");
        assert!(
            !serde_json::to_string(&source)
                .expect("serialize")
                .contains("drop_if_contains")
        );

        source.drop_if_contains = vec!["pam_unix(cron:session)".to_string()];
        let json = serde_json::to_string(&source).expect("serialize");
        assert!(
            json.contains(r#""drop_if_contains":["pam_unix(cron:session)"]"#),
            "{json}"
        );
        assert_eq!(
            serde_json::from_str::<WorkSpecSource>(&json).expect("parse"),
            source
        );

        // 形状校验：空串 / 首尾空白 / 控制字符 / 过长 / 太多 / 重复都要拒。
        assert!(validate_drop_if_contains(&["ok".to_string()]).is_ok());
        assert!(validate_drop_if_contains(&[]).is_ok());
        for bad in ["", " x", "x ", "line\nbreak", " nul\0"] {
            assert!(
                validate_drop_if_contains(&[bad.to_string()]).is_err(),
                "{bad:?} should be rejected"
            );
        }
        assert!(validate_drop_if_contains(&["x".repeat(DROP_IF_CONTAINS_MAX_BYTES + 1)]).is_err());
        let too_many: Vec<String> = (0..=DROP_IF_CONTAINS_MAX_ITEMS)
            .map(|i| format!("needle-{i}"))
            .collect();
        assert!(validate_drop_if_contains(&too_many).is_err());
        assert!(validate_drop_if_contains(&["dup".to_string(), "dup".to_string()]).is_err());
    }

    #[test]
    fn suffixes_are_literal_file_name_tails_and_stay_out_of_the_wire_when_empty() {
        let mut source = source("FileGlob", "/data/logs/myproj", "none");
        assert!(
            !serde_json::to_string(&source)
                .expect("serialize")
                .contains("suffixes")
        );

        source.suffixes = vec![".log".to_string(), "txt".to_string()];
        let json = serde_json::to_string(&source).expect("serialize");
        assert!(json.contains(r#""suffixes":[".log","txt"]"#), "{json}");
        assert_eq!(
            serde_json::from_str::<WorkSpecSource>(&json).expect("parse"),
            source
        );

        assert!(validate_suffixes(&[]).is_ok());
        assert!(validate_suffixes(&["log".to_string(), ".txt".to_string()]).is_ok());
        for bad in [
            "", ".", " log", "log ", "a/b", "a\\b", "*.log", "lo?g", "a b",
        ] {
            assert!(
                validate_suffixes(&[bad.to_string()]).is_err(),
                "{bad:?} should be rejected"
            );
        }
        assert!(validate_suffixes(&["x".repeat(MAX_SUFFIX_BYTES + 1)]).is_err());
        let too_many: Vec<String> = (0..=MAX_SUFFIXES).map(|i| format!("s{i}")).collect();
        assert!(validate_suffixes(&too_many).is_err());
        // `log` 与 `.log` 规范化后是同一个值。
        assert!(validate_suffixes(&["log".to_string(), ".log".to_string()]).is_err());

        assert!(file_name_matches_suffixes("anything", &[]));
        let suffixes = vec!["log".to_string(), ".txt".to_string()];
        for good in ["app.log", "app.txt", "a.b.log"] {
            assert!(file_name_matches_suffixes(good, &suffixes), "{good}");
        }
        // 大小写敏感；整段结尾；不能只命中一个前缀相同的名字。
        // 空后缀（或只有点）不匹配任何东西，也不会越界。
        assert!(!file_name_matches_suffixes("app.log", &[String::new()]));
        assert!(!file_name_matches_suffixes("app.log", &[".".to_string()]));
        for bad in ["app.LOG", "app.log.1", "application.logx", "log"] {
            assert!(!file_name_matches_suffixes(bad, &suffixes), "{bad}");
        }
    }

    #[test]
    fn suffixes_are_a_capability_of_their_own_and_the_gateway_prunes_instead_of_degrading() {
        // 新 agentd 之前：能力清单里没有 `suffixes`。
        let before = LogsCapabilities {
            suffixes: Vec::new(),
            ..full_logs()
        };
        let mut source = source("FileGlob", "/data/logs/myproj", "none");
        source.suffixes = vec!["log".to_string()];
        assert_eq!(
            missing_log_capabilities(&source, &before),
            Some(vec!["suffixes:literal".to_string()])
        );
        assert_eq!(
            missing_log_capabilities(&source, &full_logs()),
            Some(Vec::new())
        );
    }

    #[test]
    fn the_new_multiline_modes_are_in_the_contract_vocabulary() {
        // 网关装载期与 agentd 配置校验都看这份词表：漏一项，目录里写了也会被当成非法。
        for mode in ["mysql_slow", "postgres_csv"] {
            assert!(MULTILINE_MODES.contains(&mode), "{mode}");
        }
        // 新读法一律要求能力声明（`none` 除外）。
        let old_agent = LogsCapabilities {
            multiline_modes: vec!["none".to_string(), "indented".to_string()],
            ..full_logs()
        };
        assert_eq!(
            missing(
                "FileGlob",
                "/var/log/postgresql/x.csv",
                "postgres_csv",
                &old_agent
            ),
            Some(vec!["multiline_modes:postgres_csv".to_string()])
        );
        assert_eq!(
            missing(
                "FileGlob",
                "/var/log/mysql/slow.log",
                "mysql_slow",
                &old_agent
            ),
            Some(vec!["multiline_modes:mysql_slow".to_string()])
        );
    }

    #[test]
    fn an_exporter_id_outside_the_vocabulary_is_reported_as_missing() {
        // 写错 ID / 未来 ID 遇到旧 agent：都是“没声明这个能力”，不能当成“不归我管”放过 ——
        // 放过的后果是派下去、agent 回 unsupported。
        assert_eq!(
            missing("Exporter", "journalctl-kernelx", "none", &full_logs()),
            Some(vec!["exporters:journalctl-kernelx".to_string()])
        );
        // 带 `arg` 也一样：只按 ID 判。
        assert_eq!(
            missing("Exporter", "dmesg:panic", "none", &old_style_logs()),
            Some(vec!["exporters:dmesg".to_string()])
        );
    }

    /// 只声明了“显式路径 + 任何导出器”这类旧能力的 agent。
    fn old_style_logs() -> LogsCapabilities {
        LogsCapabilities {
            file_inputs: vec![FILE_INPUT_ABSOLUTE_PATH.to_string()],
            exporters: vec!["smartctl".to_string()],
            ..LogsCapabilities::default()
        }
    }

    #[test]
    fn capability_checks_say_nothing_about_things_they_do_not_own() {
        // 指标不走 logs 能力；不可执行的形态由 `is_executable_source` 说，不重复扣帽子。
        assert_eq!(missing("MetricInterval", "15s", "none", &full_logs()), None);
        assert_eq!(missing("FileGlob", "~/a/*.log", "none", &full_logs()), None);
        assert_eq!(
            missing("UnifiedLogPredicate", "syspolicyd", "none", &full_logs()),
            None
        );
    }

    #[test]
    fn a_fully_declared_agent_is_missing_nothing_the_contract_calls_executable() {
        // 防漂：契约说“能执行”的每一种形态，声明了全集就必须不报缺。
        // 新增一个导出器 ID / 一种 multiline 模式 / 一个过滤维度而忘了加到常量里，这条会红。
        let full = full_logs();
        for target in ["/var/log/a.log", "/var/log/containers/*.log"] {
            assert_eq!(
                missing("FileGlob", target, "none", &full),
                Some(Vec::new()),
                "{target}"
            );
        }
        for mode in MULTILINE_MODES {
            assert_eq!(
                missing("FileGlob", "/var/log/a.log", mode, &full),
                Some(Vec::new()),
                "{mode}"
            );
        }
        for id in EXPORTER_IDS {
            assert_eq!(
                missing("Exporter", id, "none", &full),
                Some(Vec::new()),
                "{id}"
            );
        }
        // 每一个过滤维度都真的能“声明全了就不报缺”。
        let filters = ContainerFilters {
            namespace_in: vec!["prod".to_string()],
            pod_not_in: vec!["debug-pod".to_string()],
            name_in: vec!["mysql".to_string()],
            name_not_in: vec!["fluent-bit".to_string()],
        };
        assert_eq!(
            filters.used_dimensions(),
            CONTAINER_FILTERS,
            "`used_dimensions` 与 `CONTAINER_FILTERS` 漂了"
        );
        assert_eq!(
            missing_log_capabilities(
                &container_source("/var/log/containers/*.log", filters),
                &full
            ),
            Some(Vec::new())
        );
    }

    #[test]
    fn every_filter_dimension_alone_pins_is_empty_serialization_and_capability_name() {
        // 一条测试同时钉住三处最容易被新增维度漏掉的同源：
        //   1. `is_empty`（= `skip_serializing_if` 的判据）—— 漏了会让整个 `filters` 被静默丢掉，
        //      来源按“全收”执行（策略被无声撤销）；
        //   2. serde 键名（报文里的字段名）；
        //   3. `used_dimensions()`（网关裁源用的能力名）。
        // 只填一维时，三者必须都只反映这一维。
        let cases: [(ContainerFilters, &'static str); 4] = [
            (
                ContainerFilters {
                    namespace_in: vec!["prod".to_string()],
                    ..Default::default()
                },
                FILTER_NAMESPACE_IN,
            ),
            (
                ContainerFilters {
                    pod_not_in: vec!["debug-pod".to_string()],
                    ..Default::default()
                },
                FILTER_POD_NOT_IN,
            ),
            (
                ContainerFilters {
                    name_in: vec!["mysql".to_string()],
                    ..Default::default()
                },
                FILTER_NAME_IN,
            ),
            (
                ContainerFilters {
                    name_not_in: vec!["fluent-bit".to_string()],
                    ..Default::default()
                },
                FILTER_NAME_NOT_IN,
            ),
        ];
        for (filters, dimension) in cases {
            assert!(
                !filters.is_empty(),
                "{dimension} 非空时 is_empty 必须为 false"
            );
            assert_eq!(filters.used_dimensions(), vec![dimension], "{dimension}");
            let json = serde_json::to_value(&filters).expect("serialize");
            let object = json.as_object().expect("object");
            assert_eq!(
                object.keys().map(String::as_str).collect::<Vec<_>>(),
                vec![dimension],
                "{dimension}：序列化键名必须与能力名逐字一致"
            );
            assert_eq!(
                object[dimension].as_array().map(Vec::len),
                Some(1),
                "{dimension}：该维的值要完整发出去"
            );
        }
        // 全空 = 整个字段不出现（旧 agent 的 `deny_unknown_fields` 靠这个不被惊动）。
        assert!(ContainerFilters::default().is_empty());
        assert_eq!(
            serde_json::to_value(ContainerFilters::default()).expect("serialize"),
            serde_json::json!({})
        );
    }

    // ── 工作参数（`spec`）的编码 ──

    fn spec() -> WorkSpec {
        WorkSpec {
            units: vec![
                WorkSpecUnit {
                    unit_id: "mac-host-metrics".to_string(),
                    capability: "collect_metrics".to_string(),
                    rule_ref: "agent_uplink".to_string(),
                    requires_privilege: "none".to_string(),
                    sources: vec![WorkSpecSource {
                        file_metrics: None,
                        event_filter: None,
                        kind: "MetricInterval".to_string(),
                        target: "15s".to_string(),
                        multiline: "none".to_string(),
                        exclude_globs: Vec::new(),
                        suffixes: Vec::new(),
                        filters: ContainerFilters::default(),
                        drop_if_contains: Vec::new(),
                    }],
                    sensitivity: None,
                },
                WorkSpecUnit {
                    unit_id: "mac-software-change".to_string(),
                    capability: "collect_logs".to_string(),
                    rule_ref: "macos/software".to_string(),
                    requires_privilege: "none".to_string(),
                    sources: vec![
                        WorkSpecSource {
                            file_metrics: None,
                            event_filter: None,
                            kind: "Exporter".to_string(),
                            target: "praudit(/var/audit)".to_string(),
                            multiline: "none".to_string(),
                            exclude_globs: Vec::new(),
                            suffixes: Vec::new(),
                            filters: ContainerFilters::default(),
                            drop_if_contains: Vec::new(),
                        },
                        WorkSpecSource {
                            file_metrics: None,
                            event_filter: None,
                            kind: "FileGlob".to_string(),
                            // 显式单路径：单文件采集走 `startup_position` / 检查点的单文件语义。
                            target: "/var/log/install.log".to_string(),
                            // 多行格式是这条日志的固有属性，跟着来源走。
                            multiline: "indented".to_string(),
                            exclude_globs: Vec::new(),
                            suffixes: Vec::new(),
                            filters: ContainerFilters::default(),
                            drop_if_contains: Vec::new(),
                        },
                    ],
                    sensitivity: None,
                },
            ],
        }
    }

    #[test]
    fn spec_round_trips_and_reports_what_agentd_can_do() {
        let encoded = spec().encode().expect("encode");
        let decoded = WorkSpec::parse(&encoded).expect("parse");
        assert_eq!(decoded, spec());

        assert!(decoded.collects_logs());
        // 取了最密的周期：要得最急的才是上送频率的下界。
        assert_eq!(decoded.metric_interval_seconds(), Some(15));
        // 可本地 tail 的来源挑得出来，接不了的来源也报得出来（而不是当没看见）。
        let files = decoded.units[1].file_sources();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].target, "/var/log/install.log");
        assert_eq!(files[0].multiline, "indented");
        assert_eq!(decoded.units[1].unsupported_sources().len(), 1);
        assert_eq!(decoded.units[1].unsupported_sources()[0].kind, "Exporter");
    }

    #[test]
    fn a_glob_file_source_is_collectable_but_recursive_globs_are_not() {
        // W1 起：单层 glob 是采集端能执行的来源（容器日志就靠它）。
        let mut unit = WorkSpecUnit {
            unit_id: "linux-container-stdout".to_string(),
            capability: "collect_logs".to_string(),
            rule_ref: String::new(),
            requires_privilege: "root".to_string(),
            sources: vec![WorkSpecSource {
                file_metrics: None,
                event_filter: None,
                kind: "FileGlob".to_string(),
                target: "/var/log/containers/*.log".to_string(),
                multiline: "none".to_string(),
                exclude_globs: vec!["/var/log/containers/*_kube-system_*.log".to_string()],
                suffixes: Vec::new(),
                filters: ContainerFilters::default(),
                drop_if_contains: Vec::new(),
            }],
            sensitivity: None,
        };
        assert_eq!(unit.file_sources().len(), 1, "它是一条文件来源");
        assert!(unit.unsupported_sources().is_empty());
        assert!(unit.has_executable_source());

        // `**` 仍不可执行：递归展开没实现，接受它就等于承诺一个采不到的面。
        unit.sources[0].target = "/var/log/**/*.log".to_string();
        assert_eq!(unit.unsupported_sources().len(), 1);
        assert!(!unit.has_executable_source());
    }

    #[test]
    fn exclude_globs_round_trip_and_stay_out_of_the_wire_when_empty() {
        let mut source = WorkSpecSource {
            file_metrics: None,
            event_filter: None,
            kind: "FileGlob".to_string(),
            target: "/var/log/containers/*.log".to_string(),
            multiline: "none".to_string(),
            exclude_globs: Vec::new(),
            suffixes: Vec::new(),
            filters: ContainerFilters::default(),
            drop_if_contains: Vec::new(),
        };
        // 空排除项不进 JSON：旧 agent 的 `WorkSpecSource` 是 `deny_unknown_fields` 的。
        assert_eq!(
            serde_json::to_string(&source).expect("serialize"),
            r#"{"kind":"FileGlob","target":"/var/log/containers/*.log","multiline":"none"}"#
        );

        source.exclude_globs = vec!["/var/log/containers/*_kube-system_*.log".to_string()];
        let json = serde_json::to_string(&source).expect("serialize");
        assert_eq!(
            serde_json::from_str::<WorkSpecSource>(&json).expect("parse"),
            source
        );
        // 老网关发来的来源没有这两个字段：默认必须能解出来。
        let old = r#"{"kind":"FileGlob","target":"/a/*"}"#;
        let parsed: WorkSpecSource = serde_json::from_str(old).expect("parse legacy source");
        assert!(parsed.exclude_globs.is_empty());
        assert!(parsed.filters.is_empty());
        assert_eq!(parsed.multiline, "none");
    }

    #[test]
    fn container_filters_round_trip_and_stay_out_of_the_wire_when_empty() {
        let mut source = WorkSpecSource {
            file_metrics: None,
            event_filter: None,
            kind: "FileGlob".to_string(),
            target: "/var/log/containers/*.log".to_string(),
            multiline: "none".to_string(),
            exclude_globs: Vec::new(),
            suffixes: Vec::new(),
            filters: ContainerFilters::default(),
            drop_if_contains: Vec::new(),
        };
        // 空过滤器不进 JSON（与 exclude_globs 同一条纪律：旧 agent 是 deny_unknown_fields）。
        let json = serde_json::to_string(&source).expect("serialize");
        assert!(!json.contains("filters"), "{json}");

        source.filters = ContainerFilters {
            namespace_in: vec!["prod".to_string()],
            pod_not_in: vec!["debug-pod".to_string()],

            name_in: Vec::new(),
            name_not_in: Vec::new(),
        };
        let json = serde_json::to_string(&source).expect("serialize");
        assert!(
            json.contains(r#""filters":{"namespace_in":["prod"],"pod_not_in":["debug-pod"]}"#),
            "{json}"
        );
        assert_eq!(
            serde_json::from_str::<WorkSpecSource>(&json).expect("parse"),
            source
        );

        // 只给一半也要能解：另一侧默认空。
        let half = r#"{"kind":"FileGlob","target":"/var/log/containers/*.log","filters":{"namespace_in":["prod"]}}"#;
        let parsed: WorkSpecSource = serde_json::from_str(half).expect("parse half filters");
        assert_eq!(parsed.filters.namespace_in, vec!["prod".to_string()]);
        assert!(parsed.filters.pod_not_in.is_empty());
    }

    #[test]
    fn an_explicitly_empty_filters_object_is_not_serialized() {
        // 策展/页面可能显式写一个空对象（`filters = {}`）：它仍然等于“不过滤”，
        // 不能在线上多出一个键 —— 旧 agent 是 `deny_unknown_fields` 的。
        let source = WorkSpecSource {
            file_metrics: None,
            event_filter: None,
            kind: "FileGlob".to_string(),
            target: "/var/log/containers/*.log".to_string(),
            multiline: "none".to_string(),
            exclude_globs: Vec::new(),
            suffixes: Vec::new(),
            filters: ContainerFilters {
                namespace_in: Vec::new(),
                pod_not_in: Vec::new(),

                name_in: Vec::new(),
                name_not_in: Vec::new(),
            },
            drop_if_contains: Vec::new(),
        };
        let json = serde_json::to_string(&source).expect("serialize");
        assert!(!json.contains("filters"), "{json}");
    }

    #[test]
    fn name_filters_are_a_capability_of_their_own() {
        // Docker 载体上的容器名过滤（文件名里只有容器 id）：单独两个能力维度。
        // 旧 agentd 不声明 → 网关裁掉带该过滤的来源，而不是整份拒收。
        let include = ContainerFilters {
            name_in: vec!["mysql".to_string()],
            ..ContainerFilters::default()
        };
        assert_eq!(include.used_dimensions(), vec![FILTER_NAME_IN]);
        let exclude = ContainerFilters {
            name_not_in: vec!["fluent-bit".to_string()],
            ..ContainerFilters::default()
        };
        assert_eq!(exclude.used_dimensions(), vec![FILTER_NAME_NOT_IN]);

        // 值是**精确名字**：通配符/空串在装载期就要拦下。
        assert!(
            ContainerFilters {
                name_in: vec!["mysql*".to_string()],
                ..ContainerFilters::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ContainerFilters {
                name_not_in: vec![" ".to_string()],
                ..ContainerFilters::default()
            }
            .validate()
            .is_err()
        );
        assert!(include.validate().is_ok());
    }

    #[test]
    fn container_filters_keep_values_verbatim() {
        // 名字**不做归一化**（不折叠大小写、不去前后缀）：k8s 名字永远小写，
        // 归一化反而会把写错的值当成能用。逐字保存、逐字比较（比较在 agentd）。
        let filters = ContainerFilters {
            namespace_in: vec!["Prod".to_string()],
            pod_not_in: vec!["debug-pod".to_string()],

            name_in: Vec::new(),
            name_not_in: Vec::new(),
        };
        let json = serde_json::to_string(&filters).expect("serialize");
        let parsed: ContainerFilters = serde_json::from_str(&json).expect("parse");
        assert_eq!(parsed.namespace_in, vec!["Prod".to_string()]);
        assert_eq!(parsed.pod_not_in, vec!["debug-pod".to_string()]);
    }

    #[test]
    fn container_filters_reject_unknown_keys() {
        // `deny_unknown_fields`：拼错一个键（`namespaces`）不能静默当空过滤器 ——
        // 那会让策展人以为「只采 prod」，实际全采。
        assert!(serde_json::from_str::<ContainerFilters>(r#"{"namespaces":["prod"]}"#).is_err());
        assert!(serde_json::from_str::<ContainerFilters>(r#"{"namespace_in":["prod"]}"#).is_ok());
    }

    #[test]
    fn container_filters_reject_values_that_can_never_match() {
        let ok = |namespace: &[&str], pods: &[&str]| ContainerFilters {
            namespace_in: namespace.iter().map(|v| v.to_string()).collect(),
            pod_not_in: pods.iter().map(|v| v.to_string()).collect(),

            name_in: Vec::new(),
            name_not_in: Vec::new(),
        };

        assert!(
            ok(&["prod", "kube-system"], &["debug-pod"])
                .validate()
                .is_ok()
        );
        assert!(ok(&[], &[]).is_empty());
        // 这些一定对不上（过滤器存的是**精确名字**，不是 pattern）：错在最早的入口就说。
        assert!(ok(&[""], &[]).validate().is_err());
        assert!(ok(&[" prod"], &[]).validate().is_err());
        assert!(ok(&["prod*"], &[]).validate().is_err());
        assert!(ok(&[], &["debug?pod"]).validate().is_err());
        assert!(ok(&[&"x".repeat(254)], &[]).validate().is_err());
    }

    #[test]
    fn a_source_without_multiline_decodes_as_single_line() {
        // 老网关发来的 spec 没有 `multiline`：默认必须是一行一条。
        // 取错默认值会把多行日志**粘**成一条 —— 那是无声的内容损坏，不是格式问题。
        let json = r#"{"units":[{"unit_id":"u","capability":"collect_logs","sources":[{"kind":"FileGlob","target":"/a/*"}]}]}"#;
        let spec = WorkSpec::parse(json).expect("parse");
        assert_eq!(spec.units[0].sources[0].multiline, "none");
        // 再编码出去会把默认值写实：新网关发的 spec 字段总是齐的。
        assert_eq!(
            spec.encode().expect("encode"),
            r#"{"units":[{"unit_id":"u","capability":"collect_logs","rule_ref":"","requires_privilege":"","sources":[{"kind":"FileGlob","target":"/a/*","multiline":"none"}]}]}"#
        );
    }

    #[test]
    fn a_broken_spec_is_an_error_not_an_empty_work() {
        // 参数坏了与「没事可做」是两回事：前者要人去看，后者什么都不用做。
        assert!(WorkSpec::parse("mac-host-metrics").is_err());
        assert!(WorkSpec::parse("{").is_err());
        // 空工作本身是合法的（能表示「这个面暂时没东西可采」）。
        assert!(WorkSpec::parse(r#"{"units":[]}"#).unwrap().units.is_empty());
        assert_eq!(
            WorkSpec::parse(r#"{"units":[]}"#)
                .unwrap()
                .metric_interval_seconds(),
            None
        );
    }

    #[test]
    fn interval_parsing_accepts_seconds_and_minutes_only() {
        assert_eq!(parse_interval_seconds("15s"), Some(15));
        assert_eq!(parse_interval_seconds(" 5s "), Some(5));
        assert_eq!(parse_interval_seconds("5m"), Some(300));
        // 认不出来的回 None（调用方回退到自己的默认值），而不是静默当 0。
        assert_eq!(parse_interval_seconds("15"), None);
        assert_eq!(parse_interval_seconds("0s"), None);
        assert_eq!(parse_interval_seconds(""), None);
    }

    #[test]
    fn interval_parsing_never_overflows_on_huge_values() {
        // 契约是「解析不了返回 None」，不是 panic：溢出在 debug 下 panic、release 下回绕成一个
        // 错误的间隔 —— 两个后果都不能接受。这是两侧都要解析的字节，输入可能来自远端。
        assert_eq!(parse_interval_seconds("922337203685477580m"), None);
        assert_eq!(parse_interval_seconds("153722867280912931m"), None);
        // 秒分支本来就靠 parse 失败兜底。
        assert_eq!(parse_interval_seconds("99999999999999999999s"), None);
        // 合法但很大的分钟值仍要算得出来（不误伤）。
        assert_eq!(parse_interval_seconds("600m"), Some(36_000));
    }

    #[test]
    fn metric_interval_ignores_unparseable_targets_instead_of_treating_them_as_zero() {
        // 认不出的周期不能静默当 0（0 会被当成「无限密」），而要如实跳过，只取能解析的最密值。
        let unit = |target: &str| WorkSpecUnit {
            unit_id: "u".to_string(),
            capability: "collect_metrics".to_string(),
            rule_ref: String::new(),
            requires_privilege: String::new(),
            sources: vec![WorkSpecSource {
                file_metrics: None,
                event_filter: None,
                kind: "MetricInterval".to_string(),
                target: target.to_string(),
                multiline: "none".to_string(),
                exclude_globs: Vec::new(),
                suffixes: Vec::new(),
                filters: ContainerFilters::default(),
                drop_if_contains: Vec::new(),
            }],
            sensitivity: None,
        };
        let mixed = WorkSpec {
            units: vec![unit("garbage"), unit("30s")],
        };
        assert_eq!(mixed.metric_interval_seconds(), Some(30));

        let all_bad = WorkSpec {
            units: vec![unit("nope")],
        };
        assert_eq!(all_bad.metric_interval_seconds(), None);
    }

    // ── WorkSpec v2（D5）──

    fn unit_with_source(source: WorkSpecSource) -> WorkSpecUnit {
        WorkSpecUnit {
            unit_id: "u".to_string(),
            capability: "collect_logs".to_string(),
            rule_ref: String::new(),
            requires_privilege: String::new(),
            sources: vec![source],
            sensitivity: None,
        }
    }

    #[test]
    fn v2_spec_is_explicit_and_kind_tagged() {
        let v2 = spec().to_v2().expect("v1 spec upgrades to v2");
        assert_eq!(v2.schema_version, WORK_SPEC_SCHEMA_VERSION_V2);
        assert_eq!(
            v2.units[0].sources[0],
            WorkSpecSourceV2::MetricInterval {
                interval: "15s".to_string()
            }
        );
        assert_eq!(
            v2.units[1].sources[0],
            WorkSpecSourceV2::Exporter {
                event_filter: None,
                id: "praudit(/var/audit)".to_string(),
                arg: None
            }
        );
        assert_eq!(v2.units[1].sources[1].content_kind(), content_kind::LOGS);
        assert_eq!(v2.units[1].sources[1].kind_name(), "FileGlob");

        let encoded = v2.encode().expect("encode v2");
        assert!(encoded.contains(r#""schema_version":"v2""#), "{encoded}");
        assert!(encoded.contains(r#""kind":"FileGlob""#), "{encoded}");
        let decoded = WorkSpecV2::parse(&encoded).expect("parse v2");
        assert_eq!(decoded, v2);
        assert_eq!(decoded.to_v1(), spec());
        assert_eq!(WorkSpec::from_v2(&decoded), spec());

        // schema_version 必须显式为 v2，不能把 v1 载荷冒充 v2。
        let wrong = encoded.replace(r#""schema_version":"v2""#, r#""schema_version":"v1""#);
        assert!(WorkSpecV2::parse(&wrong).is_err());

        // 消费方按能力协商后的版本解析：v1/v2 都还原为同一份内存形状。
        assert_eq!(WorkSpec::parse_any(&encoded).expect("v2 any"), spec());
        let v1_encoded = spec().encode().expect("v1 encode");
        assert_eq!(WorkSpec::parse_any(&v1_encoded).expect("v1 any"), spec());
        assert_eq!(
            spec()
                .encode_for_schema(WORK_SPEC_SCHEMA_VERSION_V2)
                .expect("encode v2"),
            encoded
        );
        assert_eq!(
            spec()
                .encode_for_schema(WORK_SPEC_SCHEMA_VERSION_V1)
                .expect("encode v1"),
            v1_encoded
        );
    }

    #[test]
    fn v2_sources_reject_cross_kind_parameters() {
        // MetricInterval 不允许带 FileGlob 的 multiline（旧 v1 里能构造，v2 拒绝）。
        let bad = r#"{"schema_version":"v2","units":[{"unit_id":"u","capability":"collect_metrics","sources":[{"kind":"MetricInterval","interval":"15s","multiline":"none"}]}]}"#;
        assert!(WorkSpecV2::parse(bad).is_err());
        // 自动目标类在 v2 不带 target（"只能 auto" 由类型保证）。
        let bad2 = r#"{"schema_version":"v2","units":[{"unit_id":"u","capability":"collect_flows","sources":[{"kind":"HostFlow","target":"auto"}]}]}"#;
        assert!(WorkSpecV2::parse(bad2).is_err());

        let mut with_multiline = source("MetricInterval", "15s", "indented");
        assert!(
            WorkSpec {
                units: vec![unit_with_source(with_multiline.clone())]
            }
            .to_v2()
            .is_err()
        );
        with_multiline.multiline = "none".to_string();
        assert!(
            WorkSpec {
                units: vec![unit_with_source(with_multiline)]
            }
            .to_v2()
            .is_ok()
        );

        // 自探目标只认空/auto：显式地址进不了 v2。
        assert!(
            WorkSpec {
                units: vec![unit_with_source(source(
                    "KafkaCluster",
                    "10.0.0.5:9092",
                    "none"
                ))]
            }
            .to_v2()
            .is_err()
        );
    }

    #[test]
    fn v2_sources_round_trip_every_kind() {
        let cases = [
            ("FileGlob", "/var/log/a.log"),
            ("Exporter", "dmesg:panic"),
            ("UnifiedLogPredicate", "com.apple.alf"),
            ("MetricInterval", "15s"),
            ("KafkaCluster", "auto"),
            ("MysqlInstance", "auto"),
            ("PostgresInstance", ""),
            ("DorisCluster", "auto"),
            ("KeyProcessMetrics", "unit:redis|exe:redis-server"),
            ("ContainerMetrics", "auto"),
            ("HostFlow", "auto"),
            ("InterfaceFlow", "platform"),
            ("InterfaceFlow", "iface:eth0"),
            ("WatchFlow", "rule:r1|cidr:10.0.0.0/8|port:22"),
        ];
        for (kind, target) in cases {
            let v1 = WorkSpec {
                units: vec![unit_with_source(source(kind, target, "none"))],
            };
            let v2 = v1.to_v2().unwrap_or_else(|err| panic!("{kind}: {err}"));
            assert_eq!(v2.units[0].sources.len(), 1);
            // 同时验证 JSON 往返（不仅内存形状）。
            let encoded = v2.encode().unwrap_or_else(|err| panic!("{kind}: {err}"));
            let decoded = WorkSpecV2::parse(&encoded).unwrap_or_else(|err| panic!("{kind}: {err}"));
            assert_eq!(decoded, v2, "{kind}: v2 JSON round-trip");
            let back = decoded.to_v1();
            assert_eq!(back.units[0].sources[0].kind, kind);
            // 自动目标类在 v2 里没有 target；降级回 v1 用 `auto` 表示。
            match kind {
                "KafkaCluster" | "MysqlInstance" | "PostgresInstance" | "DorisCluster"
                | "ContainerMetrics" | "HostFlow" => {
                    assert_eq!(back.units[0].sources[0].target, "auto", "{kind}")
                }
                _ => assert_eq!(back.units[0].sources[0].target, target, "{kind}"),
            }
        }

        // 自探目标类在 v2 JSON 里不允许出现 target（类型本身保证）。
        for kind in [
            "KafkaCluster",
            "MysqlInstance",
            "PostgresInstance",
            "DorisCluster",
            "ContainerMetrics",
            "HostFlow",
        ] {
            let raw = format!(
                r#"{{"schema_version":"v2","units":[{{"unit_id":"u","capability":"collect_metrics","sources":[{{"kind":"{kind}","target":"auto"}}]}}]}}"#
            );
            assert!(WorkSpecV2::parse(&raw).is_err(), "{kind} 不应携带 target");
            let v1 = WorkSpec {
                units: vec![unit_with_source(source(kind, "explicit-target", "none"))],
            };
            assert!(v1.to_v2().is_err(), "{kind} 显式 target 应被 to_v2 拒绍");
        }
        // Exporter 的 id/arg 在 v2 是拆开的。
        let v2 = WorkSpec {
            units: vec![unit_with_source(source("Exporter", "dmesg:panic", "none"))],
        }
        .to_v2()
        .expect("exporter");
        assert_eq!(
            v2.units[0].sources[0],
            WorkSpecSourceV2::Exporter {
                event_filter: None,
                id: "dmesg".to_string(),
                arg: Some("panic".to_string())
            }
        );
    }

    // ── 采集来源 kind ──

    #[test]
    fn collection_source_kinds_round_trip() {
        for kind in CollectionSourceKind::ALL {
            assert_eq!(CollectionSourceKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(CollectionSourceKind::parse("kafkacluster"), None);
        assert_eq!(CollectionSourceKind::parse("Nope"), None);
    }

    #[test]
    fn every_source_kind_maps_to_a_closed_content_kind_and_capability() {
        // 来源 kind → ContentKind 是契约闭集映射（D3）：新增 kind 必须同时落到一个形态，
        // 且该形态必须有可派生的能力名。
        for kind in CollectionSourceKind::ALL {
            let content_kind = kind.content_kind();
            assert!(content_kind::ALL.contains(&content_kind), "{kind:?}");
            let capability = content_kind::capability_of(content_kind)
                .unwrap_or_else(|| panic!("形态 {content_kind} 没有派生能力"));
            assert!(!capability.is_empty(), "{kind:?}");
            match content_kind {
                "Logs" => assert_eq!(capability, capability::COLLECT_LOGS),
                "Metrics" => assert_eq!(capability, capability::COLLECT_METRICS),
                "FlowRecords" => assert_eq!(capability, capability::COLLECT_FLOWS),
                other => panic!("未预期的形态 {other}"),
            }
        }
        assert_eq!(content_kind::capability_of("nope"), None);
    }

    #[test]
    fn only_self_discovered_domains_accept_the_auto_target() {
        for kind in [
            CollectionSourceKind::KafkaCluster,
            CollectionSourceKind::MysqlInstance,
            CollectionSourceKind::PostgresInstance,
            CollectionSourceKind::DorisCluster,
            // 容器指标同理：采哪些容器是本机发现的事实，平台指定不出来。
            CollectionSourceKind::ContainerMetrics,
            // 主机流记录同理：网卡是本地事实，平台指定不出来。
            CollectionSourceKind::HostFlow,
        ] {
            assert!(kind.auto_target_only(), "{kind:?}");
            assert!(kind.accepts_target("auto"), "{kind:?}");
            assert!(kind.accepts_target(" AUTO "), "{kind:?}");
            // 空 target 兼容旧网关（早期单元不写 target）。
            assert!(kind.accepts_target(""), "{kind:?}");
            // 显式地址一律不支持：那是 SSRF 面。
            assert!(!kind.accepts_target("10.0.0.5:5432"), "{kind:?}");
            assert!(!kind.accepts_target("db.intra:9092"), "{kind:?}");
        }

        for kind in [
            CollectionSourceKind::FileGlob,
            CollectionSourceKind::Exporter,
            CollectionSourceKind::UnifiedLogPredicate,
            CollectionSourceKind::MetricInterval,
        ] {
            assert!(!kind.auto_target_only(), "{kind:?}");
            assert!(kind.accepts_target("/var/log/syslog"), "{kind:?}");
            assert!(kind.accepts_target("15s"), "{kind:?}");
        }
    }

    // ── 来源 → 采集域 ──

    /// 域归属只能由**来源**声明：以前的 `面名 → 域` 表把策展概念漏进了运行时，
    /// 结果是「主机指标面」里藏着一个容器域，零目标就被报成「待就绪」。
    #[test]
    fn metric_domains_are_declared_by_the_source_kind() {
        for (kind, domain) in [
            (CollectionSourceKind::KeyProcessMetrics, "process_metrics"),
            (CollectionSourceKind::ContainerMetrics, "container_metrics"),
            (CollectionSourceKind::KafkaCluster, "kafka_broker_metrics"),
            (CollectionSourceKind::MysqlInstance, "mysql_metrics"),
            (CollectionSourceKind::PostgresInstance, "pg_metrics"),
            (CollectionSourceKind::DorisCluster, "doris_metrics"),
        ] {
            assert_eq!(kind.metric_domain(), Some(domain), "{kind:?}");
        }

        // 非指标来源（包括周期载体 `MetricInterval`）不声明域：
        // 它在每个指标单元里都出现，拿它推域会把同一个面推出好几个域。
        for kind in [
            CollectionSourceKind::FileGlob,
            CollectionSourceKind::Exporter,
            CollectionSourceKind::UnifiedLogPredicate,
            CollectionSourceKind::MetricInterval,
            CollectionSourceKind::HostFlow,
        ] {
            assert_eq!(kind.metric_domain(), None, "{kind:?}");
        }
    }

    /// 一个来源只能声明一个域，且不同来源不得撞域：采集记账按域名查结果，
    /// 撞了就是两个来源抢同一份结论。
    #[test]
    fn metric_domains_are_unique_across_kinds() {
        let domains: Vec<&str> = CollectionSourceKind::ALL
            .into_iter()
            .filter_map(|kind| kind.metric_domain())
            .collect();
        let mut unique = domains.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), domains.len(), "域重复：{domains:?}");
    }

    // ── 网卡全流量（`InterfaceFlow`）──

    #[test]
    fn interface_flow_target_parses_a_netdev_name() {
        assert_eq!(parse_interface_flow_target("iface:wt0"), Ok("wt0"));
        // 段两端空白忽略（与 `KeyProcessMetrics` 同口径）。
        assert_eq!(parse_interface_flow_target("  iface:eth0\t"), Ok("eth0"));
        // vlan 子接口、bond、带 `@` 的显示名都是真实存在的形态。
        assert_eq!(
            parse_interface_flow_target("iface:eth0.100"),
            Ok("eth0.100")
        );
        assert_eq!(parse_interface_flow_target("iface:bond0"), Ok("bond0"));
        assert_eq!(
            parse_interface_flow_target("iface:eth0@if7"),
            Ok("eth0@if7")
        );
        // 恰好 15 字节是上限。
        assert_eq!(
            parse_interface_flow_target("iface:abcdefghijklmno"),
            Ok("abcdefghijklmno")
        );
    }

    #[test]
    fn interface_flow_target_rejects_what_we_cannot_honour() {
        for (target, expected) in [
            ("", InterfaceFlowTargetError::Empty),
            ("   ", InterfaceFlowTargetError::Empty),
            // 没前缀：接口名单独出现不算（以后加语法时不会误吃）。
            ("wt0", InterfaceFlowTargetError::MissingPrefix),
            ("eth:0", InterfaceFlowTargetError::MissingPrefix),
            ("IFACE:wt0", InterfaceFlowTargetError::MissingPrefix),
            ("iface:", InterfaceFlowTargetError::EmptyValue),
            // `auto` 不是网卡名：它属于 `HostFlow` 那个面。
            ("iface:auto", InterfaceFlowTargetError::AutoIsNotAName),
            ("iface:AUTO", InterfaceFlowTargetError::AutoIsNotAName),
            (
                "iface:wt 0",
                InterfaceFlowTargetError::ValueContainsWhitespace,
            ),
            // 16 字节超 IFNAMSIZ。
            ("iface:abcdefghijklmnop", InterfaceFlowTargetError::TooLong),
            // 路径拐弯 / 其它非法字符。
            ("iface:eth0/../x", InterfaceFlowTargetError::InvalidChar),
            ("iface:eth0;rm", InterfaceFlowTargetError::InvalidChar),
        ] {
            assert_eq!(
                parse_interface_flow_target(target),
                Err(expected),
                "{target:?}"
            );
        }
    }

    /// `platform` 是目录里的**声明**（网卡名由平台按主机落实），不是网卡名。
    ///
    /// 两边看的不是同一件事：
    /// - 网关（目录装载 / 派发）：「可派发」—— [`is_dispatchable_source`]；
    /// - agentd：「可执行」—— 解不出网卡名，收到它就说明网关漏了替换那一步。
    #[test]
    fn interface_flow_platform_target_is_a_declaration_not_a_name() {
        assert!(is_platform_interface_flow_target("platform"));
        assert!(is_platform_interface_flow_target("  Platform "));
        assert!(!is_platform_interface_flow_target("iface:platform"));
        assert!(!is_platform_interface_flow_target("platforms"));

        // 网关可派发（它会在派活前替换成 `iface:<name>`）…
        assert!(is_dispatchable_source("InterfaceFlow", "platform"));
        // …但 agentd 不可执行（目录装载期就不会把这一条当成“能采”）。
        assert!(!is_executable_source("InterfaceFlow", "platform"));
        assert!(!CollectionSourceKind::InterfaceFlow.accepts_target("platform"));
        assert_eq!(
            parse_interface_flow_target("platform"),
            Err(InterfaceFlowTargetError::MissingPrefix)
        );
    }

    /// `InterfaceFlow` **不是** auto 型：空 target 也不行（与 `HostFlow` 刚好相反）。
    ///
    /// 这条是「两个流采集面不互相兼容 target」的唯一判据：
    /// 把 `iface:wt0` 写给 `HostFlow`、或把 `auto` 写给 `InterfaceFlow`，都必须在契约层就拒掉。
    #[test]
    fn interface_flow_is_not_an_auto_target_kind() {
        let kind = CollectionSourceKind::InterfaceFlow;
        assert!(!kind.auto_target_only());
        assert!(kind.accepts_target("iface:wt0"));
        assert!(!kind.accepts_target("auto"));
        assert!(!kind.accepts_target(" AUTO "));
        assert!(!kind.accepts_target(""));
        // 反向：`HostFlow` 不吃 `iface:<name>`。
        let host = CollectionSourceKind::HostFlow;
        assert!(!host.accepts_target("iface:wt0"));
        assert!(host.accepts_target("auto"));
    }

    /// 它不声明指标域：记录是事件，指标（`host.net.interface_*`）走另一条链。
    #[test]
    fn interface_flow_declares_no_metric_domain() {
        assert_eq!(CollectionSourceKind::InterfaceFlow.metric_domain(), None);
    }

    /// 内网关注不是 `auto` 型：`target` 必须是一条可解析规则，不能拿 `auto` 蒙混。
    #[test]
    fn internal_flow_requires_a_parsable_rule_target() {
        let kind = CollectionSourceKind::WatchFlow;
        assert!(!kind.auto_target_only());
        assert_eq!(kind.metric_domain(), None);
        assert!(kind.accepts_target("rule:r|cidr:10.0.0.0/8"));
        assert!(kind.accepts_target("rule:r|cidr:10.0.0.0/8|port:22|iface:eth0"));
        assert!(!kind.accepts_target("auto"));
        assert!(!kind.accepts_target(" AUTO "));
        assert!(!kind.accepts_target(""));
        assert!(!kind.accepts_target("cidr:10.0.0.0/8"));
        // 可派发与可执行同一个判定（没有 `platform` 占位形态）。
        assert!(is_dispatchable_source(
            "WatchFlow",
            "rule:r|cidr:10.0.0.0/8"
        ));
        assert!(!is_dispatchable_source("WatchFlow", "platform"));
        // 别的采集面不会接受规则语法。
        assert!(!CollectionSourceKind::HostFlow.accepts_target("rule:r|cidr:10.0.0.0/8"));
        assert!(!CollectionSourceKind::InterfaceFlow.accepts_target("rule:r|cidr:10.0.0.0/8"));
    }

    #[test]
    fn internal_flow_error_messages_say_what_to_fix() {
        let errors = [
            crate::watch_flow_rule::WatchFlowTargetError::Empty,
            crate::watch_flow_rule::WatchFlowTargetError::EmptyItem,
            crate::watch_flow_rule::WatchFlowTargetError::MalformedItem,
            crate::watch_flow_rule::WatchFlowTargetError::UnknownItem,
            crate::watch_flow_rule::WatchFlowTargetError::MissingRule,
            crate::watch_flow_rule::WatchFlowTargetError::DuplicateRule,
            crate::watch_flow_rule::WatchFlowTargetError::DuplicateIface,
            crate::watch_flow_rule::WatchFlowTargetError::InvalidRuleId,
            crate::watch_flow_rule::WatchFlowTargetError::InvalidCidr,
            crate::watch_flow_rule::WatchFlowTargetError::CidrHostBitsSet,
            crate::watch_flow_rule::WatchFlowTargetError::DuplicateCidr,
            crate::watch_flow_rule::WatchFlowTargetError::TooManyCidrs,
            crate::watch_flow_rule::WatchFlowTargetError::MissingCidr,
            crate::watch_flow_rule::WatchFlowTargetError::InvalidPort,
            crate::watch_flow_rule::WatchFlowTargetError::DuplicatePort,
            crate::watch_flow_rule::WatchFlowTargetError::TooManyPorts,
            crate::watch_flow_rule::WatchFlowTargetError::InvalidIfname,
            crate::watch_flow_rule::WatchFlowTargetError::ContainsWhitespace,
        ];
        for err in errors {
            let text = err.as_message();
            assert!(!text.is_empty(), "{err:?}");
            assert!(!text.ends_with('.'), "文案不带句号：{text}");
        }
    }

    #[test]
    fn interface_flow_error_messages_say_what_to_fix() {
        for err in [
            InterfaceFlowTargetError::Empty,
            InterfaceFlowTargetError::MissingPrefix,
            InterfaceFlowTargetError::EmptyValue,
            InterfaceFlowTargetError::TooLong,
            InterfaceFlowTargetError::InvalidChar,
            InterfaceFlowTargetError::AutoIsNotAName,
            InterfaceFlowTargetError::ValueContainsWhitespace,
        ] {
            let text = err.as_message();
            assert!(!text.is_empty(), "{err:?}");
            assert!(!text.ends_with('.'), "文案不带句号（网关统一拼接）：{text}");
        }
        // `iface:auto` 的文案必须指路到另一个面，否则现场只会认为“写错了名字”。
        assert!(
            InterfaceFlowTargetError::AutoIsNotAName
                .as_message()
                .contains("HostFlow:auto")
        );
    }

    // ── 关键进程指标的签名列表 ──

    #[test]
    fn key_process_target_parses_the_four_prefixes() {
        let parsed = parse_key_process_target("unit:kafka|port:9092|exe:kafka").expect("parse");
        assert_eq!(
            parsed,
            vec![
                KeyProcessSignature {
                    prefix: KeyProcessSignaturePrefix::Unit,
                    value: "kafka",
                },
                KeyProcessSignature {
                    prefix: KeyProcessSignaturePrefix::Port,
                    value: "9092",
                },
                KeyProcessSignature {
                    prefix: KeyProcessSignaturePrefix::Exe,
                    value: "kafka",
                },
            ]
        );
    }

    /// `|` 与段两端的空白是人会写的，容忍；但**值的内部**不允许空白（见下一个用例）。
    #[test]
    fn key_process_target_tolerates_padding_around_the_pipe() {
        let parsed = parse_key_process_target("  unit:kafka | exe:kafka  ").expect("parse");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].value, "kafka");
        assert_eq!(parsed[1].value, "kafka");
    }

    /// `cmdline` 的值里可以有冒号：**第一个**冒号才是分隔符。
    #[test]
    fn key_process_target_keeps_colons_inside_the_value() {
        let parsed = parse_key_process_target("cmdline:app:v2.jar").expect("parse");
        assert_eq!(parsed[0].prefix, KeyProcessSignaturePrefix::Cmdline);
        assert_eq!(parsed[0].value, "app:v2.jar");
    }

    /// 能构造出来的非法状态必须都被拒 —— 否则就是一份“配错也静默不报”的授权。
    #[test]
    fn key_process_target_rejects_what_we_cannot_honour() {
        for (target, expected) in [
            ("", KeyProcessTargetError::Empty),
            ("   ", KeyProcessTargetError::Empty),
            ("kafka", KeyProcessTargetError::MissingPrefix),
            ("bogus:kafka", KeyProcessTargetError::UnknownPrefix),
            // 前缀大小写敏感：`Unit:` 也是未知。
            ("Unit:kafka", KeyProcessTargetError::UnknownPrefix),
            ("unit:", KeyProcessTargetError::EmptyValue),
            (
                "unit:kafka||exe:kafka",
                KeyProcessTargetError::EmptySignature,
            ),
            ("unit:kafka|", KeyProcessTargetError::EmptySignature),
            // cmdline 只匹配单个 token，写成两个词就是不合法。
            (
                "cmdline:java -jar",
                KeyProcessTargetError::ValueContainsWhitespace,
            ),
            // 冒号后一个空格也算“值里有空白”：不猜作者到底想写什么。
            (
                "unit: kafka",
                KeyProcessTargetError::ValueContainsWhitespace,
            ),
            // exe 按 basename 匹配，写全路径等于“看上去能中、实际永不中”。
            ("exe:/usr/bin/nginx", KeyProcessTargetError::ExeValueIsAPath),
            ("port:abc", KeyProcessTargetError::InvalidPort),
            // `u16::from_str` 会接受前导 `+` / 前导零，但那不是“十进制数字序列”。
            ("port:+9092", KeyProcessTargetError::InvalidPort),
            ("port:0", KeyProcessTargetError::InvalidPort),
            // 上限之外：65535 是合法上界，65536 就不够了。
            ("port:65536", KeyProcessTargetError::InvalidPort),
            ("port:70000", KeyProcessTargetError::InvalidPort),
            // 空前缀是“缺前缀”，不是“未知前缀”：报错要能告诉人该补什么。
            (":kafka", KeyProcessTargetError::MissingPrefix),
            // 整条只有分隔符 / 段之间夹着空白。
            ("|", KeyProcessTargetError::EmptySignature),
            (
                "unit:kafka | | exe:kafka",
                KeyProcessTargetError::EmptySignature,
            ),
        ] {
            assert_eq!(
                parse_key_process_target(target).unwrap_err(),
                expected,
                "target={target:?}"
            );
        }
    }

    /// 展示用常量与枚举不能漂：手抄两份清单是本仓点过名的旧病。
    #[test]
    fn key_process_prefix_list_matches_the_enum() {
        let from_enum: Vec<&str> = KeyProcessSignaturePrefix::ALL
            .into_iter()
            .map(KeyProcessSignaturePrefix::as_str)
            .collect();
        assert_eq!(from_enum, KEY_PROCESS_SIGNATURE_PREFIXES.to_vec());
        for prefix in KeyProcessSignaturePrefix::ALL {
            assert_eq!(
                KeyProcessSignaturePrefix::parse(prefix.as_str()),
                Some(prefix)
            );
        }
        // 前缀严格大小写：不做折叠。
        assert_eq!(KeyProcessSignaturePrefix::parse("Unit"), None);
    }

    /// 单条签名（不带 `|`）是最常见的写法，不能依赖“分段”那个循环顺带覆盖。
    #[test]
    fn key_process_target_accepts_a_single_signature() {
        let parsed = parse_key_process_target("exe:nginx").expect("parse");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].prefix, KeyProcessSignaturePrefix::Exe);
        assert_eq!(parsed[0].value, "nginx");
    }

    /// 端口边界：1 与 65535 合法，两端之外都不行。
    #[test]
    fn key_process_target_port_boundaries_are_inclusive() {
        for target in ["port:1", "port:65535"] {
            let parsed = parse_key_process_target(target).unwrap_or_else(|err| {
                panic!("{target} should parse, got {err}");
            });
            assert_eq!(parsed[0].prefix, KeyProcessSignaturePrefix::Port);
        }
    }

    /// 顺序保真（诊断与错误文案都按书写顺序念）；
    /// 且 `cmdline` **不**受 `exe` 那条“不许写路径”的限制。
    #[test]
    fn key_process_target_preserves_order_and_allows_paths_in_cmdline() {
        let parsed = parse_key_process_target("port:9092|cmdline:/opt/app/run.sh|unit:kafka")
            .expect("parse");
        let prefixes: Vec<KeyProcessSignaturePrefix> =
            parsed.iter().map(|item| item.prefix).collect();
        assert_eq!(
            prefixes,
            vec![
                KeyProcessSignaturePrefix::Port,
                KeyProcessSignaturePrefix::Cmdline,
                KeyProcessSignaturePrefix::Unit,
            ]
        );
        assert_eq!(parsed[1].value, "/opt/app/run.sh");
    }

    /// 错误文案会进网关报错 / 管理面，不能是空的，也不能丢掉“该改什么”。
    #[test]
    fn key_process_target_error_messages_say_what_to_fix() {
        let all = [
            KeyProcessTargetError::Empty,
            KeyProcessTargetError::EmptySignature,
            KeyProcessTargetError::MissingPrefix,
            KeyProcessTargetError::UnknownPrefix,
            KeyProcessTargetError::EmptyValue,
            KeyProcessTargetError::ValueContainsWhitespace,
            KeyProcessTargetError::ExeValueIsAPath,
            KeyProcessTargetError::InvalidPort,
        ];
        for error in all {
            assert!(!error.to_string().is_empty(), "{error:?} 的文案不能为空");
        }
        assert!(
            KeyProcessTargetError::UnknownPrefix
                .to_string()
                .contains("unit")
        );
        assert!(
            KeyProcessTargetError::ExeValueIsAPath
                .to_string()
                .contains("basename")
        );
        assert!(
            KeyProcessTargetError::ValueContainsWhitespace
                .to_string()
                .contains("单")
        );
    }

    /// `KeyProcessMetrics` 不是 `auto` 型：它有限制，但词不是 `auto`。
    /// 这条钉住“以为它属于自探域”的误改。
    #[test]
    fn key_process_metrics_is_not_an_auto_target_kind() {
        let kind = CollectionSourceKind::KeyProcessMetrics;
        assert!(!kind.auto_target_only());
        assert!(!kind.accepts_target("auto"));
        assert!(!kind.accepts_target("AUTO"));
    }

    #[test]
    fn key_process_metrics_only_accepts_a_parsable_signature_list() {
        let kind = CollectionSourceKind::KeyProcessMetrics;
        assert!(kind.accepts_target("unit:kafka"));
        assert!(kind.accepts_target("port:9092|exe:kafka"));
        // `auto` 是自探域的词：它只说“自己找”，没说采什么进程。
        assert!(!kind.accepts_target("auto"));
        assert!(!kind.accepts_target("kafka"));
        assert!(!kind.accepts_target(""));
    }

    #[test]
    fn a_work_unit_can_be_checked_without_matching_strings_by_hand() {
        let unit = WorkSpecUnit {
            unit_id: "pg-local".to_string(),
            capability: capability::COLLECT_METRICS.to_string(),
            rule_ref: "agent_uplink".to_string(),
            requires_privilege: "none".to_string(),
            sources: vec![WorkSpecSource {
                file_metrics: None,
                event_filter: None,
                kind: CollectionSourceKind::PostgresInstance.as_str().to_string(),
                target: AUTO_TARGET.to_string(),
                multiline: "none".to_string(),
                exclude_globs: Vec::new(),
                suffixes: Vec::new(),
                filters: ContainerFilters::default(),
                drop_if_contains: Vec::new(),
            }],
            sensitivity: None,
        };

        let source = &unit.sources[0];
        assert_eq!(
            CollectionSourceKind::from_source(source),
            Some(CollectionSourceKind::PostgresInstance)
        );
        assert!(
            CollectionSourceKind::from_source(source)
                .expect("kind")
                .accepts_target(&source.target)
        );
    }

    fn standing_work(work_id: &str) -> StandingWork {
        StandingWork {
            work_id: work_id.to_string(),
            agent_id: "a".to_string(),
            family: "HostMetrics".to_string(),
            spec: "{}".to_string(),
            catalog_version: 1,
            plan_version: 1,
            effective_from: "2026-01-01T00:00:00Z".to_string(),
            status: "active".to_string(),
            grant_origin: grant_origin::AUTO_BASELINE.to_string(),
            spec_origin: spec_origin::HOST_CONFIG.to_string(),
            updated_by: "auto:baseline".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn standing_work_origin_fields_are_storage_visible_and_wire_projection_omits_them() {
        let work = standing_work("w");
        // 存储/导出保留内部来源字段（不再因 skip_serializing 静默丢失）。
        let json = serde_json::to_string(&work).expect("serialize");
        assert!(
            json.contains("\"grant_origin\":\"auto_baseline\""),
            "{json}"
        );
        assert!(json.contains("\"spec_origin\":\"host_config\""), "{json}");

        // 下发给 agentd 的投影仍裁掉这两个字段（旧 agentd deny_unknown_fields）。
        #[derive(Serialize)]
        struct GrantLike {
            #[serde(serialize_with = "serialize_standing_works_wire")]
            standing: Vec<StandingWork>,
        }
        let wire = serde_json::to_value(GrantLike {
            standing: vec![work.clone()],
        })
        .expect("serialize wire");
        let entry = &wire["standing"][0];
        assert!(entry.get("grant_origin").is_none(), "{entry}");
        assert!(entry.get("spec_origin").is_none(), "{entry}");
        assert_eq!(entry["work_id"], "w");
        assert!(entry.get("proposal_id").is_none(), "{entry}");
        assert!(work.validate_origins().is_ok());
        let mut bad = work.clone();
        bad.grant_origin = "nope".to_string();
        assert!(bad.validate_origins().is_err());
        let mut bad = work.clone();
        bad.spec_origin = "nope".to_string();
        assert!(bad.validate_origins().is_err());
        let mut legacy = work.clone();
        legacy.grant_origin.clear();
        legacy.spec_origin.clear();
        assert!(legacy.validate_origins().is_ok());

        let old = r#"{"work_id":"w","agent_id":"a","family":"HostMetrics","spec":"{}","catalog_version":1,"plan_version":1,"effective_from":"t","status":"active","updated_by":"admin","updated_at":"t"}"#;
        let decoded: StandingWork = serde_json::from_str(old).expect("old payload");
        assert!(decoded.grant_origin.is_empty());
        assert!(decoded.spec_origin.is_empty());
        assert_eq!(
            grant_origin::from_actor("auto:baseline"),
            grant_origin::AUTO_BASELINE
        );
        assert_eq!(
            grant_origin::from_actor("key-service"),
            grant_origin::KEY_SERVICE
        );
        assert_eq!(grant_origin::from_actor("template"), grant_origin::TEMPLATE);
        assert_eq!(grant_origin::from_actor("admin"), grant_origin::ADMIN);
        assert_eq!(grant_origin::from_actor("unknown"), grant_origin::ADMIN);
        assert!(grant_origin::is_valid("template"));
        assert!(grant_origin::is_valid(" admin "));
        assert!(!grant_origin::is_valid(""));
        assert!(!grant_origin::is_valid("host_config"));
        assert!(spec_origin::is_valid("host_config"));
        assert!(spec_origin::is_valid(" manual "));
        assert!(!spec_origin::is_valid("auto_baseline"));
    }

    #[test]
    fn grant_origin_priority_is_total_and_never_downgrades_the_original_source() {
        assert_eq!(grant_origin::priority("admin"), 3);
        assert_eq!(grant_origin::priority("template"), 3);
        assert_eq!(grant_origin::priority(" key_service "), 2);
        assert_eq!(grant_origin::priority("auto_baseline"), 1);
        assert_eq!(grant_origin::priority("unknown"), 0);
        assert!(
            grant_origin::priority(grant_origin::ADMIN)
                > grant_origin::priority(grant_origin::KEY_SERVICE)
        );
        assert!(
            grant_origin::priority(grant_origin::KEY_SERVICE)
                > grant_origin::priority(grant_origin::AUTO_BASELINE)
        );
    }

    #[test]
    fn selection_basis_round_trips_targets_and_old_payloads_stay_readable() {
        let basis = SelectionBasis {
            mode: "template".to_string(),
            catalog_version: 39,
            catalog_origin: "Gateway".to_string(),
            template_id: Some("linux-daily".to_string()),
            template_version: Some(18),
            facts_used: vec![SelectionFact {
                source: "resource".to_string(),
                key: "container".to_string(),
                value: "postgres".to_string(),
            }],
            selected_units: vec!["linux-container-stdout".to_string()],
            selected_unit_origins: vec![SelectionUnitOrigin {
                unit_id: "linux-container-stdout".to_string(),
                origin: "curated".to_string(),
            }],
            excluded_units: vec![SelectionExclusion {
                unit_id: "linux-watch-flow".to_string(),
                reason_code: "match_unsatisfied".to_string(),
                condition: Some("installed:nginx".to_string()),
            }],
            selected_targets: vec!["postgres".to_string()],
            excluded_targets: vec![SelectionTargetExclusion {
                target: "debug".to_string(),
                reason_code: "match_unsatisfied".to_string(),
                condition: Some("filters:name_not_in".to_string()),
            }],
            required_privileges: vec!["root".to_string()],
            decided_by: "admin".to_string(),
            decided_at: "2026-12-19T00:00:00Z".to_string(),
        };
        let json = serde_json::to_string(&basis).expect("serialize");
        assert!(
            json.contains("\"selected_targets\":[\"postgres\"]"),
            "{json}"
        );
        assert!(
            json.contains("\"selected_unit_origins\":[{\"unit_id\":\"linux-container-stdout\",\"origin\":\"curated\"}]"),
            "{json}"
        );
        assert!(json.contains("\"excluded_targets\""), "{json}");
        let decoded: SelectionBasis = serde_json::from_str(&json).expect("decode");
        assert_eq!(decoded, basis);

        // 旧网关快照没有目标级字段：可读，且空列表不序列化（字节兼容）。
        let old =
            r#"{"mode":"template","catalog_version":1,"decided_at":"t","decided_by":"admin"}"#;
        let decoded: SelectionBasis = serde_json::from_str(old).expect("old basis");
        assert!(decoded.selected_targets.is_empty());
        assert!(decoded.excluded_targets.is_empty());
        assert!(decoded.selected_unit_origins.is_empty());
        let empty_json = serde_json::to_string(&decoded).expect("serialize old");
        assert!(!empty_json.contains("selected_targets"), "{empty_json}");
        assert!(!empty_json.contains("excluded_targets"), "{empty_json}");
        assert!(
            !empty_json.contains("selected_unit_origins"),
            "{empty_json}"
        );

        // 字段漂移必须响。
        let drifted = r#"{"mode":"template","catalog_version":1,"decided_at":"t","decided_by":"admin","targets":[]}"#;
        assert!(serde_json::from_str::<SelectionBasis>(drifted).is_err());
    }

    #[test]
    fn v2_file_glob_round_trips_all_parameters() {
        let v1 = WorkSpec {
            units: vec![unit_with_source(WorkSpecSource {
                file_metrics: None,
                event_filter: None,
                kind: "FileGlob".to_string(),
                target: "/var/log/containers/*.log".to_string(),
                multiline: "indented".to_string(),
                exclude_globs: vec!["/var/log/containers/debug-*.log".to_string()],
                suffixes: vec![".log".to_string()],
                filters: ContainerFilters {
                    namespace_in: vec!["prod".to_string()],
                    pod_not_in: vec!["debug-pod".to_string()],
                    name_in: vec!["postgres".to_string()],
                    name_not_in: vec!["fluent-bit".to_string()],
                },
                drop_if_contains: vec!["healthcheck".to_string()],
            })],
        };
        let v2 = v1.to_v2().expect("to v2");
        let encoded = v2.encode().expect("encode");
        let decoded = WorkSpecV2::parse(&encoded).expect("parse");
        assert_eq!(decoded, v2);
        assert_eq!(decoded.to_v1(), v1);
    }

    #[test]
    fn v2_rejects_file_glob_only_options_on_other_kinds() {
        let mut source = source("Exporter", "dmesg:panic", "none");
        for mutate in [
            |source: &mut WorkSpecSource| source.multiline = "indented".to_string(),
            |source: &mut WorkSpecSource| source.exclude_globs = vec!["x".to_string()],
            |source: &mut WorkSpecSource| source.suffixes = vec![".log".to_string()],
            |source: &mut WorkSpecSource| source.filters.namespace_in = vec!["prod".to_string()],
            |source: &mut WorkSpecSource| source.drop_if_contains = vec!["noise".to_string()],
        ] {
            let mut candidate = source.clone();
            mutate(&mut candidate);
            assert!(
                WorkSpec {
                    units: vec![unit_with_source(candidate)]
                }
                .to_v2()
                .is_err(),
                "FileGlob 专属参数不能挂到 {source:?}"
            );
        }
        source.multiline = "none".to_string();
        assert!(
            WorkSpec {
                units: vec![unit_with_source(source)]
            }
            .to_v2()
            .is_ok()
        );
    }

    #[test]
    fn work_spec_schema_versions_reject_unknown_and_parse_any_stays_strict() {
        let v1 = spec();
        assert_eq!(
            WORK_SPEC_SCHEMA_VERSIONS,
            &[
                WORK_SPEC_SCHEMA_VERSION_V1,
                WORK_SPEC_SCHEMA_VERSION_V2,
                WORK_SPEC_SCHEMA_VERSION_V3
            ]
        );
        // 没有 sensitivity 的 spec 不能直接升级到 v3。
        assert!(v1.encode_for_schema("v3").is_err());
        assert!(v1.encode_for_schema("v4").is_err());
        assert!(v1.encode_for_schema("V2").is_err());
        assert!(WorkSpec::parse_any(r#"{"schema_version":"v4","units":[]}"#).is_err());
        assert!(WorkSpec::parse_any(r#"{"schema_version":"v3","units":[]}"#).is_ok());
        assert!(WorkSpec::parse_any(r#"{"schema_version":"v2","units":[],"extra":1}"#).is_err());
        assert!(WorkSpec::parse_any(r#"{"units":[],"extra":1}"#).is_err());
        // v2 必须显式给 schema_version=v2。
        assert!(WorkSpecV2::parse(r#"{"units":[]}"#).is_err());
    }

    #[test]
    fn unit_sensitivity_from_dims_and_conservative_match_the_3x3_grid() {
        let conservative = UnitSensitivity::conservative();
        assert_eq!(conservative.impact_scope, "organization");
        assert_eq!(conservative.exploitability, "high_cost");
        assert_eq!(conservative.policy_tier, "restricted");
        assert!(conservative.redaction_groups.is_empty());
        assert!(conservative.validate().is_ok());

        let derived = UnitSensitivity::from_dims("shared", "unusable", vec!["none".to_string()]);
        assert_eq!(derived.impact_scope, "shared");
        assert_eq!(derived.exploitability, "unusable");
        assert_eq!(derived.policy_tier, "open");
        assert_eq!(derived.redaction_groups, vec!["none".to_string()]);
        assert!(derived.validate().is_ok());

        // 未知/缺失两维归到保守默认，不静默放宽。
        let fallback = UnitSensitivity::from_dims("bogus", "", Vec::new());
        assert_eq!(fallback.impact_scope, "organization");
        assert_eq!(fallback.exploitability, "high_cost");
        assert_eq!(fallback.policy_tier, "restricted");
        assert!(fallback.validate().is_ok());
    }

    #[test]
    fn v3_carries_sensitivity_metadata_and_stays_v1_v2_compatible() {
        let sensitivity = UnitSensitivity {
            impact_scope: crate::sensitivity::impact_scope::SHARED.to_string(),
            exploitability: crate::sensitivity::exploitability::HIGH_COST.to_string(),
            policy_tier: crate::sensitivity::policy_tier::INTERNAL.to_string(),
            redaction_groups: vec!["secrets_basic".to_string()],
        };
        let mut v1 = spec();
        for unit in &mut v1.units {
            unit.sensitivity = Some(sensitivity.clone());
        }
        let encoded_v3 = v1
            .encode_for_schema(WORK_SPEC_SCHEMA_VERSION_V3)
            .expect("v3 encode");
        assert!(encoded_v3.contains("\"sensitivity\""));
        assert!(encoded_v3.contains("\"policy_tier\":\"internal\""));
        let decoded = WorkSpec::parse_any(&encoded_v3).expect("v3 parse");
        assert_eq!(decoded, v1);
        // v1 编码不得泄露新字段；v2 仍按强类型来源编码且不带 sensitivity。
        let encoded_v1 = v1
            .encode_for_schema(WORK_SPEC_SCHEMA_VERSION_V1)
            .expect("v1 encode");
        assert!(!encoded_v1.contains("sensitivity"));
        let encoded_v2 = v1
            .encode_for_schema(WORK_SPEC_SCHEMA_VERSION_V2)
            .expect("v2 encode");
        assert!(!encoded_v2.contains("sensitivity"));
        // 更宽的 policy_tier 非法；更严允许（租户覆盖只能收紧）。
        let mut too_loose = sensitivity.clone();
        too_loose.policy_tier = crate::sensitivity::policy_tier::OPEN.to_string();
        assert!(too_loose.validate().is_err());
        let mut tightened = sensitivity.clone();
        tightened.policy_tier = crate::sensitivity::policy_tier::STRICT.to_string();
        assert!(tightened.validate().is_ok());
    }

    #[test]
    fn v2_kind_names_and_content_kinds_agree_with_collection_source_kind() {
        let v2_variants = [
            WorkSpecSourceV2::FileGlob {
                target: "/var/log/a.log".to_string(),
                multiline: "none".to_string(),
                exclude_globs: Vec::new(),
                suffixes: Vec::new(),
                filters: ContainerFilters::default(),
                drop_if_contains: Vec::new(),
            },
            WorkSpecSourceV2::Exporter {
                event_filter: None,
                id: "dmesg".to_string(),
                arg: None,
            },
            WorkSpecSourceV2::UnifiedLogPredicate {
                predicate: "x".to_string(),
            },
            WorkSpecSourceV2::MetricInterval {
                interval: "15s".to_string(),
            },
            WorkSpecSourceV2::KafkaCluster {},
            WorkSpecSourceV2::MysqlInstance {},
            WorkSpecSourceV2::PostgresInstance {},
            WorkSpecSourceV2::DorisCluster {},
            WorkSpecSourceV2::KeyProcessMetrics {
                target: "unit:redis".to_string(),
            },
            WorkSpecSourceV2::ContainerMetrics {},
            WorkSpecSourceV2::HostFlow {},
            WorkSpecSourceV2::InterfaceFlow {
                target: "platform".to_string(),
            },
            WorkSpecSourceV2::WatchFlow {
                target: "rule:r1|cidr:10.0.0.0/8|port:22".to_string(),
            },
            WorkSpecSourceV2::SysmonFlow {
                target: "Microsoft-Windows-Sysmon/Operational".to_string(),
            },
            WorkSpecSourceV2::FileMetrics {
                path: "/var/lib/wparse/monitor.jsonl".to_string(),
                interval: "15s".to_string(),
                format: "jsonl".to_string(),
                name_field: "__name__".to_string(),
                value_field: "values".to_string(),
                timestamp_field: Some("ts".to_string()),
                label_fields: vec!["sink_group".to_string()],
                startup_position: "tail".to_string(),
            },
        ];
        assert_eq!(v2_variants.len(), CollectionSourceKind::ALL.len());
        for variant in v2_variants {
            let kind = CollectionSourceKind::parse(variant.kind_name())
                .unwrap_or_else(|| panic!("unknown kind {}", variant.kind_name()));
            assert_eq!(kind.as_str(), variant.kind_name());
            assert_eq!(kind.content_kind(), variant.content_kind());
        }
    }

    #[test]
    fn orthogonal_closed_sets_match_the_documented_values() {
        assert_eq!(content_kind::ALL, &["Logs", "Metrics", "FlowRecords"]);
        assert_eq!(
            collection_scope::ALL,
            &["host", "container", "service_instance"]
        );
        assert_eq!(unit_origin::ALL, &["curated", "host_config"]);
        assert_eq!(capability::COLLECT_FLOWS, "collect_flows");
        assert_eq!(
            content_kind::capability_of(content_kind::LOGS),
            Some(capability::COLLECT_LOGS)
        );
        assert_eq!(
            content_kind::capability_of(content_kind::METRICS),
            Some(capability::COLLECT_METRICS)
        );
        assert_eq!(
            content_kind::capability_of(content_kind::FLOW_RECORDS),
            Some(capability::COLLECT_FLOWS)
        );
        assert_eq!(content_kind::capability_of("logs"), None);
        // work::impact_scope / exploitability 是 sensitivity 的兼容重导出（单一真源）。
        assert_eq!(impact_scope::ALL, crate::sensitivity::impact_scope::ALL);
        assert_eq!(exploitability::ALL, crate::sensitivity::exploitability::ALL);
    }

    #[test]
    fn closed_set_validators_reject_unknown_values() {
        assert!(content_kind::is_valid("Logs"));
        assert!(!content_kind::is_valid("logs"));
        assert!(collection_scope::is_valid("service_instance"));
        assert!(!collection_scope::is_valid("service"));
        assert!(unit_origin::is_valid("host_config"));
        assert!(!unit_origin::is_valid(""));
        assert!(capability::is_valid("collect_flows"));
        assert!(!capability::is_valid("flows"));
        assert!(selection_mode::is_valid("derived"));
        assert!(selection_mode::is_valid(" manual "));
        assert!(!selection_mode::is_valid("Manual"));
        assert!(catalog_origin::is_valid("Gateway"));
        assert!(!catalog_origin::is_valid("gateway"));
        assert!(selection_fact_source::is_valid("declaration"));
        assert!(!selection_fact_source::is_valid("unknown"));
    }

    #[test]
    fn selection_basis_validate_checks_every_closed_set_field_and_nested_item() {
        let basis = SelectionBasis {
            mode: selection_mode::TEMPLATE.to_string(),
            catalog_version: 39,
            catalog_origin: catalog_origin::GATEWAY.to_string(),
            template_id: Some("linux-daily".to_string()),
            template_version: Some(18),
            facts_used: vec![SelectionFact {
                source: selection_fact_source::RESOURCE.to_string(),
                key: "container".to_string(),
                value: "postgres".to_string(),
            }],
            selected_units: vec!["u".to_string()],
            selected_unit_origins: vec![SelectionUnitOrigin {
                unit_id: "u".to_string(),
                origin: unit_origin::CURATED.to_string(),
            }],
            excluded_units: vec![SelectionExclusion {
                unit_id: "u2".to_string(),
                reason_code: crate::local_work::collection_reason_kind::MATCH_UNSATISFIED
                    .to_string(),
                condition: Some("installed:x".to_string()),
            }],
            selected_targets: vec!["postgres".to_string()],
            excluded_targets: vec![SelectionTargetExclusion {
                target: "debug".to_string(),
                reason_code: crate::local_work::collection_reason_kind::MATCH_UNSATISFIED
                    .to_string(),
                condition: Some("filters:name_not_in".to_string()),
            }],
            required_privileges: vec!["root".to_string()],
            decided_by: "admin".to_string(),
            decided_at: "t".to_string(),
        };
        assert!(basis.validate().is_ok());

        let mut bad = basis.clone();
        bad.mode = "bogus".to_string();
        assert!(bad.validate().is_err());
        let mut bad = basis.clone();
        bad.catalog_origin = "bogus".to_string();
        assert!(bad.validate().is_err());
        // 关键：空 catalog_origin = 旧快照，仍允许。
        let mut legacy = basis.clone();
        legacy.catalog_origin.clear();
        assert!(legacy.validate().is_ok());

        let mut bad = basis.clone();
        bad.facts_used[0].source = "bogus".to_string();
        assert!(bad.validate().is_err());
        let mut bad = basis.clone();
        bad.selected_unit_origins[0].origin = "bogus".to_string();
        assert!(bad.validate().is_err());
        let mut bad = basis.clone();
        bad.selected_unit_origins[0].unit_id.clear();
        assert!(bad.validate().is_err());
        let mut bad = basis.clone();
        let duplicate = bad.selected_unit_origins[0].clone();
        bad.selected_unit_origins.push(duplicate);
        assert!(bad.validate().is_err());
        let mut bad = basis.clone();
        bad.excluded_units[0].reason_code = "platform_mismatch".to_string();
        assert!(bad.validate().is_err());
        let mut bad = basis.clone();
        bad.excluded_targets[0].reason_code = "bogus".to_string();
        assert!(bad.validate().is_err());
        let mut bad = basis.clone();
        bad.excluded_targets[0].target.clear();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn source_kinds_declare_execution_shape_target_mode_and_param_schema() {
        for kind in CollectionSourceKind::ALL {
            assert!(
                execution_shape::is_valid(kind.execution_shape()),
                "{} execution_shape {:?} 不在闭集",
                kind.as_str(),
                kind.execution_shape()
            );
            assert!(
                target_mode::is_valid(kind.target_mode()),
                "{} target_mode {:?} 不在闭集",
                kind.as_str(),
                kind.target_mode()
            );
            let params = kind.param_schema();
            for param in params {
                assert!(!param.name.is_empty());
                assert!(
                    params.iter().filter(|item| item.name == param.name).count() == 1,
                    "{} 参数 schema 重复 {}",
                    kind.as_str(),
                    param.name
                );
            }
        }
        assert_eq!(
            CollectionSourceKind::FileGlob.execution_shape(),
            execution_shape::CONTINUOUS_TAIL
        );
        assert_eq!(
            CollectionSourceKind::FileGlob.target_mode(),
            target_mode::CURATED_PATH
        );
        assert_eq!(
            CollectionSourceKind::HostFlow.execution_shape(),
            execution_shape::WINDOW_AGGREGATE
        );
        assert_eq!(
            CollectionSourceKind::HostFlow.target_mode(),
            target_mode::SELF_DISCOVERED
        );
        assert_eq!(
            CollectionSourceKind::InterfaceFlow.target_mode(),
            target_mode::PLATFORM_ASSIGNED
        );
        assert_eq!(
            CollectionSourceKind::WatchFlow.execution_shape(),
            execution_shape::RULE_WATCH
        );
        assert_eq!(
            CollectionSourceKind::WatchFlow.target_mode(),
            target_mode::RULE_DSL
        );
        let names: Vec<&str> = CollectionSourceKind::FileGlob
            .param_schema()
            .iter()
            .map(|param| param.name)
            .collect();
        assert_eq!(
            names,
            vec![
                "target",
                "multiline",
                "exclude_globs",
                "suffixes",
                "filters",
                "drop_if_contains"
            ]
        );
        assert!(CollectionSourceKind::HostFlow.param_schema().is_empty());
        assert_eq!(
            CollectionSourceKind::Exporter
                .param_schema()
                .iter()
                .map(|param| param.name)
                .collect::<Vec<_>>(),
            vec!["id", "arg", "event_filter"]
        );
    }

    #[test]
    fn exporter_event_filter_roundtrips_through_v1_and_v2() {
        let mut source = source(
            "Exporter",
            "win-evtx-channel:Microsoft-Windows-PowerShell/Operational",
            "none",
        );
        let filter = ExporterEventFilter {
            include_event_ids: vec![4104],
            exclude_event_ids: vec![],
        };
        source.event_filter = Some(filter.clone());

        let v1 = WorkSpec {
            units: vec![unit_with_source(source)],
        };
        let v2 = v1.to_v2().expect("filter allowed on evtx exporter");
        let WorkSpecSourceV2::Exporter { event_filter, .. } = &v2.units[0].sources[0] else {
            panic!("expected exporter source");
        };
        assert_eq!(event_filter.as_ref(), Some(&filter));
        assert_eq!(v2.to_v1().units[0].sources[0].event_filter, Some(filter));

        let encoded = v2.encode().expect("encode");
        assert!(
            encoded.contains(r#""include_event_ids":[4104]"#),
            "{encoded}"
        );
    }

    #[test]
    fn exporter_event_filter_is_validated() {
        let filter = ExporterEventFilter {
            include_event_ids: vec![1, 2, 3],
            exclude_event_ids: vec![],
        };
        assert!(filter.validate().is_ok());
        assert!(
            ExporterEventFilter {
                include_event_ids: vec![],
                exclude_event_ids: vec![],
            }
            .validate()
            .is_err()
        );
        assert!(
            ExporterEventFilter {
                include_event_ids: vec![1],
                exclude_event_ids: vec![1],
            }
            .validate()
            .is_err()
        );
        assert!(
            ExporterEventFilter {
                include_event_ids: vec![65536],
                exclude_event_ids: vec![],
            }
            .validate()
            .is_err()
        );

        // event_filter 只属于 Windows 事件日志导出器。
        let mut dmesg = source("Exporter", "dmesg", "none");
        dmesg.event_filter = Some(filter.clone());
        assert!(
            WorkSpec {
                units: vec![unit_with_source(dmesg)],
            }
            .to_v2()
            .is_err()
        );

        // 直接解析 v2 也不能绕过校验。
        let raw = r#"{"schema_version":"v2","units":[{"unit_id":"u","capability":"collect_logs","sources":[{"kind":"Exporter","id":"win-evtx-channel","arg":"Security","event_filter":{"include_event_ids":[4624,4624]}}]}]}"#;
        assert!(matches!(
            WorkSpecV2::parse(raw),
            Err(WorkSpecError::Schema(_))
        ));

        // 只设黑名单也是合法过滤器；EventID 上限 65535 仍应通过。
        assert!(
            ExporterEventFilter {
                include_event_ids: vec![],
                exclude_event_ids: vec![1, 65535],
            }
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn exporter_event_filter_survives_v3_and_v3_rejects_bad_shape() {
        let mut source = source(
            "Exporter",
            "win-evtx-channel:Microsoft-Windows-PowerShell/Operational",
            "none",
        );
        source.event_filter = Some(ExporterEventFilter {
            include_event_ids: vec![4104],
            exclude_event_ids: vec![],
        });
        let mut unit = unit_with_source(source);
        unit.sensitivity = Some(UnitSensitivity::conservative());
        let v1 = WorkSpec { units: vec![unit] };
        let encoded = v1
            .encode_for_schema(WORK_SPEC_SCHEMA_VERSION_V3)
            .expect("v3 encode");
        let decoded = WorkSpec::parse_any(&encoded).expect("v3 parse");
        assert_eq!(
            decoded.units[0].sources[0].event_filter,
            Some(ExporterEventFilter {
                include_event_ids: vec![4104],
                exclude_event_ids: vec![],
            })
        );

        let malformed = serde_json::json!({
            "schema_version": "v3",
            "units": [{
                "unit_id": "u",
                "capability": "collect_logs",
                "sources": [{
                    "kind": "Exporter",
                    "id": "win-evtx-channel",
                    "arg": "Security",
                    "event_filter": { "include_event_ids": [4624, 4624] }
                }],
                "sensitivity": UnitSensitivity::conservative()
            }]
        })
        .to_string();
        assert!(matches!(
            WorkSpecV3::parse(&malformed),
            Err(WorkSpecError::Schema(_))
        ));
    }

    #[test]
    fn work_spec_errors_distinguish_json_from_schema_errors() {
        assert!(matches!(
            WorkSpecV2::parse("{"),
            Err(WorkSpecError::Json(_))
        ));
        let wrong_version = r#"{"schema_version":"v1","units":[]}"#;
        assert!(matches!(
            WorkSpecV2::parse(wrong_version),
            Err(WorkSpecError::Schema(_))
        ));
        let bad_source = WorkSpec {
            units: vec![unit_with_source(source(
                "MetricInterval",
                "15s",
                "indented",
            ))],
        };
        assert!(matches!(bad_source.to_v2(), Err(WorkSpecError::Schema(_))));
        assert!(matches!(
            spec().encode_for_schema("v3"),
            Err(WorkSpecError::Schema(_))
        ));
        // 类型层错误也带人话，便于日志定位。
        assert!(!WorkSpecError::schema("bad").to_string().is_empty());
    }
}
