//! 扩展事实（ExtendedFact）：调查任务产出的结构化资产事实。
//!
//! 设计见 `wist-design/doc/design/center/investigation-surfaces.md` §8。
//! 首期只定义进程扩展事实 `wist.extfact.process/v1`：
//!
//! * **产出方**：agentd 调查任务完成时（专门的 `process` 调查题），与调查报告
//!   （`IVSREP` → evidence）分开；调查报告不因扩展事实改变。
//! * **消费方**：数据面路由 → Atlas 合并进进程视图（enrich），不参与 discovery 的
//!   presence / `stale_at` 清扫。
//! * **不是 discovery**：仅承载调查拿得到的结构化字段；`process.list` 的
//!   `state` / `rss` 属于遥测链路，`command_line` 留在调查报告/按需调查通道。
//!
//! `schema` 是**版本闸门**：加字段 = 升 `wist.extfact.process/vN`，不悄悄改 v1。
//! `#[serde(deny_unknown_fields)]` 是故意的：多一个键要么拼错，要么没升版本就加字段，
//! 消费端应当场拒绝而不是继续读（与 [`crate::host_flow`] 同一条纪律）。

use serde::{Deserialize, Serialize};

/// 进程扩展事实 v1 版本闸门。
pub const EXTFACT_PROCESS_SCHEMA_V1: &str = "wist.extfact.process/v1";

/// 调查题 id：与 `InvestigationSurface` 的 `process` 面同名。
pub const TOPIC_PROCESS: &str = "process";

/// Unix 账号：`account.id` 是十进制 uid，`name` 是 `/etc/passwd` 等查到的用户名。
pub const ACCOUNT_KIND_UNIX_UID: &str = "unix-uid";
/// Windows 账号：`account.id` 是 SID。
pub const ACCOUNT_KIND_WINDOWS_SID: &str = "windows-sid";
/// 账号 kind 闭集（与设计稿的 `account { kind, id, name }` 同口径）。
pub const ACCOUNT_KINDS: &[&str] = &[ACCOUNT_KIND_UNIX_UID, ACCOUNT_KIND_WINDOWS_SID];

/// 一份进程扩展事实（调查任务完成时的产物）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessExtendedFact {
    /// 固定 `wist.extfact.process/v1`（见 [`EXTFACT_PROCESS_SCHEMA_V1`]）。
    pub schema: String,
    /// 调查观测时刻（RFC3339，UTC）。Atlas 按它做新旧/字段合并判断。
    pub observed_at: String,
    /// 触发本次调查的命令 id：用于回溯 evidence 里的调查报告原文。
    pub command_id: String,
    /// 产出这份扩展事实的调查题 id（首期为 [`TOPIC_PROCESS`]）。
    pub topic: String,
    /// 主机定位：Atlas 用它找对应主机（优先 `machine_id`，退回 `host_name`）。
    pub host: ExtendedFactHost,
    /// 本次调查看到的进程事实；空列表也可能是合法结果，由消费方按任务语义处理。
    pub processes: Vec<ExtendedFactProcess>,
}

impl ProcessExtendedFact {
    /// 版本闸门与闭集校验（schema / topic / 账号 kind / 必填非空）。
    ///
    /// 反序列化只保证形状与键集（`deny_unknown_fields`）；值域必须由消费方调用本方法
    /// 拦下来，否则 `schema` 拼错或账号 `kind` 越界会带着一份“看起来合法”的事实进 Atlas。
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != EXTFACT_PROCESS_SCHEMA_V1 {
            return Err(format!(
                "schema 必须是 {EXTFACT_PROCESS_SCHEMA_V1}，实际是 {:?}",
                self.schema
            ));
        }
        if self.topic != TOPIC_PROCESS {
            return Err(format!(
                "topic 必须是 {TOPIC_PROCESS}，实际是 {:?}",
                self.topic
            ));
        }
        for (field, value) in [
            ("observed_at", &self.observed_at),
            ("command_id", &self.command_id),
            ("host.host_name", &self.host.host_name),
        ] {
            if value.trim().is_empty() {
                return Err(format!("{field} 不能为空"));
            }
        }
        for (index, process) in self.processes.iter().enumerate() {
            if process.pid <= 0 {
                return Err(format!("processes[{index}].pid 必须为正数"));
            }
            if process.identity.trim().is_empty() {
                return Err(format!("processes[{index}].identity 不能为空"));
            }
            if process.executable.trim().is_empty() {
                return Err(format!("processes[{index}].executable 不能为空"));
            }
            if let Some(account) = &process.account {
                if !ACCOUNT_KINDS.contains(&account.kind.as_str()) {
                    return Err(format!(
                        "processes[{index}].account.kind 未知: {:?}",
                        account.kind
                    ));
                }
                if account.id.trim().is_empty() {
                    return Err(format!("processes[{index}].account.id 不能为空"));
                }
            }
        }
        Ok(())
    }
}

/// 主机定位（与 discovery 的主机标识同口径）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtendedFactHost {
    /// 主机名（discovery 里的 `host_name` / 进程候选的 `host_ref`）。
    pub host_name: String,
    /// 主机稳定标识（discovery 的 `machine_id`，如 `hostname:node-02`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
}

/// 一条进程的扩展事实。
///
/// `identity` 必填且非空，必须与 discovery 的进程身份令牌同源：Linux
/// `linux_proc_start:<ticks>`、macOS `ps_lstart:...`、Windows `windows_create_time:<100ns>`。
/// 它是 Atlas 合并时唯一的进程身份键：取不到 identity 的进程不产出扩展事实条目，
/// 不允许退化到仅按 `(host, pid)` 匹配（PID 复用会把调查事实挂到另一个进程上）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtendedFactProcess {
    /// 进程 id（与 discovery 的 `pid` 同值）。
    pub pid: i32,
    /// 进程稳定身份令牌（必填非空）；取不到的进程不产出条目。
    pub identity: String,
    /// 可执行文件路径（非空；取不到 exe 的进程不产出扩展事实条目）。
    pub executable: String,
    /// 父进程 pid；采集不到（如权限 / 已退出）时省略，不伪造 0。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<i32>,
    /// 执行账号：Unix 为 `unix-uid` + uid + 用户名；Windows 为 `windows-sid` + SID。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<ExtendedFactAccount>,
    /// 进程真实启动时间（Unix 秒，UTC）。不是调查观测时间，也不参与身份匹配。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time: Option<u64>,
}

/// 执行账号。`kind` 取值见 [`ACCOUNT_KINDS`]。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtendedFactAccount {
    /// `unix-uid` / `windows-sid`。
    pub kind: String,
    /// uid（十进制字符串）或 Windows SID。
    pub id: String,
    /// 用户名 / 域账号名；查不到时省略（不编造）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// 校验 schema 字面量与账号 kind 闭集：跨语言消费方按字面量解释，不能静默改值。
    #[test]
    fn wire_vocabulary_literals_are_stable() {
        assert_eq!(EXTFACT_PROCESS_SCHEMA_V1, "wist.extfact.process/v1");
        assert_eq!(TOPIC_PROCESS, "process");
        assert_eq!(ACCOUNT_KIND_UNIX_UID, "unix-uid");
        assert_eq!(ACCOUNT_KIND_WINDOWS_SID, "windows-sid");
        assert_eq!(ACCOUNT_KINDS, ["unix-uid", "windows-sid"].as_slice());
    }

    /// 必填字段的最小样本：可选键全部省略时不出现。
    fn minimal_wire_json() -> serde_json::Value {
        serde_json::json!({
            "schema": EXTFACT_PROCESS_SCHEMA_V1,
            "observed_at": "2026-12-16T15:40:00Z",
            "command_id": "cmd-process-1",
            "topic": TOPIC_PROCESS,
            "host": { "host_name": "node-02" },
            "processes": [
                {
                    "pid": 1234,
                    "identity": "linux_proc_start:123456789",
                    "executable": "/usr/bin/nginx"
                }
            ]
        })
    }

    /// 全部可选字段都给值的样本。
    fn full_wire_json() -> serde_json::Value {
        serde_json::json!({
            "schema": EXTFACT_PROCESS_SCHEMA_V1,
            "observed_at": "2026-12-16T15:40:00Z",
            "command_id": "cmd-process-1",
            "topic": TOPIC_PROCESS,
            "host": {
                "host_name": "node-02",
                "machine_id": "hostname:node-02"
            },
            "processes": [
                {
                    "pid": 1234,
                    "identity": "linux_proc_start:123456789",
                    "executable": "/usr/bin/nginx",
                    "ppid": 1,
                    "account": {
                        "kind": ACCOUNT_KIND_UNIX_UID,
                        "id": "0",
                        "name": "root"
                    },
                    "start_time": 1765790000
                }
            ]
        })
    }

    fn roundtrip(value: &serde_json::Value) -> ProcessExtendedFact {
        let fact: ProcessExtendedFact = serde_json::from_value(value.clone()).expect("decode");
        let encoded = serde_json::to_value(&fact).expect("encode");
        let back: ProcessExtendedFact = serde_json::from_value(encoded).expect("roundtrip");
        assert_eq!(back, fact);
        back
    }

    /// 两级键集都要锁：最小样本看不到可选字段，完整样本看不到省略形态，两者合起来
    /// 才是 v1 的完整线上字段集。序列化输出也要按键比对，证明 `skip_serializing_if`
    /// 真的把可选键省略掉了（只检查输入数字段测不出这一点）。
    #[test]
    fn wire_field_sets_are_exactly_the_documented_ones() {
        let minimal = minimal_wire_json();
        let fact = roundtrip(&minimal);
        assert_eq!(fact.schema, EXTFACT_PROCESS_SCHEMA_V1);
        assert_eq!(fact.host.host_name, "node-02");
        assert_eq!(fact.processes.len(), 1);
        assert_eq!(fact.processes[0].pid, 1234);
        assert_eq!(fact.processes[0].identity, "linux_proc_start:123456789");
        assert_eq!(fact.processes[0].executable, "/usr/bin/nginx");
        assert!(fact.processes[0].ppid.is_none());
        assert!(fact.processes[0].account.is_none());
        assert!(fact.processes[0].start_time.is_none());
        assert!(fact.host.machine_id.is_none());

        let minimal_keys: BTreeSet<&str> = minimal
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            minimal_keys,
            [
                "schema",
                "observed_at",
                "command_id",
                "topic",
                "host",
                "processes"
            ]
            .into_iter()
            .collect::<BTreeSet<_>>()
        );

        let minimal_encoded = serde_json::to_value(&fact).expect("encode minimal");
        let minimal_encoded_keys: BTreeSet<&str> = minimal_encoded
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(minimal_encoded_keys, minimal_keys);
        let minimal_host = minimal_encoded["host"]
            .as_object()
            .expect("host object")
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        assert_eq!(minimal_host, ["host_name"].into_iter().collect());
        let minimal_process = minimal_encoded["processes"][0]
            .as_object()
            .expect("process object")
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        assert_eq!(
            minimal_process,
            ["pid", "identity", "executable"].into_iter().collect()
        );

        let full = full_wire_json();
        let encoded = serde_json::to_value(roundtrip(&full)).expect("encode");
        let full_keys: BTreeSet<&str> = full
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        let encoded_keys: BTreeSet<&str> = encoded
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(full_keys, encoded_keys);

        let process = encoded["processes"][0].as_object().expect("process object");
        let process_keys: BTreeSet<&str> = process.keys().map(String::as_str).collect();
        assert_eq!(
            process_keys,
            [
                "pid",
                "identity",
                "executable",
                "ppid",
                "account",
                "start_time"
            ]
            .into_iter()
            .collect::<BTreeSet<_>>()
        );
        let account = process["account"].as_object().expect("account object");
        let account_keys: BTreeSet<&str> = account.keys().map(String::as_str).collect();
        assert_eq!(
            account_keys,
            ["kind", "id", "name"].into_iter().collect::<BTreeSet<_>>()
        );

        // 首期边界：命令行 / 状态 / 内存不进扩展事实。
        let serialized = encoded.to_string();
        for forbidden in [
            "command_line",
            "process_state",
            "memory_rss",
            "state",
            "rss",
        ] {
            assert!(
                !serialized.contains(&format!("\"{forbidden}\"")),
                "unexpected field `{forbidden}` in extended fact: {serialized}"
            );
        }
    }

    /// 未知键（拼错或未升版本加字段）必须整份拒绝。
    #[test]
    fn unknown_keys_are_rejected_at_every_level() {
        let mut cases = Vec::new();

        let mut top = full_wire_json();
        top.as_object_mut()
            .expect("object")
            .insert("command_line".to_string(), "nginx".into());
        cases.push(top);

        let mut host = full_wire_json();
        host["host"]
            .as_object_mut()
            .expect("host")
            .insert("ip".to_string(), "10.0.0.1".into());
        cases.push(host);

        let mut process = full_wire_json();
        process["processes"][0]
            .as_object_mut()
            .expect("process")
            .insert("command_line".to_string(), "nginx".into());
        cases.push(process);

        let mut account = full_wire_json();
        account["processes"][0]["account"]
            .as_object_mut()
            .expect("account")
            .insert("domain".to_string(), "corp".into());
        cases.push(account);

        for case in cases {
            let err = serde_json::from_value::<ProcessExtendedFact>(case)
                .expect_err("unknown key must be rejected");
            assert!(err.to_string().contains("unknown field"), "{err}");
        }
    }

    /// 身份令牌是必填项：缺失或空串的条目不能反序列化/通过校验。
    #[test]
    fn missing_or_blank_identity_is_rejected() {
        let mut missing = minimal_wire_json();
        missing["processes"][0]
            .as_object_mut()
            .expect("process")
            .remove("identity");
        let err = serde_json::from_value::<ProcessExtendedFact>(missing)
            .expect_err("missing identity must fail");
        assert!(err.to_string().contains("identity"), "{err}");

        let mut blank = full_wire_json();
        blank["processes"][0]["identity"] = "  ".into();
        let fact: ProcessExtendedFact = serde_json::from_value(blank).expect("shape ok");
        assert!(fact.validate().is_err());
    }

    /// 值域校验：schema / topic 闸门、账号 kind 闭集、必填非空。
    #[test]
    fn validate_rejects_out_of_domain_values() {
        let full = full_wire_json();
        let fact: ProcessExtendedFact = serde_json::from_value(full.clone()).expect("decode");
        fact.validate().expect("full sample valid");

        let cases: Vec<(&str, serde_json::Value)> = vec![
            ("schema", {
                let mut v = full.clone();
                v["schema"] = "wist.extfact.process/v2".into();
                v
            }),
            ("topic", {
                let mut v = full.clone();
                v["topic"] = "network".into();
                v
            }),
            ("empty observed_at", {
                let mut v = full.clone();
                v["observed_at"] = " ".into();
                v
            }),
            ("empty command_id", {
                let mut v = full.clone();
                v["command_id"] = String::new().into();
                v
            }),
            ("empty host_name", {
                let mut v = full.clone();
                v["host"]["host_name"] = String::new().into();
                v
            }),
            ("non-positive pid", {
                let mut v = full.clone();
                v["processes"][0]["pid"] = 0.into();
                v
            }),
            ("empty executable", {
                let mut v = full.clone();
                v["processes"][0]["executable"] = "".into();
                v
            }),
            ("unknown account kind", {
                let mut v = full.clone();
                v["processes"][0]["account"]["kind"] = "unix-name".into();
                v
            }),
            ("empty account id", {
                let mut v = full.clone();
                v["processes"][0]["account"]["id"] = "".into();
                v
            }),
        ];
        for (name, value) in cases {
            let fact: ProcessExtendedFact = serde_json::from_value(value)
                .unwrap_or_else(|err| panic!("{name}: shape should decode first: {err}"));
            assert!(fact.validate().is_err(), "{name} must be rejected");
        }
    }

    /// 仓库里的标准样本必须能被 v1 契约解析并通过值域校验（供 wparse / Atlas 测试复制使用）。
    #[test]
    fn sample_fixture_decodes_as_v1() {
        let sample = include_str!("../fixtures/extended-fact/process-v1.json");
        let fact: ProcessExtendedFact = serde_json::from_str(sample).expect("sample fixture");
        fact.validate().expect("sample fixture valid");
        assert_eq!(fact.schema, EXTFACT_PROCESS_SCHEMA_V1);
        assert_eq!(fact.topic, TOPIC_PROCESS);
        assert!(!fact.processes.is_empty());
        assert!(
            fact.processes
                .iter()
                .all(|process| !process.executable.trim().is_empty())
        );
        for process in &fact.processes {
            if let Some(account) = &process.account {
                assert!(
                    ACCOUNT_KINDS.contains(&account.kind.as_str()),
                    "unknown account kind {}",
                    account.kind
                );
            }
        }
    }
}
