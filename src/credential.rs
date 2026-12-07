//! 凭据身份的**唯一**推导规则：`secrets/<engine>/<key>/` 与中心侧的实例引用都按它命名。
//!
//! ## 为什么必须只有一份
//!
//! 同一个数据库，三处会各自推一遍名字：网关（审批计划里的 `credential_key`）、agentd 的
//! 数据库自探（读密码文件的目录）、agentd 的关键服务引用（`target_ref`）。任何一处顺序不同，
//! 现场就是「已开通但读不到密码文件」+「采集中却永远未采」—— 两边都不报错，只能登机器看。
//!
//! ## 顺序（稳定优先）
//!
//! 1. k8s：`pod-<namespace>-<pod>`
//! 2. 容器名：`container-<name>` —— 部署者固定，**容器重建不变**
//! 3. 容器 ID：`container-<id>` —— **降级**：`docker rm && run` 会换 ID，凭据要重新投放
//! 4. 主机：`port-<port>`
//!
//! 都没有就返回 `None`：调用方**不要**编一个（比如 `addr-<ip>-<port>`）出来 —— IP 会变，
//! 而且中心侧的 key 空间里没有这种形状，产出来也永远匹配不上。

use std::fmt::Write as _;

/// 推导凭据身份时可用的线索（全部可选）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CredentialIdentity<'a> {
    pub k8s_namespace: Option<&'a str>,
    pub k8s_pod: Option<&'a str>,
    /// 容器名（compose service 名 / `docker run --name` / CRI 的 container name）。
    pub container_name: Option<&'a str>,
    /// 容器 ID（只在拿不到名字时用来兜底）。
    pub container_id: Option<&'a str>,
    /// 非容器实例的监听端口（主机上的库）。
    pub host_port: Option<u16>,
}

/// 这次身份是从哪一层推出来的。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialSource {
    K8sPod,
    ContainerName,
    /// 容器名拿不到、退到容器 ID。容器重建后 ID 变，凭据目录会变孤儿。
    ContainerId,
    HostPort,
}

impl CredentialSource {
    /// 降级：调用方应当打一条警告（「重建容器后要重新投放凭据」）。
    pub fn is_degraded(self) -> bool {
        matches!(self, Self::ContainerId)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::K8sPod => "k8s_pod",
            Self::ContainerName => "container_name",
            Self::ContainerId => "container_id",
            Self::HostPort => "host_port",
        }
    }
}

/// 推导结果：目录名 + 它是从哪一层推出来的。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCredentialKey {
    pub key: String,
    pub source: CredentialSource,
}

/// 按 [`CredentialIdentity`] 的优先级推出凭据目录名；什么都推不出来时返回 `None`。
///
/// 每一层都先做目录名安全化（`sanitize_credential_body`）：**安全化后为空的那一层不算数**，
/// 继续到下一层。否则 `container-___` 会安全化成 `container`，多个容器塔进同一个
/// 凭据目录 —— 比推不出来更坏（错得静默）。
pub fn resolve_credential_key(identity: &CredentialIdentity<'_>) -> Option<ResolvedCredentialKey> {
    let body = |value: Option<&str>| value.and_then(sanitize_credential_body);

    if let (Some(namespace), Some(pod)) = (body(identity.k8s_namespace), body(identity.k8s_pod)) {
        return Some(ResolvedCredentialKey {
            key: format!("pod-{namespace}-{pod}"),
            source: CredentialSource::K8sPod,
        });
    }
    if let Some(name) = body(identity.container_name) {
        return Some(ResolvedCredentialKey {
            key: format!("container-{name}"),
            source: CredentialSource::ContainerName,
        });
    }
    if let Some(id) = body(identity.container_id) {
        return Some(ResolvedCredentialKey {
            key: format!("container-{id}"),
            source: CredentialSource::ContainerId,
        });
    }
    identity.host_port.map(|port| ResolvedCredentialKey {
        key: format!("port-{port}"),
        source: CredentialSource::HostPort,
    })
}

/// 目录名安全化：小写、只留 `[a-z0-9-]`、连续分隔合并成一个 `-`、去掉尾部 `-`。
///
/// 必须**逐字**稳定：同一个实例在网关与 agentd 两侧算出来的名字要一样，否则就是
/// 「已开通但读不到密码文件」。
pub fn sanitize_credential_key(raw: &str) -> String {
    sanitize_credential_body(raw).unwrap_or_else(|| {
        // 空 key 会让凭据路径退化成 `secrets/<engine>/password`（根目录），必须兜住。
        "unknown".to_string()
    })
}

/// 安全化的主体部分：安全化后为空时返回 `None`。
///
/// 与 [`sanitize_credential_key`] 的区别是**不把空兜成 `unknown`**：推导身份时要能区分
/// 「这个名字没用」和「名字真的叫 unknown」，所以由调用方决定跳过还是兜底。
fn sanitize_credential_body(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut last_dash = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            let _ = out.write_char(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let out = out.trim_end_matches('-');
    (!out.is_empty()).then(|| out.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity<'a>() -> CredentialIdentity<'a> {
        CredentialIdentity::default()
    }

    #[test]
    fn a_k8s_pod_wins_over_the_container_name() {
        let resolved = resolve_credential_key(&CredentialIdentity {
            k8s_namespace: Some("prod"),
            k8s_pod: Some("mysql-0"),
            container_name: Some("mysql"),
            container_id: Some("abc"),
            ..identity()
        })
        .expect("k8s pod");
        assert_eq!(resolved.key, "pod-prod-mysql-0");
        assert_eq!(resolved.source, CredentialSource::K8sPod);
        assert!(!resolved.source.is_degraded());
    }

    #[test]
    fn the_container_name_is_the_preferred_container_identity() {
        let resolved = resolve_credential_key(&CredentialIdentity {
            container_name: Some("test-postgres-1"),
            container_id: Some("36fa4403"),
            ..identity()
        })
        .expect("container name");
        assert_eq!(resolved.key, "container-test-postgres-1");
        assert_eq!(resolved.source, CredentialSource::ContainerName);
        assert!(!resolved.source.is_degraded());
    }

    /// 名字拿不到才退到 ID，并且**必须**标成降级（容器重建会换 ID）。
    #[test]
    fn falling_back_to_the_container_id_is_marked_degraded() {
        let resolved = resolve_credential_key(&CredentialIdentity {
            container_id: Some("36fa4403"),
            ..identity()
        })
        .expect("container id");
        assert_eq!(resolved.key, "container-36fa4403");
        assert!(resolved.source.is_degraded());
    }

    #[test]
    fn a_host_instance_uses_its_port() {
        let resolved = resolve_credential_key(&CredentialIdentity {
            host_port: Some(5432),
            ..identity()
        })
        .expect("host port");
        assert_eq!(resolved.key, "port-5432");
        assert_eq!(resolved.source, CredentialSource::HostPort);
    }

    /// 什么都推不出来时返回 None：**不要**编 `addr-<ip>-<port>`。
    #[test]
    fn nothing_usable_yields_none() {
        assert_eq!(resolve_credential_key(&identity()), None);
        // 空白值等同于没有：不能把 `container-` 当成名字。
        assert_eq!(
            resolve_credential_key(&CredentialIdentity {
                container_name: Some("  "),
                ..identity()
            }),
            None
        );
    }

    /// 安全化后为空的名字**不算数**：否则 `container-___` 会变成 `container`，
    /// 多个容器塌进同一个凭据目录（错得静默，比推不出来更坏）。
    #[test]
    fn a_punctuation_only_name_falls_through_to_the_next_source() {
        let resolved = resolve_credential_key(&CredentialIdentity {
            container_name: Some("___"),
            container_id: Some("36fa4403"),
            ..identity()
        })
        .expect("容器 ID 兜住");
        assert_eq!(resolved.key, "container-36fa4403");
        assert!(
            resolved.source.is_degraded(),
            "名字安全化后为空，等于拿不到名字，必须标成降级"
        );

        // 连 ID 都没有：宁可不产 key（调用方跳过），也不产一个共用目录。
        assert_eq!(
            resolve_credential_key(&CredentialIdentity {
                container_name: Some("___"),
                ..identity()
            }),
            None
        );
    }

    /// 只有 pod 名、没有 namespace：不是 `pod-<ns>-<pod>`，继续往下看容器名。
    #[test]
    fn a_pod_without_a_namespace_is_not_a_pod_key() {
        let resolved = resolve_credential_key(&CredentialIdentity {
            k8s_pod: Some("mysql-0"),
            container_name: Some("mysql"),
            ..identity()
        })
        .expect("容器名兜住");
        assert_eq!(resolved.key, "container-mysql");
        assert_eq!(resolved.source, CredentialSource::ContainerName);
    }

    /// 顺序锁死：容器 ID 比宿主端口优先（一个容器化的库也算得上 host_port，但
    /// 凭据必须按容器身份投放）。
    #[test]
    fn the_container_id_beats_the_host_port() {
        let resolved = resolve_credential_key(&CredentialIdentity {
            container_id: Some("36fa4403"),
            host_port: Some(5432),
            ..identity()
        })
        .expect("容器 ID");
        assert_eq!(resolved.key, "container-36fa4403");
        assert_eq!(resolved.source, CredentialSource::ContainerId);
    }

    /// 单层写错大小写 / 分隔符时两侧仍逐字一致（安全化在**每一层**做，不是拼完再做）。
    #[test]
    fn every_layer_is_sanitized_on_its_own() {
        let resolved = resolve_credential_key(&CredentialIdentity {
            k8s_namespace: Some("Prod"),
            k8s_pod: Some("MySQL_0"),
            ..identity()
        })
        .expect("k8s pod");
        assert_eq!(resolved.key, "pod-prod-mysql-0");
    }

    #[test]
    fn names_are_sanitized_the_same_way_on_both_sides() {
        assert_eq!(
            sanitize_credential_key("container-Wist_Kafka-1"),
            "container-wist-kafka-1"
        );
        // 连续分隔符合并、尾部分隔符去掉。
        assert_eq!(
            sanitize_credential_key("pod__prod--mysql-0_"),
            "pod-prod-mysql-0"
        );
        // 纯分隔符不能退化成空目录。
        assert_eq!(sanitize_credential_key("---"), "unknown");
    }
}
