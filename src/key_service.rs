//! 关键服务判定：从一台机器的发现快照里提取「值得采集的服务实例」。
//!
//! ## 为什么放在契约 crate
//!
//! 同一个判定要被两侧使用：网关用它决定开哪几面采集，atlas 用它画服务拓扑。
//! 各写一份必然分叉 —— 网关认为「这是 Kafka」「该授权」，atlas 却画成未知服务，
//! 而两边都没有错误日志。与 [`crate::fact_summary`] 同一条纪律：判据只有一个实现。
//!
//! ## 为什么是服务实例，不是机器用途
//!
//! 一台机可以同时跑 PostgreSQL、Kafka、nginx。用途只能给一个值，一旦猜错，
//! 采集就会漏采或采错对象。采集的天然对象本来就是「哪个服务、端点在哪」。
//!
//! ## 稳定键
//!
//! ```text
//! key = host_id :: service_type :: 稳定定位符
//! 稳定定位符 = 稳定监听端口 | 容器名 | systemd unit | 镜像 repo
//! ```
//!
//! **禁止进 key**：容器 ID、PID、容器 IP、快照 revision。容器滚动重建时这些都会变，
//! 但服务没变；用它们做键会让「一次重建 = 一次停采 + 一次重新授权」。容器名（部署者
//! 命名的 `docker compose` 服务名）在重建后不变，所以可以用。
//!
//! ## 已知取舍
//!
//! - 没有宿主发布端口的容器用**容器名**做定位符（名字在同一次快照的资源里，见
//!   `container_facts`）；名字也拿不到时才退回镜像 repo，此时同镜像的多个副本会
//!   合并成一条。
//! - 容器锚点还会写入证据 `k8s=<namespace>/<pod>`（快照里有归属时）：网关据此把凭据身份
//!   算成 `pod-<namespace>-<pod>` —— 与 agentd 自探同一份实现，不然「已授权」会永远未采。
//! - 识别不出来路的业务 jar（`java -jar business.jar`）**不**产生关键服务：
//!   这类要人工标记，而不是让网关每次换个名字猜一遍。

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::discovery::{DiscoverySnapshot, GovernedSoftware, SoftwareListener};

/// 归一化后的服务类型。策略、采集面、页面都按它分组，所以必须是闭集。
pub mod service_type {
    pub const POSTGRES: &str = "postgres";
    pub const MYSQL: &str = "mysql";
    pub const MONGODB: &str = "mongodb";
    pub const REDIS: &str = "redis";
    pub const KAFKA: &str = "kafka";
    pub const RABBITMQ: &str = "rabbitmq";
    pub const NATS: &str = "nats";
    pub const PULSAR: &str = "pulsar";
    pub const ROCKETMQ: &str = "rocketmq";
    pub const CLICKHOUSE: &str = "clickhouse";
    pub const DORIS: &str = "doris";
    pub const ORACLE: &str = "oracle";
    pub const MEMCACHED: &str = "memcached";
    pub const NGINX: &str = "nginx";
    pub const HTTPD: &str = "httpd";
    pub const CADDY: &str = "caddy";
    pub const HAPROXY: &str = "haproxy";
    pub const TRAEFIK: &str = "traefik";
    pub const ENVOY: &str = "envoy";
    pub const VARNISH: &str = "varnish";

    /// 全部归一化类型（闭集）。
    ///
    /// 策略写错一个类型名不会报错、只会永远不命中 —— 所以策略写入校验必须用这份表，
    /// 而不是让调用方自己抄一份（抄漏一项就是一条静默失效的预授权）。
    pub const ALL: &[&str] = &[
        POSTGRES, MYSQL, MONGODB, REDIS, KAFKA, RABBITMQ, NATS, PULSAR, ROCKETMQ, CLICKHOUSE,
        DORIS, ORACLE, MEMCACHED, NGINX, HTTPD, CADDY, HAPROXY, TRAEFIK, ENVOY, VARNISH,
    ];

    /// 是不是闭集里的类型。
    pub fn is_known(value: &str) -> bool {
        ALL.contains(&value)
    }
}

/// 身份来源。优先级：镜像 > 包名 > 可执行名。
///
/// 系统单元 / 容器名这类**部署命名**也归到 `EXECUTABLE`：它们不是包管理器事实，
/// 但同样只作「这是哪个软件」的线索，不额外引入一种身份。
pub mod identity_kind {
    pub const IMAGE: &str = "image";
    pub const PACKAGE: &str = "package";
    pub const EXECUTABLE: &str = "executable";
}

/// 服务的稳定身份（声称值，不是执行探测结果）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyServiceIdentity {
    /// [`identity_kind`] 之一。
    pub kind: String,
    /// 镜像 repo / 包名 / 可执行名。
    pub value: String,
}

/// 一个监听端点。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyServiceEndpoint {
    pub protocol: String,
    pub bind_ip: String,
    pub port: u16,
}

/// 一台机器上的一个关键服务实例。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyService {
    /// `host_id::service_type::locator`，见模块注释。
    pub key: String,
    pub host_id: String,
    pub service_type: String,
    /// 声称版本（镜像 tag / 包版本），取不到为 `None`。
    /// `serde(default)`：这个结构会被网关写进 `agents.json` / `registry.json`，
    /// 将来新增字段时旧状态文件也得能读。
    #[serde(default)]
    pub version: Option<String>,
    pub identity: KeyServiceIdentity,
    /// 稳定监听端点（已排序、已去重）。
    #[serde(default)]
    pub endpoints: Vec<KeyServiceEndpoint>,
    /// 容器 ID 仅作展示与排障，**不**参与 key。
    #[serde(default)]
    pub container_id: Option<String>,
    /// 证据链：这条服务是怎么判出来的，供人工复核。
    #[serde(default)]
    pub evidence: Vec<String>,
    /// 这台机器最近一次快照的生成时间。
    #[serde(default)]
    pub last_seen: String,
}

/// 从快照里提取关键服务，按稳定键去重。
///
/// 返回结果按 `key` 升序（内部是 `BTreeMap`），所以同一份快照的两次调用顺序完全一致 ——
/// 页面、状态机与 diff 都不必自己再排一次。
///
/// `host_id` 由调用方从**自己的注册表**给出（网关用 agent 注册表，atlas 用自己的主机表）——
/// 不从快照里猜，否则 agent 重装换了实例 ID 就会变成一台新机器。
pub fn extract(host_id: &str, snapshot: &DiscoverySnapshot) -> Vec<KeyService> {
    let containers = container_facts(snapshot);
    let mut services: BTreeMap<String, KeyService> = BTreeMap::new();
    for software in &snapshot.governed_software {
        let container = if software.anchor_kind == "container" {
            containers.get(software.anchor_value.trim()).copied()
        } else {
            None
        };
        let Some(service) = key_service_of(host_id, software, &snapshot.generated_at, container)
        else {
            continue;
        };
        match services.get(&service.key) {
            Some(existing) if !is_richer(&service, existing) => {}
            _ => {
                services.insert(service.key.clone(), service);
            }
        }
    }
    services.into_values().collect()
}

/// 容器 ID → 部署命名与 k8s 归属。
///
/// 名字与 pod 归属从**同一次快照的资源**里取，不往 `GovernedSoftware` 加字段：DSNAP 是
/// `deny_unknown_fields` 的，加字段会让旧读取方把整帧拒收；而资源本来就在快照里。
///
/// 为什么要带 k8s：agentd 给 pod 里的库算的凭据身份是 `pod-<namespace>-<pod>`，
/// 网关只看容器名会算成 `container-<name>` —— 两边对不上，表现就是「已打通但永远未采」。
#[derive(Debug, Clone, Copy, Default)]
struct ContainerFacts<'a> {
    name: Option<&'a str>,
    k8s_namespace: Option<&'a str>,
    k8s_pod: Option<&'a str>,
}

fn container_facts(snapshot: &DiscoverySnapshot) -> HashMap<&str, ContainerFacts<'_>> {
    snapshot
        .resources
        .iter()
        .filter(|resource| resource.kind == "container")
        .filter_map(|resource| {
            let attrs = &resource.attributes;
            let id = attrs.get("container.id")?.trim();
            if id.is_empty() {
                return None;
            }
            let take = |key: &str| {
                attrs
                    .get(key)
                    .map(|value| value.trim())
                    .filter(|value| !value.is_empty())
            };
            Some((
                id,
                ContainerFacts {
                    name: take("container.name"),
                    k8s_namespace: take("k8s.namespace.name"),
                    k8s_pod: take("k8s.pod.name"),
                },
            ))
        })
        .collect()
}

fn key_service_of(
    host_id: &str,
    software: &GovernedSoftware,
    generated_at: &str,
    container: Option<ContainerFacts<'_>>,
) -> Option<KeyService> {
    // 平台自身组件（agentd / wparse / 各类 exporter）不进关键服务：
    // 它们是采集链路的一部分，给自己授权采集只会形成回环。
    if software.roles.iter().any(|role| role == "agent") {
        return None;
    }

    let endpoints = normalize_endpoints(&software.listeners);
    let (service_type, identity) =
        resolve_identity(software, has_service_shape(software, !endpoints.is_empty()))?;
    let container_id = (software.anchor_kind == "container").then(|| software.anchor_value.clone());
    let locator = locator_of(
        software,
        &identity,
        &endpoints,
        container.and_then(|facts| facts.name),
    );
    let key = format!("{host_id}::{service_type}::{locator}");

    let mut evidence = Vec::new();
    if !software.source.is_empty() {
        evidence.push(format!("source={}", software.source));
    }
    if !software.anchor_kind.is_empty() && !software.anchor_value.is_empty() {
        evidence.push(format!(
            "anchor={}:{}",
            software.anchor_kind, software.anchor_value
        ));
    }
    if let Some(name) = container.and_then(|facts| facts.name) {
        evidence.push(format!("container={name}"));
    }
    // pod 归属：网关据此把凭据身份算成 `pod-<ns>-<pod>`（与 agentd 同一口径）。
    // 缺任一项就不写：半截信息只会让人以为「有归属」。
    if let Some(pod) = container.and_then(|facts| facts.k8s_pod)
        && let Some(namespace) = container.and_then(|facts| facts.k8s_namespace)
    {
        evidence.push(format!("k8s={namespace}/{pod}"));
    }
    evidence.push(format!("identity={}:{}", identity.kind, identity.value));
    if !software.roles.is_empty() {
        evidence.push(format!("roles={}", software.roles.join(",")));
    }
    for endpoint in &endpoints {
        evidence.push(format!(
            "listen={}:{}/{}",
            endpoint.bind_ip, endpoint.port, endpoint.protocol
        ));
    }

    Some(KeyService {
        key,
        host_id: host_id.to_string(),
        service_type,
        version: Some(software.version.trim().to_string()).filter(|value| !value.is_empty()),
        identity,
        endpoints,
        container_id,
        evidence,
        last_seen: generated_at.to_string(),
    })
}

/// 「像不像一个在跑的服务」：有监听，或者是部署者命名的运行单元。
///
/// 为什么要这道闸：`redis-cli` / `mysql` / `psql` / `kafka-topics.sh` 这些**客户端与工具**
/// 的可执行名里就带着中间件名。只看名字会把一次临时命令当成一个服务，并且可能因此给
/// 一台机器开出一整面采集。判据回到「服务实例」本身：
/// - 有监听 → 它在对外提供服务；
/// - `systemd_unit` / `container` / `app_bundle` 锚点 → 它是被部署出来长期跑的；
/// - 镜像身份豁免：镜像本身就是一个可运行的服务定义（批处理 worker 可能没有端口）。
fn has_service_shape(software: &GovernedSoftware, has_listeners: bool) -> bool {
    has_listeners
        || matches!(
            software.anchor_kind.as_str(),
            "systemd_unit" | "container" | "app_bundle"
        )
}

/// 按「镜像 > 包名 > 可执行名 > 部署命名」的顺序，找第一个能判出类型的身份。
///
/// 顺序即优先级：容器里 `package_name` 是镜像 repo（`bitnami/kafka`），
/// 比可执行名（`java`）可靠得多；而宿主包 `postgresql-16` 又比同名可执行文件稳定。
///
/// 非镜像身份只在 [`has_service_shape`] 成立时参与判定：否则一个偶然执行的
/// `redis-cli` 就能凭空造出一个「关键服务」。
fn resolve_identity(
    software: &GovernedSoftware,
    service_shape: bool,
) -> Option<(String, KeyServiceIdentity)> {
    let mut candidates: Vec<(u8, String, &'static str)> = Vec::new();
    let package = software.package_name.trim();
    if !package.is_empty() {
        let kind = if software.source == "image_tag" {
            identity_kind::IMAGE
        } else {
            identity_kind::PACKAGE
        };
        // 镜像本身就是服务定义；包名/可执行名需要额外的「服务形状」证据。
        if kind == identity_kind::IMAGE || service_shape {
            candidates.push((0, package.to_string(), kind));
        }
    }
    let executable = basename(&software.executable);
    if !executable.is_empty() && service_shape {
        candidates.push((1, executable.to_string(), identity_kind::EXECUTABLE));
    }
    // `argv0` 的锚点是**完整路径**，拿它去匹配会被目录名误伤
    // （`/opt/postgres-backup/runner` 会被判成 postgres）。unit / 容器名是部署者起的，
    // 本身就有语义，可以用。
    if software.anchor_kind != "argv0" && service_shape {
        let anchor = software.anchor_value.trim();
        if !anchor.is_empty() {
            candidates.push((2, anchor.to_string(), identity_kind::EXECUTABLE));
        }
    }
    candidates.sort_by_key(|(priority, _, _)| *priority);

    for (_, value, kind) in candidates {
        if let Some(service_type) = classify(&value) {
            return Some((
                service_type,
                KeyServiceIdentity {
                    kind: kind.to_string(),
                    value,
                },
            ));
        }
    }
    None
}

fn basename(path: &str) -> &str {
    let trimmed = path.trim();
    trimmed.rsplit('/').next().unwrap_or(trimmed)
}

/// 名称 → 归一化服务类型。子串匹配，规则顺序即优先级。
///
/// 规则与 agentd 的治理分类同源：那里判「要不要进 DSNAP」，这里判「是哪个服务」。
/// 两边对同一台机器给出矛盾的结论是最难排查的故障，所以词表必须一致。
const SERVICE_TYPE_RULES: &[(&str, &str)] = &[
    ("postgres", service_type::POSTGRES),
    ("mysqld", service_type::MYSQL),
    ("mariadb", service_type::MYSQL),
    ("mysql", service_type::MYSQL),
    ("mongodb", service_type::MONGODB),
    ("mongod", service_type::MONGODB),
    ("clickhouse", service_type::CLICKHOUSE),
    ("doris", service_type::DORIS),
    ("oracle", service_type::ORACLE),
    ("kafka", service_type::KAFKA),
    ("rabbitmq", service_type::RABBITMQ),
    ("rocketmq", service_type::ROCKETMQ),
    ("pulsar", service_type::PULSAR),
    ("nats", service_type::NATS),
    ("memcached", service_type::MEMCACHED),
    ("redis", service_type::REDIS),
    ("varnish", service_type::VARNISH),
    ("nginx", service_type::NGINX),
    ("httpd", service_type::HTTPD),
    ("apache2", service_type::HTTPD),
    ("caddy", service_type::CADDY),
    ("haproxy", service_type::HAPROXY),
    ("traefik", service_type::TRAEFIK),
    ("envoy", service_type::ENVOY),
];

fn classify(name: &str) -> Option<String> {
    let lowered = name.trim().to_lowercase();
    if lowered.is_empty() {
        return None;
    }
    SERVICE_TYPE_RULES
        .iter()
        .find(|(pattern, _)| lowered.contains(pattern))
        .map(|(_, service_type)| service_type.to_string())
}

/// 稳定定位符：优先稳定监听端口，其次容器名，最后镜像 repo / 部署命名。
///
/// 容器名只给「没有宿主发布端口」的容器用：有端口时端口才是不随重建变化、
/// 也不随 compose 改名变化的那一个，且现场已经按端口落了 key。
///
/// 端口必须**先**归一化排序再取，否则同一份快照换一种枚举顺序就会换 key。
fn locator_of(
    software: &GovernedSoftware,
    identity: &KeyServiceIdentity,
    endpoints: &[KeyServiceEndpoint],
    container_name: Option<&str>,
) -> String {
    if let Some(port) = preferred_port(endpoints) {
        return port.to_string();
    }
    if let Some(name) = container_name
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        return name.to_string();
    }
    if identity.kind == identity_kind::IMAGE {
        return identity.value.clone();
    }
    let anchor = software.anchor_value.trim();
    if !anchor.is_empty() {
        return anchor.to_string();
    }
    identity.value.clone()
}

/// 选一个最像「对外服务」的端口：非回环、非特权以上临时区间优先，端口号小者优先。
fn preferred_port(endpoints: &[KeyServiceEndpoint]) -> Option<u16> {
    fn pick(ports: &mut Vec<u16>) -> Option<u16> {
        ports.sort_unstable();
        ports.dedup();
        ports.first().copied()
    }

    // 内核临时端口区间（32768+）上的监听会随连接生灭，不能当身份。
    let mut stable: Vec<u16> = endpoints
        .iter()
        .filter(|endpoint| !is_loopback(&endpoint.bind_ip))
        .map(|endpoint| endpoint.port)
        .filter(|port| *port != 0 && *port < 32768)
        .collect();
    if let Some(port) = pick(&mut stable) {
        return Some(port);
    }
    let mut public: Vec<u16> = endpoints
        .iter()
        .filter(|endpoint| !is_loopback(&endpoint.bind_ip))
        .map(|endpoint| endpoint.port)
        .filter(|port| *port != 0)
        .collect();
    if let Some(port) = pick(&mut public) {
        return Some(port);
    }
    let mut any: Vec<u16> = endpoints
        .iter()
        .map(|endpoint| endpoint.port)
        .filter(|port| *port != 0)
        .collect();
    pick(&mut any)
}

fn is_loopback(ip: &str) -> bool {
    let ip = ip.trim();
    ip == "::1"
        || ip.starts_with("127.")
        || ip == "::ffff:127.0.0.1"
        || ip.eq_ignore_ascii_case("localhost")
}

fn normalize_endpoints(listeners: &[SoftwareListener]) -> Vec<KeyServiceEndpoint> {
    let mut endpoints: Vec<KeyServiceEndpoint> = listeners
        .iter()
        .filter(|listener| listener.port != 0)
        .map(|listener| KeyServiceEndpoint {
            protocol: listener.protocol.trim().to_lowercase(),
            bind_ip: listener.bind_ip.trim().to_string(),
            port: listener.port,
        })
        .collect();
    endpoints.sort_by(|left, right| {
        (left.port, &left.bind_ip, &left.protocol).cmp(&(
            right.port,
            &right.bind_ip,
            &right.protocol,
        ))
    });
    endpoints.dedup();
    endpoints
}

/// 同一个 key 出现多条时保留信息更全的一条。
///
/// 优先级：身份来自镜像 > 端点数 > 有版本。镜像身份最可信（容器里包名来自镜像 tag），
/// 端点是「它在提供服务」的直接证据，版本只是展示。
/// 完全同分时用身份值做**确定性** tie-break —— 否则同一台机器两次上报的顺序一变，
/// 保留下来的 `evidence` / `source` 就会跟着变，排障时像“自己变了”。
fn is_richer(candidate: &KeyService, existing: &KeyService) -> bool {
    fn score(service: &KeyService) -> (u8, u8, u8) {
        (
            (service.identity.kind == identity_kind::IMAGE) as u8,
            service.endpoints.len().min(255) as u8,
            service.version.is_some() as u8,
        )
    }
    fn tie_break(service: &KeyService) -> (&str, &str) {
        (
            service.identity.kind.as_str(),
            service.identity.value.as_str(),
        )
    }
    let (left, right) = (score(candidate), score(existing));
    left > right || (left == right && tie_break(candidate) < tie_break(existing))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{DiscoveredResource, GovernedSoftware, SoftwareListener};

    fn software(anchor_kind: &str, anchor_value: &str) -> GovernedSoftware {
        GovernedSoftware {
            anchor_kind: anchor_kind.to_string(),
            anchor_value: anchor_value.to_string(),
            executable: String::new(),
            listeners: Vec::new(),
            package_name: String::new(),
            product_id: String::new(),
            version: String::new(),
            source: String::new(),
            roles: Vec::new(),
            reasons: Vec::new(),
        }
    }

    fn listener(ip: &str, port: u16) -> SoftwareListener {
        SoftwareListener {
            protocol: "tcp".to_string(),
            bind_ip: ip.to_string(),
            port,
        }
    }

    fn snapshot_of(rows: Vec<GovernedSoftware>) -> DiscoverySnapshot {
        let mut snapshot =
            DiscoverySnapshot::new("snap-1".to_string(), 7, "2026-12-04T10:00:00Z".to_string());
        snapshot.governed_software = rows;
        snapshot
    }

    fn container_resource(id: &str, name: &str) -> DiscoveredResource {
        DiscoveredResource {
            resource_id: format!("container:{id}"),
            kind: "container".to_string(),
            origin_idx: 0,
            attributes: [
                ("container.id".to_string(), id.to_string()),
                ("container.name".to_string(), name.to_string()),
            ]
            .into_iter()
            .collect(),
            discovered_at: "2026-12-04T10:00:00Z".to_string(),
            last_seen_at: "2026-12-04T10:00:00Z".to_string(),
            health: "healthy".to_string(),
            source: "container".to_string(),
        }
    }

    fn snapshot_with_containers(
        rows: Vec<GovernedSoftware>,
        containers: Vec<DiscoveredResource>,
    ) -> DiscoverySnapshot {
        let mut snapshot = snapshot_of(rows);
        snapshot.resources = containers;
        snapshot
    }

    /// k8s 容器：带上 pod 归属的容器资源。
    fn k8s_container_resource(
        id: &str,
        name: &str,
        namespace: Option<&str>,
        pod: Option<&str>,
    ) -> DiscoveredResource {
        let mut resource = container_resource(id, name);
        if let Some(namespace) = namespace {
            resource
                .attributes
                .insert("k8s.namespace.name".to_string(), namespace.to_string());
        }
        if let Some(pod) = pod {
            resource
                .attributes
                .insert("k8s.pod.name".to_string(), pod.to_string());
        }
        resource
    }

    #[test]
    fn container_postgres_is_recognised_by_image() {
        let mut row = software("container", "abc123");
        row.package_name = "postgres".to_string();
        row.version = "16.16".to_string();
        row.source = "image_tag".to_string();
        row.listeners = vec![listener("0.0.0.0", 5432)];
        row.roles = vec!["middleware".to_string()];

        let services = extract("host-1", &snapshot_of(vec![row]));
        assert_eq!(services.len(), 1);
        let service = &services[0];
        assert_eq!(service.service_type, service_type::POSTGRES);
        assert_eq!(service.identity.kind, identity_kind::IMAGE);
        assert_eq!(service.identity.value, "postgres");
        assert_eq!(service.version.as_deref(), Some("16.16"));
        assert_eq!(service.container_id.as_deref(), Some("abc123"));
        assert_eq!(service.endpoints[0].port, 5432);
        assert_eq!(service.key, "host-1::postgres::5432");
        assert!(
            service
                .evidence
                .iter()
                .any(|line| line.contains("listen=0.0.0.0:5432"))
        );
    }

    #[test]
    fn bitnami_kafka_image_maps_to_kafka() {
        let mut row = software("container", "c1");
        row.package_name = "kafka".to_string();
        row.version = "3.7".to_string();
        row.source = "image_tag".to_string();
        row.listeners = vec![listener("0.0.0.0", 9092)];

        let services = extract("host-1", &snapshot_of(vec![row]));
        assert_eq!(services[0].service_type, service_type::KAFKA);
        assert_eq!(services[0].version.as_deref(), Some("3.7"));
    }

    #[test]
    fn hosts_package_identity_is_used_when_there_is_no_image() {
        let mut row = software("systemd_unit", "postgresql.service");
        row.package_name = "postgresql-16".to_string();
        row.version = "16.4".to_string();
        row.source = "path_package".to_string();
        row.listeners = vec![listener("0.0.0.0", 5432)];

        let services = extract("host-1", &snapshot_of(vec![row]));
        assert_eq!(services[0].identity.kind, identity_kind::PACKAGE);
        assert_eq!(services[0].identity.value, "postgresql-16");
    }

    #[test]
    fn executable_is_the_last_resort_identity() {
        let mut row = software("systemd_unit", "nginx.service");
        row.executable = "/usr/sbin/nginx".to_string();
        row.listeners = vec![listener("0.0.0.0", 80)];

        let services = extract("host-1", &snapshot_of(vec![row]));
        assert_eq!(services[0].service_type, service_type::NGINX);
        assert_eq!(services[0].identity.kind, identity_kind::EXECUTABLE);
        assert_eq!(services[0].identity.value, "nginx");
    }

    #[test]
    fn platform_agents_are_excluded() {
        let mut row = software("systemd_unit", "wist-agentd.service");
        row.executable = "/usr/bin/wist-agentd".to_string();
        row.package_name = "wist-agentd".to_string();
        row.roles = vec!["agent".to_string()];

        assert!(extract("host-1", &snapshot_of(vec![row])).is_empty());
    }

    #[test]
    fn unknown_services_are_not_reported() {
        let mut row = software("argv0", "/opt/app/runner");
        row.executable = "/opt/app/runner".to_string();

        assert!(
            extract("host-1", &snapshot_of(vec![row])).is_empty(),
            "认不出来的业务进程不该被猜成关键服务"
        );
    }

    #[test]
    fn argv0_anchor_never_drives_classification() {
        // 目录名里有 postgres，但可执行名与包名都不是：不能被路径误伤。
        let mut row = software("argv0", "/opt/postgres-backup/runner");
        row.executable = "/opt/postgres-backup/runner".to_string();

        assert!(extract("host-1", &snapshot_of(vec![row])).is_empty());
    }

    #[test]
    fn port_locator_prefers_stable_public_port() {
        let mut row = software("systemd_unit", "redis.service");
        row.package_name = "redis-server".to_string();
        row.listeners = vec![
            listener("127.0.0.1", 6379),
            listener("0.0.0.0", 16379),
            listener("0.0.0.0", 40000),
        ];

        let services = extract("host-1", &snapshot_of(vec![row]));
        assert_eq!(services[0].endpoints.len(), 3);
        // 40000 在临时区间、6379 只在回环 → 选 16379。
        assert_eq!(services[0].key, "host-1::redis::16379");
    }

    #[test]
    fn key_is_stable_across_snapshot_revisions() {
        // 同一台机器、同一个服务，容器重建换了 ID、快照 revision 也变了：key 不能变。
        let mut before = software("container", "container-id-v1");
        before.package_name = "nginx".to_string();
        before.source = "image_tag".to_string();
        before.listeners = vec![listener("0.0.0.0", 80)];

        let mut after = before.clone();
        after.anchor_value = "container-id-v2".to_string();

        let left = extract("host-1", &snapshot_of(vec![before]));
        let right = extract("host-1", &later_of(vec![after]));
        assert_eq!(left.len(), 1);
        assert_eq!(right.len(), 1);
        assert_eq!(left[0].key, right[0].key, "容器重建换了 ID，key 不能变");
        assert_ne!(left[0].last_seen, right[0].last_seen);
    }

    fn later_of(rows: Vec<GovernedSoftware>) -> DiscoverySnapshot {
        let mut snapshot = snapshot_of(rows);
        snapshot.revision = 99;
        snapshot.generated_at = "2026-12-04T10:05:00Z".to_string();
        snapshot
    }

    #[test]
    fn duplicate_keys_keep_the_richer_row() {
        let mut bare = software("container", "c1");
        bare.package_name = "kafka".to_string();
        bare.source = "image_tag".to_string();
        bare.listeners = vec![listener("0.0.0.0", 9092)];

        let mut rich = bare.clone();
        rich.version = "3.7".to_string();
        rich.roles = vec!["middleware".to_string()];

        let services = extract("host-1", &snapshot_of(vec![bare, rich]));
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].version.as_deref(), Some("3.7"));
    }

    #[test]
    fn container_without_listeners_uses_image_repo_as_locator() {
        // 拿不到容器名时的回退（快照里没有对应的 container 资源）。
        let mut row = software("container", "c1");
        row.package_name = "rabbitmq".to_string();
        row.source = "image_tag".to_string();

        let services = extract("host-1", &snapshot_of(vec![row]));
        assert_eq!(services[0].key, "host-1::rabbitmq::rabbitmq");
        assert!(services[0].endpoints.is_empty());
    }

    #[test]
    fn container_without_host_ports_uses_its_deployed_name_as_locator() {
        // 内部资源：只在容器内网监听，宿主没有发布端口——用部署者写的容器名当定位符。
        let mut row = software("container", "c1");
        row.package_name = "postgres".to_string();
        row.source = "image_tag".to_string();
        row.roles = vec!["middleware".to_string()];

        let snapshot = snapshot_with_containers(
            vec![row],
            vec![container_resource("c1", "wist-field-stack-cost-pg")],
        );
        let services = extract("host-1", &snapshot);
        assert_eq!(services.len(), 1);
        assert_eq!(
            services[0].key,
            "host-1::postgres::wist-field-stack-cost-pg"
        );
        assert!(services[0].endpoints.is_empty(), "内部资源没有宿主端点");
        assert!(
            services[0]
                .evidence
                .iter()
                .any(|line| line == "container=wist-field-stack-cost-pg")
        );
    }

    #[test]
    fn same_image_without_ports_stays_separate_per_container() {
        // 同镜像多副本：没有端口时靠容器名区分，不能塔成一条。
        let mut first = software("container", "c1");
        first.package_name = "postgres".to_string();
        first.source = "image_tag".to_string();
        let mut second = software("container", "c2");
        second.package_name = "postgres".to_string();
        second.source = "image_tag".to_string();

        let snapshot = snapshot_with_containers(
            vec![first, second],
            vec![
                container_resource("c1", "wist-field-stack-pg-DEV-X4"),
                container_resource("c2", "wist-field-stack-pg-DEV-X4-atlas"),
            ],
        );
        let services = extract("host-1", &snapshot);
        assert_eq!(services.len(), 2);
        let keys: Vec<&str> = services
            .iter()
            .map(|service| service.key.as_str())
            .collect();
        assert_eq!(
            keys,
            vec![
                "host-1::postgres::wist-field-stack-pg-DEV-X4",
                "host-1::postgres::wist-field-stack-pg-DEV-X4-atlas",
            ]
        );
    }

    #[test]
    fn published_container_keeps_the_port_as_locator() {
        // 有发布端口时容器名不抢定位符：现场 key 已经按端口落了。
        let mut row = software("container", "c1");
        row.package_name = "postgres".to_string();
        row.source = "image_tag".to_string();
        row.listeners = vec![listener("127.0.0.1", 55439)];

        let snapshot =
            snapshot_with_containers(vec![row], vec![container_resource("c1", "warp-hub-dev-pg")]);
        let services = extract("host-1", &snapshot);
        assert_eq!(services[0].key, "host-1::postgres::55439");
        assert!(
            services[0]
                .evidence
                .iter()
                .any(|line| line == "container=warp-hub-dev-pg"),
            "evidence 仍要能看出是哪个容器"
        );
    }

    #[test]
    fn a_k8s_container_records_its_pod_belonging() {
        // agentd 给 pod 里的库算的凭据身份是 `pod-<ns>-<pod>`；网关只能从 evidence 得知
        // pod 归属，否则会算成 `container-<name>`，两边永远对不上。
        let mut row = software("container", "c1");
        row.package_name = "mysql".to_string();
        row.source = "image_tag".to_string();
        row.listeners = vec![listener("127.0.0.1", 3306)];

        let snapshot = snapshot_with_containers(
            vec![row],
            vec![k8s_container_resource(
                "c1",
                "mysql",
                Some("prod"),
                Some("mysql-0"),
            )],
        );
        let services = extract("host-1", &snapshot);

        assert_eq!(services.len(), 1);
        // 有发布端口时定位符不变（现场 key 不因加 evidence 而迁移）。
        assert_eq!(services[0].key, "host-1::mysql::3306");
        assert!(
            services[0]
                .evidence
                .iter()
                .any(|line| line == "k8s=prod/mysql-0"),
            "pod 归属必须进证据链：{:?}",
            services[0].evidence
        );
        assert!(
            services[0]
                .evidence
                .iter()
                .any(|line| line == "container=mysql")
        );
    }

    #[test]
    fn a_half_k8s_resource_does_not_claim_a_pod() {
        // 只有 pod 名 / 只有 namespace：都不算归属（半截信息比没有更坏）。
        for (namespace, pod) in [(None, Some("mysql-0")), (Some("prod"), None)] {
            let mut row = software("container", "c1");
            row.package_name = "mysql".to_string();
            row.source = "image_tag".to_string();
            row.listeners = vec![listener("127.0.0.1", 3306)];

            let snapshot = snapshot_with_containers(
                vec![row],
                vec![k8s_container_resource("c1", "mysql", namespace, pod)],
            );
            let services = extract("host-1", &snapshot);
            assert!(
                services[0]
                    .evidence
                    .iter()
                    .all(|line| !line.starts_with("k8s=")),
                "缺 namespace 或 pod 时不能写 k8s= 行：{:?}",
                services[0].evidence
            );
        }
    }

    #[test]
    fn jvm_main_from_executable_is_not_mistaken_for_a_service() {
        // JVM 应用的可执行名是 `java`：没有镜像/包时识别不出来，交给人工标记。
        let mut row = software("systemd_unit", "business-app.service");
        row.executable = "/usr/bin/java".to_string();

        assert!(extract("host-1", &snapshot_of(vec![row])).is_empty());
    }

    #[test]
    fn two_instances_on_different_ports_stay_separate() {
        let mut first = software("systemd_unit", "nginx-a.service");
        first.package_name = "nginx".to_string();
        first.listeners = vec![listener("0.0.0.0", 80)];

        let mut second = software("systemd_unit", "nginx-b.service");
        second.package_name = "nginx".to_string();
        second.listeners = vec![listener("0.0.0.0", 8080)];

        let services = extract("host-1", &snapshot_of(vec![first, second]));
        assert_eq!(services.len(), 2);
        let keys: Vec<&str> = services
            .iter()
            .map(|service| service.key.as_str())
            .collect();
        assert!(keys.contains(&"host-1::nginx::80"));
        assert!(keys.contains(&"host-1::nginx::8080"));
    }

    // ── 第二轮/第三轮审查补的用例 ─────────────────────────────────────────

    #[test]
    fn service_type_catalog_is_closed_unique_and_covers_every_rule() {
        use std::collections::BTreeSet;

        let unique: BTreeSet<&str> = service_type::ALL.iter().copied().collect();
        assert_eq!(unique.len(), service_type::ALL.len(), "ALL 里有重复项");
        assert!(service_type::is_known(service_type::POSTGRES));
        assert!(!service_type::is_known("Postgres"), "大小写不是已知类型");

        // 分类规则产出的每一种类型都必须在闭集里 —— 否则策略校验会拒掉一个
        // 其实能被提取出来的类型。
        for (pattern, mapped) in SERVICE_TYPE_RULES {
            assert!(
                service_type::is_known(mapped),
                "规则 {pattern:?} 映射到未知类型 {mapped:?}"
            );
        }
    }

    #[test]
    fn client_tools_never_become_key_services() {
        // `redis-cli` / `psql` / `mysql` 的可执行名里带着中间件名，它们没有监听、
        // 也不是部署单元 —— 一次临时命令不能被当成一个服务。
        for (executable, package) in [
            ("/usr/bin/redis-cli", "redis-tools"),
            ("/usr/bin/psql", "postgresql-client"),
            ("/usr/bin/mysql", "mysql-client"),
        ] {
            let mut row = software("argv0", executable);
            row.executable = executable.to_string();
            row.package_name = package.to_string();
            assert!(
                extract("host-1", &snapshot_of(vec![row])).is_empty(),
                "{executable} 不该成为关键服务"
            );
        }
    }

    #[test]
    fn package_identity_needs_a_listener_or_a_runtime_anchor() {
        // 只装了包、没在跑（也没有 unit / 容器锚点）：不是服务实例。
        let mut installed_only = software("install_root", "/usr/lib/postgresql/16");
        installed_only.package_name = "postgresql-16".to_string();
        assert!(extract("host-1", &snapshot_of(vec![installed_only])).is_empty());

        // 同一个包，但由 systemd 单元托管（没有端口也采）：它是被部署出来长期跑的。
        let mut unit = software("systemd_unit", "postgresql.service");
        unit.package_name = "postgresql-16".to_string();
        let services = extract("host-1", &snapshot_of(vec![unit]));
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].service_type, service_type::POSTGRES);
        assert_eq!(services[0].key, "host-1::postgres::postgresql.service");
    }

    #[test]
    fn image_identity_is_exempt_from_the_runtime_shape_gate() {
        // 镜像本身就是可运行的服务定义（批处理 worker 可能没有端口）。
        let mut row = software("install_root", "/opt/redis");
        row.package_name = "redis".to_string();
        row.source = "image_tag".to_string();
        let services = extract("host-1", &snapshot_of(vec![row]));
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].key, "host-1::redis::redis");
    }

    #[test]
    fn unit_name_classifies_jvm_middleware_when_the_executable_is_java() {
        // Kafka 在多数发行版里跑在 java 上：可执行名没有语义，unit 名有。
        let mut row = software("systemd_unit", "kafka.service");
        row.executable = "/usr/bin/java".to_string();
        row.listeners = vec![listener("0.0.0.0", 9092)];

        let services = extract("host-1", &snapshot_of(vec![row]));
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].service_type, service_type::KAFKA);
        assert_eq!(services[0].identity.kind, identity_kind::EXECUTABLE);
        assert_eq!(services[0].identity.value, "kafka.service");
        assert_eq!(services[0].key, "host-1::kafka::9092");
    }

    #[test]
    fn classify_handles_aliases_case_and_negative_cases() {
        for (name, expected) in [
            ("MariaDB-server", Some(service_type::MYSQL)),
            ("mysqld", Some(service_type::MYSQL)),
            ("MySQL", Some(service_type::MYSQL)),
            ("PostgreSQL-16", Some(service_type::POSTGRES)),
            ("apache2", Some(service_type::HTTPD)),
            ("httpd", Some(service_type::HTTPD)),
            ("NGINX", Some(service_type::NGINX)),
            ("varnishd", Some(service_type::VARNISH)),
            ("kafka.Kafka", Some(service_type::KAFKA)),
            ("prometheus", None),
            ("python3", None),
            (" ", None),
        ] {
            assert_eq!(classify(name).as_deref(), expected, "classify({name:?})");
        }
    }

    #[test]
    fn endpoints_are_sorted_deduped_and_zero_ports_are_dropped() {
        let mut row = software("systemd_unit", "mixed.service");
        row.package_name = "nginx".to_string();
        row.listeners = vec![
            SoftwareListener {
                protocol: "TCP".to_string(),
                bind_ip: " 0.0.0.0 ".to_string(),
                port: 80,
            },
            SoftwareListener {
                protocol: "tcp".to_string(),
                bind_ip: "0.0.0.0".to_string(),
                port: 80,
            },
            SoftwareListener {
                protocol: "udp".to_string(),
                bind_ip: "127.0.0.1".to_string(),
                port: 53,
            },
            SoftwareListener {
                protocol: "tcp".to_string(),
                bind_ip: "0.0.0.0".to_string(),
                port: 0,
            },
        ];

        let services = extract("host-1", &snapshot_of(vec![row]));
        let endpoints = &services[0].endpoints;
        assert_eq!(endpoints.len(), 2, "{endpoints:?}");
        assert_eq!(endpoints[0].port, 53);
        assert_eq!(endpoints[0].protocol, "udp");
        assert_eq!(endpoints[1].port, 80);
        assert_eq!(endpoints[1].protocol, "tcp");
        // 定位符优先取**对外**的稳定端口（53 只在回环），所以是 80 而不是 53。
        assert_eq!(services[0].key, "host-1::nginx::80");
    }

    #[test]
    fn loopback_only_service_falls_back_to_its_loopback_port() {
        let mut row = software("systemd_unit", "redis.service");
        row.package_name = "redis-server".to_string();
        row.listeners = vec![listener("127.0.0.1", 6379)];

        let services = extract("host-1", &snapshot_of(vec![row]));
        assert_eq!(services[0].key, "host-1::redis::6379");
    }

    #[test]
    fn version_is_trimmed_and_blank_becomes_none() {
        let mut row = software("systemd_unit", "postgresql.service");
        row.package_name = "postgresql-16".to_string();
        row.version = "   ".to_string();
        row.listeners = vec![listener("0.0.0.0", 5432)];
        let service =
            key_service_of("host-1", &row, "2026-12-04T00:00:00Z", None).expect("service");
        assert_eq!(service.version, None);

        row.version = " 16.4 ".to_string();
        let service =
            key_service_of("host-1", &row, "2026-12-04T00:00:00Z", None).expect("service");
        assert_eq!(service.version.as_deref(), Some("16.4"));
    }

    #[test]
    fn container_id_is_only_set_for_container_anchors() {
        let mut unit = software("systemd_unit", "redis.service");
        unit.package_name = "redis".to_string();
        unit.listeners = vec![listener("0.0.0.0", 6379)];
        let service = key_service_of("host-1", &unit, "t", None).expect("service");
        assert_eq!(service.container_id, None);

        let mut container = software("container", "abc123");
        container.package_name = "redis".to_string();
        container.source = "image_tag".to_string();
        container.listeners = vec![listener("0.0.0.0", 6379)];
        let service = key_service_of("host-1", &container, "t", None).expect("service");
        assert_eq!(service.container_id.as_deref(), Some("abc123"));
    }

    #[test]
    fn agent_role_wins_even_if_middleware_also_matches() {
        let mut row = software("systemd_unit", "node_exporter.service");
        row.package_name = "prometheus-node-exporter".to_string();
        row.roles = vec!["agent".to_string(), "middleware".to_string()];
        row.listeners = vec![listener("0.0.0.0", 9100)];
        assert!(extract("host-1", &snapshot_of(vec![row])).is_empty());
    }

    #[test]
    fn dedupe_is_deterministic_when_the_richness_ties() {
        let mut lower = software("systemd_unit", "pg-a.service");
        lower.package_name = "postgres".to_string();
        lower.listeners = vec![listener("0.0.0.0", 5432)];

        let mut upper = lower.clone();
        upper.package_name = "PostgreSQL".to_string();

        let forward = extract("host-1", &snapshot_of(vec![lower.clone(), upper.clone()]));
        let reverse = extract("host-1", &snapshot_of(vec![upper, lower]));
        assert_eq!(forward.len(), 1);
        assert_eq!(forward, reverse, "同分时结果不能随输入顺序变");
        assert_eq!(
            forward[0].identity.value, "PostgreSQL",
            "确定性 tie-break 保留字典序小的身份"
        );
    }

    #[test]
    fn extract_result_is_sorted_by_key() {
        let mut kafka = software("systemd_unit", "kafka.service");
        kafka.package_name = "kafka".to_string();
        kafka.listeners = vec![listener("0.0.0.0", 9092)];

        let mut postgres = software("systemd_unit", "postgresql.service");
        postgres.package_name = "postgres".to_string();
        postgres.listeners = vec![listener("0.0.0.0", 5432)];

        let mut redis = software("systemd_unit", "redis.service");
        redis.package_name = "redis".to_string();
        redis.listeners = vec![listener("0.0.0.0", 6379)];

        // 故意打乱输入顺序：输出必须按 key 升序。
        let services = extract("host-1", &snapshot_of(vec![redis, postgres, kafka]));
        let keys: Vec<&str> = services
            .iter()
            .map(|service| service.key.as_str())
            .collect();
        assert_eq!(
            keys,
            vec![
                "host-1::kafka::9092",
                "host-1::postgres::5432",
                "host-1::redis::6379"
            ]
        );
    }

    #[test]
    fn key_service_state_round_trips_and_tolerates_missing_optional_fields() {
        let mut row = software("systemd_unit", "postgresql.service");
        row.package_name = "postgresql-16".to_string();
        row.version = "16.4".to_string();
        row.listeners = vec![listener("0.0.0.0", 5432)];
        let service = extract("host-1", &snapshot_of(vec![row]))
            .into_iter()
            .next()
            .expect("service");

        let text = serde_json::to_string(&service).expect("serialize");
        let parsed: KeyService = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(parsed, service);

        // 状态文件向前兼容：只有必填字段也能读（网关升级后新加字段不炸旧文件）。
        let minimal: KeyService = serde_json::from_str(
            r#"{
                "key": "host-1::postgres::5432",
                "host_id": "host-1",
                "service_type": "postgres",
                "identity": { "kind": "package", "value": "postgresql-16" }
            }"#,
        )
        .expect("minimal state must deserialize");
        assert_eq!(minimal.version, None);
        assert!(minimal.endpoints.is_empty());
        assert_eq!(minimal.container_id, None);
        assert!(minimal.evidence.is_empty());
        assert_eq!(minimal.last_seen, "");
    }
}
