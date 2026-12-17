//! 流记录的来源/角色词表：`traffic_role` / `instigated_by` / `initiated_direction` / `tcp_flags`。
//!
//! 这几组词是 `wist.internal_flow/v1` 与后续 `wist.host_flow/v2` / `wist.nic_flow/v2`
//! 共用的口径，集中放一处，避免三个 schema 各写一份字符串。
//!
//! 三个维度的分工（不能合并成一个字段）：
//!
//! * [`TRAFFIC_ROLES`]：**本机在连接里的位置**。`endpoint` = 连接至少一端是本机；
//!   `forwarded` = 两端都不是本机，包只是经过本机转发（routing peer / NAT 网关 /
//!   k8s Node / Docker 宿主机）；`unknown` = 无法判断（本地地址信息不可用等）。
//!   它不依赖 TCP 握手，TCP/UDP/ICMP 都能判。
//! * [`INSTIGATED_BYS`]：**谁先发起 TCP 连接（相对本机）**。只有 `traffic_role=endpoint`
//!   时有意义；`forwarded` / `unknown` 一律 `unknown`，不得因为 hook 方向是 egress
//!   就把转发流量说成 `local`。
//! * [`INITIATED_DIRECTIONS`]：**发起握手包相对被观测网卡的方向**。`in` / `out` /
//!   `unknown`；对 `forwarded` 同样有效（转发连接也有发起方向），下游「隐藏回包」用它，
//!   不必解析 `tcp_flags`。

/// 本机在连接里的位置。
pub const TRAFFIC_ROLE_ENDPOINT: &str = "endpoint";
pub const TRAFFIC_ROLE_FORWARDED: &str = "forwarded";
pub const TRAFFIC_ROLE_UNKNOWN: &str = "unknown";
pub const TRAFFIC_ROLES: &[&str] = &[
    TRAFFIC_ROLE_ENDPOINT,
    TRAFFIC_ROLE_FORWARDED,
    TRAFFIC_ROLE_UNKNOWN,
];

/// 发起方（相对本机）。仅 `traffic_role=endpoint` 时可以是 `local` / `remote`。
pub const INSTIGATED_BY_LOCAL: &str = "local";
pub const INSTIGATED_BY_REMOTE: &str = "remote";
pub const INSTIGATED_BY_UNKNOWN: &str = "unknown";
pub const INSTIGATED_BYS: &[&str] = &[
    INSTIGATED_BY_LOCAL,
    INSTIGATED_BY_REMOTE,
    INSTIGATED_BY_UNKNOWN,
];

/// 发起握手包相对被观测网卡的方向；`unknown` 表示没看到可判定的握手。
pub const INITIATED_DIRECTION_IN: &str = "in";
pub const INITIATED_DIRECTION_OUT: &str = "out";
pub const INITIATED_DIRECTION_UNKNOWN: &str = "unknown";
pub const INITIATED_DIRECTIONS: &[&str] = &[
    INITIATED_DIRECTION_IN,
    INITIATED_DIRECTION_OUT,
    INITIATED_DIRECTION_UNKNOWN,
];

/// `tcp_flags` 证据串的闭集：只记录**命中判定时那个包**的规范标志。
pub const TCP_FLAGS_SYN: &str = "syn";
pub const TCP_FLAGS_SYN_ACK: &str = "syn+ack";
pub const TCP_FLAGS_EVIDENCE: &[&str] = &[TCP_FLAGS_SYN, TCP_FLAGS_SYN_ACK];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_sets_never_alias_each_other() {
        assert_eq!(TRAFFIC_ROLES.len(), 3);
        assert_eq!(INSTIGATED_BYS.len(), 3);
        assert_eq!(INITIATED_DIRECTIONS.len(), 3);
        assert_eq!(TCP_FLAGS_EVIDENCE.len(), 2);

        // 三个 `unknown` 是不同维度的取值，但线上都是同一个字符串 `unknown`。
        assert_eq!(TRAFFIC_ROLE_UNKNOWN, INSTIGATED_BY_UNKNOWN);
        assert_eq!(INSTIGATED_BY_UNKNOWN, INITIATED_DIRECTION_UNKNOWN);

        // `forwarded` 只属于 traffic_role，不是 instigated_by / initiated_direction 的取值。
        assert!(!INSTIGATED_BYS.contains(&TRAFFIC_ROLE_FORWARDED));
        assert!(!INITIATED_DIRECTIONS.contains(&TRAFFIC_ROLE_FORWARDED));
    }
}
