//! 内网关注规则（`InternalFlow` 来源的 `target`）：语法、校验与匹配口径。
//!
//! 与 `InterfaceFlow` 的 `iface:<name>` 同一风格：`target` 是一串 `key:value` 项，
//! 用 `|` 分隔。一个 target 就是**一条规则**（稳定 `rule_id` + 关注网段 + 可选端口/网卡）：
//!
//! ```text
//! rule:internal-watch|cidr:10.0.0.0/8|cidr:192.168.0.0/16|port:22|port:445|iface:eth0
//! ```
//!
//! 语义（实现与测试按这一份口径，不在采集侧另定）：
//!
//! * **网段命中**：`src` 或 `dst` 任意一端落在任意一个 `cidr` 内（端点主机主动连内网目标、
//!   或内网目标连本机，两个方向都算命中）；
//! * **端口白名单**：`ports` 为空表示不按端口筛；非空时要求 `src_port` 或 `dst_port`
//!   任意一个在白名单内（连接的两个方向都能命中，不会只采一半）；
//!   ICMP 等无端口协议在白名单非空时**不命中**；
//! * **网卡**：`ifname` 为空表示不限定（由采集侧按本机事实选卡）；给了就只在那张卡上生效；
//! * 未命中规则的包不进内网关注采集面，也不计入公网面口径。

use std::net::IpAddr;

/// 一条规则最多关注多少个 CIDR。
pub const MAX_INTERNAL_FLOW_CIDRS: usize = 64;
/// 一条规则最多关注多少个端口。
pub const MAX_INTERNAL_FLOW_PORTS: usize = 64;
/// `rule_id` 的最大长度。
pub const INTERNAL_FLOW_RULE_ID_MAX_LEN: usize = 64;

const ITEM_RULE: &str = "rule";
const ITEM_CIDR: &str = "cidr";
const ITEM_PORT: &str = "port";
const ITEM_IFACE: &str = "iface";

/// 一个 IPv4/IPv6 CIDR（已校验：主机位必须为 0）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InternalFlowCidr {
    pub addr: IpAddr,
    pub prefix_len: u8,
}

impl InternalFlowCidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = v4_mask(self.prefix_len);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = v6_mask(self.prefix_len);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

fn v4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix_len))
    }
}

fn v6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix_len))
    }
}

/// 解析后的内网关注规则。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternalFlowTarget {
    pub rule_id: String,
    pub cidrs: Vec<InternalFlowCidr>,
    pub ports: Vec<u16>,
    pub ifname: Option<String>,
}

impl InternalFlowTarget {
    /// 这个包是否命中本规则（口径见模块文档）。
    pub fn matches(
        &self,
        src: IpAddr,
        dst: IpAddr,
        src_port: Option<u16>,
        dst_port: Option<u16>,
    ) -> bool {
        let cidr_hit = self
            .cidrs
            .iter()
            .any(|cidr| cidr.contains(src) || cidr.contains(dst));
        if !cidr_hit {
            return false;
        }
        if self.ports.is_empty() {
            return true;
        }
        match (src_port, dst_port) {
            (Some(src), Some(dst)) => self.ports.contains(&src) || self.ports.contains(&dst),
            _ => false,
        }
    }
}

/// [`parse_internal_flow_target`] 的失败原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InternalFlowTargetError {
    Empty,
    EmptyItem,
    MalformedItem,
    UnknownItem,
    MissingRule,
    DuplicateRule,
    DuplicateIface,
    InvalidRuleId,
    InvalidCidr,
    CidrHostBitsSet,
    DuplicateCidr,
    TooManyCidrs,
    MissingCidr,
    InvalidPort,
    DuplicatePort,
    TooManyPorts,
    InvalidIfname,
    ContainsWhitespace,
}

impl InternalFlowTargetError {
    /// 面向下发方的修复建议。
    pub const fn as_message(self) -> &'static str {
        match self {
            Self::Empty => "target is empty: InternalFlow needs `rule:<id>|cidr:<cidr>`",
            Self::EmptyItem => "target contains an empty `|` item",
            Self::MalformedItem => "each item must look like `key:value`",
            Self::UnknownItem => "unknown item: only `rule`, `cidr`, `port`, `iface` are supported",
            Self::MissingRule => "InternalFlow target requires `rule:<id>`",
            Self::DuplicateRule => "InternalFlow target has more than one `rule:` item",
            Self::DuplicateIface => "InternalFlow target has more than one `iface:` item",
            Self::InvalidRuleId => {
                "rule id must be 1..=64 chars of ASCII alphanumerics, `_`, `-`, `.`"
            }
            Self::InvalidCidr => {
                "`cidr:` needs an IPv4/IPv6 CIDR with an explicit prefix (e.g. 10.0.0.0/8)"
            }
            Self::CidrHostBitsSet => "CIDR has host bits set; write the network address",
            Self::DuplicateCidr => "duplicate `cidr:` item",
            Self::TooManyCidrs => "too many `cidr:` items (max 64)",
            Self::MissingCidr => "InternalFlow target requires at least one `cidr:<cidr>`",
            Self::InvalidPort => "`port:` must be an integer in 1..=65535",
            Self::DuplicatePort => "duplicate `port:` item",
            Self::TooManyPorts => "too many `port:` items (max 64)",
            Self::InvalidIfname => {
                "interface name must be 1..=15 chars of ASCII alphanumerics, `_`, `-`, `.`, `@` \
                 (not `auto`)"
            }
            Self::ContainsWhitespace => "target must not contain whitespace",
        }
    }
}

/// 解析 [`crate::work::CollectionSourceKind::InternalFlow`] 的 target。
pub fn parse_internal_flow_target(
    target: &str,
) -> Result<InternalFlowTarget, InternalFlowTargetError> {
    let target = target.trim();
    if target.is_empty() {
        return Err(InternalFlowTargetError::Empty);
    }
    if target.chars().any(char::is_whitespace) {
        return Err(InternalFlowTargetError::ContainsWhitespace);
    }

    let mut rule_id: Option<String> = None;
    let mut cidrs: Vec<InternalFlowCidr> = Vec::new();
    let mut ports: Vec<u16> = Vec::new();
    let mut ifname: Option<String> = None;

    for item in target.split('|') {
        if item.is_empty() {
            return Err(InternalFlowTargetError::EmptyItem);
        }
        let Some((key, value)) = item.split_once(':') else {
            return Err(InternalFlowTargetError::MalformedItem);
        };
        match key {
            ITEM_RULE => {
                if rule_id.is_some() {
                    return Err(InternalFlowTargetError::DuplicateRule);
                }
                if !is_valid_rule_id(value) {
                    return Err(InternalFlowTargetError::InvalidRuleId);
                }
                rule_id = Some(value.to_string());
            }
            ITEM_CIDR => {
                let cidr = parse_cidr(value)?;
                if cidrs.contains(&cidr) {
                    return Err(InternalFlowTargetError::DuplicateCidr);
                }
                if cidrs.len() >= MAX_INTERNAL_FLOW_CIDRS {
                    return Err(InternalFlowTargetError::TooManyCidrs);
                }
                cidrs.push(cidr);
            }
            ITEM_PORT => {
                let port: u16 = value
                    .parse()
                    .map_err(|_| InternalFlowTargetError::InvalidPort)?;
                if port == 0 {
                    return Err(InternalFlowTargetError::InvalidPort);
                }
                if ports.contains(&port) {
                    return Err(InternalFlowTargetError::DuplicatePort);
                }
                if ports.len() >= MAX_INTERNAL_FLOW_PORTS {
                    return Err(InternalFlowTargetError::TooManyPorts);
                }
                ports.push(port);
            }
            ITEM_IFACE => {
                if ifname.is_some() {
                    return Err(InternalFlowTargetError::DuplicateIface);
                }
                if !is_valid_ifname(value) {
                    return Err(InternalFlowTargetError::InvalidIfname);
                }
                ifname = Some(value.to_string());
            }
            _ => return Err(InternalFlowTargetError::UnknownItem),
        }
    }

    let rule_id = rule_id.ok_or(InternalFlowTargetError::MissingRule)?;
    if cidrs.is_empty() {
        return Err(InternalFlowTargetError::MissingCidr);
    }
    Ok(InternalFlowTarget {
        rule_id,
        cidrs,
        ports,
        ifname,
    })
}

fn is_valid_rule_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= INTERNAL_FLOW_RULE_ID_MAX_LEN
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
}

fn is_valid_ifname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= crate::work::IFNAME_MAX_LEN
        && !value.eq_ignore_ascii_case(crate::work::AUTO_TARGET)
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '@'))
}

fn parse_cidr(value: &str) -> Result<InternalFlowCidr, InternalFlowTargetError> {
    let Some((addr_text, prefix_text)) = value.split_once('/') else {
        return Err(InternalFlowTargetError::InvalidCidr);
    };
    let addr: IpAddr = addr_text
        .parse()
        .map_err(|_| InternalFlowTargetError::InvalidCidr)?;
    let prefix_len: u8 = prefix_text
        .parse()
        .map_err(|_| InternalFlowTargetError::InvalidCidr)?;
    match addr {
        IpAddr::V4(v4) => {
            if prefix_len > 32 {
                return Err(InternalFlowTargetError::InvalidCidr);
            }
            let mask = v4_mask(prefix_len);
            if u32::from(v4) & !mask != 0 {
                return Err(InternalFlowTargetError::CidrHostBitsSet);
            }
        }
        IpAddr::V6(v6) => {
            if prefix_len > 128 {
                return Err(InternalFlowTargetError::InvalidCidr);
            }
            let mask = v6_mask(prefix_len);
            if u128::from(v6) & !mask != 0 {
                return Err(InternalFlowTargetError::CidrHostBitsSet);
            }
        }
    }
    Ok(InternalFlowCidr { addr, prefix_len })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(text: &str) -> IpAddr {
        IpAddr::V4(text.parse::<Ipv4Addr>().expect("v4"))
    }

    #[test]
    fn parses_a_full_rule_and_normalizes_optional_parts() {
        let rule = parse_internal_flow_target(
            "rule:internal-watch|cidr:10.0.0.0/8|cidr:fd00::/8|port:22|port:445|iface:eth0",
        )
        .expect("parse");
        assert_eq!(rule.rule_id, "internal-watch");
        assert_eq!(
            rule.cidrs,
            vec![
                InternalFlowCidr {
                    addr: v4("10.0.0.0"),
                    prefix_len: 8
                },
                InternalFlowCidr {
                    addr: IpAddr::V6("fd00::".parse::<Ipv6Addr>().expect("v6")),
                    prefix_len: 8
                },
            ]
        );
        assert_eq!(rule.ports, vec![22, 445]);
        assert_eq!(rule.ifname.as_deref(), Some("eth0"));

        let minimal = parse_internal_flow_target("cidr:192.168.0.0/16|rule:r1").expect("parse");
        assert!(minimal.ports.is_empty());
        assert_eq!(minimal.ifname, None);
    }

    #[test]
    fn rejects_malformed_targets_with_a_stable_error() {
        let cases = [
            ("", InternalFlowTargetError::Empty),
            (
                "rule:r|cidr:10.0.0.0/8|",
                InternalFlowTargetError::EmptyItem,
            ),
            (
                "rule:r|cidr:10.0.0.0/8|oops",
                InternalFlowTargetError::MalformedItem,
            ),
            (
                "rule:r|cidr:10.0.0.0/8|bogus:1",
                InternalFlowTargetError::UnknownItem,
            ),
            ("cidr:10.0.0.0/8", InternalFlowTargetError::MissingRule),
            (
                "rule:a|rule:b|cidr:10.0.0.0/8",
                InternalFlowTargetError::DuplicateRule,
            ),
            ("rule:r", InternalFlowTargetError::MissingCidr),
            (
                "rule:r|cidr:10.0.0.1/8",
                InternalFlowTargetError::CidrHostBitsSet,
            ),
            (
                "rule:r|cidr:10.0.0.0/33",
                InternalFlowTargetError::InvalidCidr,
            ),
            ("rule:r|cidr:10.0.0.0", InternalFlowTargetError::InvalidCidr),
            (
                "rule:r|cidr:10.0.0.0/8|cidr:10.0.0.0/8",
                InternalFlowTargetError::DuplicateCidr,
            ),
            (
                "rule:r|cidr:10.0.0.0/8|port:0",
                InternalFlowTargetError::InvalidPort,
            ),
            (
                "rule:r|cidr:10.0.0.0/8|port:70000",
                InternalFlowTargetError::InvalidPort,
            ),
            (
                "rule:r|cidr:10.0.0.0/8|port:22|port:22",
                InternalFlowTargetError::DuplicatePort,
            ),
            (
                "rule:r|cidr:10.0.0.0/8|iface:auto",
                InternalFlowTargetError::InvalidIfname,
            ),
            (
                "rule:r|cidr:10.0.0.0/8|iface:eth0|iface:eth1",
                InternalFlowTargetError::DuplicateIface,
            ),
            (
                " rule:r | cidr:10.0.0.0/8",
                InternalFlowTargetError::ContainsWhitespace,
            ),
            (
                "rule:bad/id|cidr:10.0.0.0/8",
                InternalFlowTargetError::InvalidRuleId,
            ),
        ];
        for (target, expected) in cases {
            assert_eq!(
                parse_internal_flow_target(target),
                Err(expected),
                "{target:?}"
            );
        }
    }

    #[test]
    fn cidr_and_port_matching_is_direction_independent_and_either_side() {
        let rule =
            parse_internal_flow_target("rule:r|cidr:10.0.0.0/8|cidr:fd00::/8|port:22|port:445")
                .expect("parse");
        // 本机主动连内网目标：dst 命中 CIDR、dst_port 命中白名单。
        assert!(rule.matches(v4("192.168.1.5"), v4("10.0.0.20"), Some(50123), Some(22)));
        // 反方向回包：src 命中 CIDR、src_port 命中白名单。
        assert!(rule.matches(v4("10.0.0.20"), v4("192.168.1.5"), Some(22), Some(50123)));
        // IPv6 关注网段同样按任一端命中。
        let v6 = IpAddr::V6("fd00::2".parse::<Ipv6Addr>().expect("v6"));
        assert!(rule.matches(v6, v6, Some(445), Some(40000)));
        // 端口不在白名单：不命中。
        assert!(!rule.matches(v4("10.0.0.1"), v4("10.0.0.2"), Some(50000), Some(443)));
        // 两端都不在关注网段：不命中（即使端口命中）。
        assert!(!rule.matches(v4("172.16.0.1"), v4("172.16.0.2"), Some(50000), Some(22)));
        // ICMP 没有端口：白名单非空时不命中。
        assert!(!rule.matches(v4("10.0.0.1"), v4("10.0.0.2"), None, None));

        // 没配端口 = 不按端口筛（含 ICMP）。
        let no_ports = parse_internal_flow_target("rule:r|cidr:10.0.0.0/8").expect("parse");
        assert!(no_ports.matches(v4("10.0.0.1"), v4("10.0.0.2"), None, None));
        assert!(no_ports.matches(v4("10.0.0.1"), v4("10.0.0.2"), Some(1), Some(2)));
    }

    #[test]
    fn prefix_zero_and_full_prefix_boundaries_are_handled() {
        let any4 = parse_internal_flow_target("rule:r|cidr:0.0.0.0/0").expect("parse");
        assert!(any4.matches(v4("1.2.3.4"), v4("5.6.7.8"), None, None));
        let host = parse_internal_flow_target("rule:r|cidr:10.1.2.3/32").expect("parse");
        assert!(host.matches(v4("10.1.2.3"), v4("10.1.2.4"), None, None));
        assert!(!host.matches(v4("10.1.2.4"), v4("10.1.2.5"), None, None));
        let any6 = parse_internal_flow_target("rule:r|cidr:::/0").expect("parse");
        let a = IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().expect("v6"));
        let b = IpAddr::V6("2001:db8::2".parse::<Ipv6Addr>().expect("v6"));
        assert!(any6.matches(a, b, None, None));
        // 规则里的 CIDR 族与地址族不同不命中（v6 CIDR 不匹配 v4 地址）。
        assert!(!any6.matches(v4("1.2.3.4"), v4("5.6.7.8"), None, None));
    }
}
