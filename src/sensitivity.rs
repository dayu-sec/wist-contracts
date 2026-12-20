//! 采集敏感度两维模型与策略档推导（D9）。
//!
//! 两维是**输入**：`impact_scope`（共有/组织/个人，限制递增）与 `exploitability`
//! （无法应用/高成本应用/低成本应用，危害递增）。策略档 `policy_tier`
//! （`open < internal < restricted < strict`）是**派生值**，不另存为第三份真源。
//!
//! 具体保留期/读取/脱敏/落点参数在知识库 `sensitivity-policy.toml`
//! （随知识库包按 `catalog_version` 生效），本模块只固定闭集、优先级与 3×3 映射。

/// 影响主体 / 数据属于谁：`shared` < `organization` < `individual`。
pub mod impact_scope {
    pub const SHARED: &str = "shared";
    pub const ORGANIZATION: &str = "organization";
    pub const INDIVIDUAL: &str = "individual";
    pub const ALL: &[&str] = &[SHARED, ORGANIZATION, INDIVIDUAL];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value)
    }

    /// 限制严格度：越大越严。
    pub fn rank(value: &str) -> u8 {
        match value {
            SHARED => 0,
            ORGANIZATION => 1,
            INDIVIDUAL => 2,
            _ => 1,
        }
    }

    /// 混合内容取最严（更广的主体优先）；未知值按保守默认 `organization`。
    pub fn tighter(a: &str, b: &str) -> &'static str {
        let a = if is_valid(a) { a } else { ORGANIZATION };
        let b = if is_valid(b) { b } else { ORGANIZATION };
        if rank(a) >= rank(b) {
            static_of(a)
        } else {
            static_of(b)
        }
    }

    fn static_of(value: &str) -> &'static str {
        match value {
            SHARED => SHARED,
            INDIVIDUAL => INDIVIDUAL,
            _ => ORGANIZATION,
        }
    }
}

/// 可利用性：`unusable` < `high_cost` < `low_cost`（危害递增到「低成本应用」）。
pub mod exploitability {
    pub const UNUSABLE: &str = "unusable";
    pub const HIGH_COST: &str = "high_cost";
    pub const LOW_COST: &str = "low_cost";
    pub const ALL: &[&str] = &[UNUSABLE, HIGH_COST, LOW_COST];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value)
    }

    pub fn rank(value: &str) -> u8 {
        match value {
            UNUSABLE => 0,
            HIGH_COST => 1,
            LOW_COST => 2,
            _ => 1,
        }
    }

    /// 混合内容取最严（更易利用优先）；未知值按保守默认 `high_cost`。
    pub fn tighter(a: &str, b: &str) -> &'static str {
        let a = if is_valid(a) { a } else { HIGH_COST };
        let b = if is_valid(b) { b } else { HIGH_COST };
        if rank(a) >= rank(b) {
            static_of(a)
        } else {
            static_of(b)
        }
    }

    fn static_of(value: &str) -> &'static str {
        match value {
            UNUSABLE => UNUSABLE,
            LOW_COST => LOW_COST,
            _ => HIGH_COST,
        }
    }
}

/// 策略档：`open` < `internal` < `restricted` < `strict`（越后越严）。
pub mod policy_tier {
    pub const OPEN: &str = "open";
    pub const INTERNAL: &str = "internal";
    pub const RESTRICTED: &str = "restricted";
    pub const STRICT: &str = "strict";
    pub const ALL: &[&str] = &[OPEN, INTERNAL, RESTRICTED, STRICT];

    pub fn is_valid(value: &str) -> bool {
        ALL.contains(&value)
    }

    pub fn rank(value: &str) -> u8 {
        match value {
            OPEN => 0,
            INTERNAL => 1,
            RESTRICTED => 2,
            STRICT => 3,
            _ => 3,
        }
    }

    /// 收紧到更严的档（租户覆盖只能收紧）。
    pub fn tighter(a: &str, b: &str) -> &'static str {
        let a = if is_valid(a) { a } else { STRICT };
        let b = if is_valid(b) { b } else { STRICT };
        if rank(a) >= rank(b) {
            static_of(a)
        } else {
            static_of(b)
        }
    }

    fn static_of(value: &str) -> &'static str {
        match value {
            OPEN => OPEN,
            INTERNAL => INTERNAL,
            RESTRICTED => RESTRICTED,
            _ => STRICT,
        }
    }
}

/// 可引用的脱敏规则组名闭集（通用脱敏由数据面执行；采集侧只硬编码密钥禁采，D9/D11）。
pub const REDACTION_GROUPS: [&str; 4] =
    ["none", "secrets_basic", "secrets_strict", "identity_hash"];

/// 缺字段的旧面/旧数据按保守默认 `(organization, high_cost)`（D9）。
pub const CONSERVATIVE_IMPACT_SCOPE: &str = impact_scope::ORGANIZATION;
pub const CONSERVATIVE_EXPLOITABILITY: &str = exploitability::HIGH_COST;

/// 缺字段 / 未知的两维落到保守默认（D9：`organization` / `high_cost`，
/// 即派生档至少 `restricted`）；整档未知则落到最严 `strict`。
pub fn normalize_impact_scope(value: &str) -> &'static str {
    match value {
        impact_scope::SHARED => impact_scope::SHARED,
        impact_scope::ORGANIZATION => impact_scope::ORGANIZATION,
        impact_scope::INDIVIDUAL => impact_scope::INDIVIDUAL,
        _ => CONSERVATIVE_IMPACT_SCOPE,
    }
}

/// 单独归一化可利用性；缺字段/未知按保守默认 `high_cost`。
pub fn normalize_exploitability(value: &str) -> &'static str {
    match value {
        exploitability::UNUSABLE => exploitability::UNUSABLE,
        exploitability::HIGH_COST => exploitability::HIGH_COST,
        exploitability::LOW_COST => exploitability::LOW_COST,
        _ => CONSERVATIVE_EXPLOITABILITY,
    }
}

/// 两维 → 策略档（3×3 映射；与 `sensitivity-policy.toml` 的 `[severity]` 表一致）。
pub fn derive_policy_tier(impact: &str, exploitability: &str) -> &'static str {
    let impact = if impact_scope::is_valid(impact) {
        impact
    } else {
        CONSERVATIVE_IMPACT_SCOPE
    };
    let exploitability = if self::exploitability::is_valid(exploitability) {
        exploitability
    } else {
        CONSERVATIVE_EXPLOITABILITY
    };
    match (impact, exploitability) {
        (impact_scope::SHARED, self::exploitability::UNUSABLE) => policy_tier::OPEN,
        (impact_scope::SHARED, self::exploitability::HIGH_COST) => policy_tier::INTERNAL,
        (impact_scope::SHARED, self::exploitability::LOW_COST) => policy_tier::RESTRICTED,
        (impact_scope::ORGANIZATION, self::exploitability::UNUSABLE) => policy_tier::INTERNAL,
        (impact_scope::ORGANIZATION, self::exploitability::HIGH_COST) => policy_tier::RESTRICTED,
        (impact_scope::ORGANIZATION, self::exploitability::LOW_COST) => policy_tier::STRICT,
        (impact_scope::INDIVIDUAL, self::exploitability::UNUSABLE) => policy_tier::RESTRICTED,
        _ => policy_tier::STRICT,
    }
}

/// 面默认两维 + 单元更严两维 → 有效两维（混合内容取最严）。
pub fn effective_dims(
    family_impact: &str,
    family_exploitability: &str,
    unit_impact: &str,
    unit_exploitability: &str,
) -> (&'static str, &'static str) {
    let family_impact = normalize_impact_scope(family_impact);
    let family_exploitability = normalize_exploitability(family_exploitability);
    // 单元缺声明（空） = 不收紧（沿用面值）；有声明则按闭集归一，
    // 非法值落到保守默认而不是静默忽略（避免拼写错误把档位放宽）。
    let unit_impact = if unit_impact.trim().is_empty() {
        family_impact
    } else {
        normalize_impact_scope(unit_impact)
    };
    let unit_exploitability = if unit_exploitability.trim().is_empty() {
        family_exploitability
    } else {
        normalize_exploitability(unit_exploitability)
    };
    (
        impact_scope::tighter(family_impact, unit_impact),
        exploitability::tighter(family_exploitability, unit_exploitability),
    )
}

/// 调查/证据旧 6 档 → 两维的粗粒度单向映射（仅展示/检索，不替换证据服务判定）。
pub fn legacy_6_to_two_dims(legacy: &str) -> Option<(&'static str, &'static str)> {
    Some(match legacy.trim().to_ascii_lowercase().as_str() {
        "metrics" => (impact_scope::SHARED, exploitability::UNUSABLE),
        "paths" => (impact_scope::ORGANIZATION, exploitability::HIGH_COST),
        "commandlines" | "command_lines" => (impact_scope::ORGANIZATION, exploitability::LOW_COST),
        "identities" => (impact_scope::INDIVIDUAL, exploitability::HIGH_COST),
        "secret_metadata" => (impact_scope::INDIVIDUAL, exploitability::LOW_COST),
        "security_posture" => (impact_scope::INDIVIDUAL, exploitability::LOW_COST),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_3x3_grid_is_monotonic_along_both_axes() {
        let impacts = impact_scope::ALL;
        let exploits = exploitability::ALL;
        let mut previous_row: Vec<u8> = Vec::new();
        for impact in impacts {
            let row: Vec<u8> = exploits
                .iter()
                .map(|exploit| policy_tier::rank(derive_policy_tier(impact, exploit)))
                .collect();
            for pair in row.windows(2) {
                assert!(pair[0] <= pair[1], "exploitability 递增时策略档不得变宽");
            }
            if !previous_row.is_empty() {
                for (a, b) in previous_row.iter().zip(row.iter()) {
                    assert!(a <= b, "impact_scope 递增时策略档不得变宽");
                }
            }
            previous_row = row;
        }
        assert_eq!(derive_policy_tier("shared", "unusable"), policy_tier::OPEN);
        assert_eq!(
            derive_policy_tier("organization", "high_cost"),
            policy_tier::RESTRICTED
        );
        assert_eq!(
            derive_policy_tier("individual", "low_cost"),
            policy_tier::STRICT
        );
    }

    #[test]
    fn unknown_or_missing_dimensions_fall_back_to_the_conservative_default() {
        assert_eq!(normalize_impact_scope(""), impact_scope::ORGANIZATION);
        assert_eq!(normalize_impact_scope("shared"), impact_scope::SHARED);
        assert_eq!(
            effective_dims("", "", "individual", "unusable"),
            (impact_scope::INDIVIDUAL, exploitability::HIGH_COST)
        );
        assert_eq!(
            effective_dims("shared", "unusable", "", ""),
            (impact_scope::SHARED, exploitability::UNUSABLE)
        );
        assert_eq!(
            derive_policy_tier("bogus", "bogus"),
            derive_policy_tier("organization", "high_cost")
        );
        assert_eq!(derive_policy_tier("shared", "unusable"), policy_tier::OPEN);
        // 混合内容取最严。
        assert_eq!(
            effective_dims("shared", "unusable", "individual", "low_cost"),
            (impact_scope::INDIVIDUAL, exploitability::LOW_COST)
        );
    }

    #[test]
    fn legacy_six_bands_map_one_way_to_the_two_dimensions() {
        for (legacy, expected) in [
            ("metrics", ("shared", "unusable")),
            ("paths", ("organization", "high_cost")),
            ("commandlines", ("organization", "low_cost")),
            ("identities", ("individual", "high_cost")),
            ("secret_metadata", ("individual", "low_cost")),
            ("security_posture", ("individual", "low_cost")),
        ] {
            assert_eq!(legacy_6_to_two_dims(legacy), Some(expected), "{legacy}");
        }
        assert_eq!(legacy_6_to_two_dims("unknown"), None);
    }

    #[test]
    fn tiers_only_tighten() {
        assert_eq!(
            policy_tier::tighter(policy_tier::OPEN, policy_tier::STRICT),
            policy_tier::STRICT
        );
        assert_eq!(
            policy_tier::tighter(policy_tier::RESTRICTED, policy_tier::INTERNAL),
            policy_tier::RESTRICTED
        );
        assert_eq!(
            policy_tier::tighter("bogus", policy_tier::OPEN),
            policy_tier::STRICT
        );
        assert_eq!(
            policy_tier::tighter(policy_tier::OPEN, ""),
            policy_tier::STRICT
        );
    }

    #[test]
    fn closed_sets_are_exact_and_ordered() {
        assert_eq!(impact_scope::ALL, &["shared", "organization", "individual"]);
        assert_eq!(exploitability::ALL, &["unusable", "high_cost", "low_cost"]);
        assert_eq!(
            policy_tier::ALL,
            &["open", "internal", "restricted", "strict"]
        );
        for (index, value) in impact_scope::ALL.iter().enumerate() {
            assert_eq!(impact_scope::rank(value), index as u8);
        }
        for (index, value) in exploitability::ALL.iter().enumerate() {
            assert_eq!(exploitability::rank(value), index as u8);
        }
        for (index, value) in policy_tier::ALL.iter().enumerate() {
            assert_eq!(policy_tier::rank(value), index as u8);
        }
        assert!(!impact_scope::is_valid("Shared"));
        assert!(!exploitability::is_valid("low-cost"));
        assert!(!policy_tier::is_valid("open "));
        // 未知值在 rank / tighter 上也按保守方向处理（不变宽）。
        assert_eq!(
            impact_scope::rank("bogus"),
            impact_scope::rank(impact_scope::ORGANIZATION)
        );
        assert_eq!(
            exploitability::rank("bogus"),
            exploitability::rank(exploitability::HIGH_COST)
        );
        assert_eq!(
            policy_tier::rank("bogus"),
            policy_tier::rank(policy_tier::STRICT)
        );
        assert_eq!(
            impact_scope::tighter("bogus", "shared"),
            impact_scope::ORGANIZATION
        );
        assert_eq!(
            exploitability::tighter("bogus", "unusable"),
            exploitability::HIGH_COST
        );
    }

    #[test]
    fn unit_declarations_never_loosen_the_family_and_unknown_units_are_conservative() {
        // 面为 shared/unusable（最宽），单元声明非法值不能被静默忽略成 shared，
        // 而应落到保守默认 organization/high_cost。
        assert_eq!(
            effective_dims("shared", "unusable", "bogus", "bogus"),
            (impact_scope::ORGANIZATION, exploitability::HIGH_COST)
        );
        // 面对 individual/low_cost 时，任何单元值都不能让它变宽。
        assert_eq!(
            effective_dims("individual", "low_cost", "shared", "unusable"),
            (impact_scope::INDIVIDUAL, exploitability::LOW_COST)
        );
        // 空白单元声明按“未声明”处理。
        assert_eq!(
            effective_dims("shared", "unusable", "  ", "  "),
            (impact_scope::SHARED, exploitability::UNUSABLE)
        );
    }

    #[test]
    fn legacy_mapping_tolerates_case_and_whitespace_but_rejects_unknown() {
        assert_eq!(
            legacy_6_to_two_dims(" Secret_Metadata "),
            Some((impact_scope::INDIVIDUAL, exploitability::LOW_COST))
        );
        assert_eq!(
            legacy_6_to_two_dims("COMMAND_LINES"),
            Some((impact_scope::ORGANIZATION, exploitability::LOW_COST))
        );
        assert_eq!(legacy_6_to_two_dims("nope"), None);
        assert_eq!(legacy_6_to_two_dims(""), None);
    }
}
