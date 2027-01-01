use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use ipnet::IpNet;
use serde::Deserialize;

use crate::expr::{EvalContext, ExitHealthView, Expr, ExprError, parse_proto_name};

/// Maximum number of routing rules permitted in a single [`SplitPolicy`].
pub const MAX_POLICY_RULES: usize = 2048;

/// Maximum number of exit groups permitted in a single [`SplitPolicy`].
pub const MAX_POLICY_GROUPS: usize = 256;

/// Maximum number of inline `@assert` checks permitted in a single [`SplitPolicy`].
pub const MAX_POLICY_ASSERTS: usize = 512;

/// Target action produced by evaluating a [`SplitPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAction {
    Direct,
    Block,
    Exit(String),
    Group(String),
}

impl TargetAction {
    /// Parse a target string (`"direct"`, `"block"`, `"exit:<name>"`, `"group:<name>"`).
    pub fn parse(raw: &str) -> Result<Self, PolicyError> {
        let trimmed = raw.trim();
        if trimmed == "direct" {
            return Ok(Self::Direct);
        }
        if trimmed == "block" {
            return Ok(Self::Block);
        }
        if let Some(name) = trimmed.strip_prefix("exit:") {
            let name = name.trim();
            if name.is_empty() {
                return Err(PolicyError::InvalidTarget {
                    target: raw.to_string(),
                });
            }
            return Ok(Self::Exit(name.to_string()));
        }
        if let Some(name) = trimmed.strip_prefix("group:") {
            let name = name.trim();
            if name.is_empty() {
                return Err(PolicyError::InvalidTarget {
                    target: raw.to_string(),
                });
            }
            return Ok(Self::Group(name.to_string()));
        }
        Err(PolicyError::InvalidTarget {
            target: raw.to_string(),
        })
    }
}

impl fmt::Display for TargetAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct => write!(f, "direct"),
            Self::Block => write!(f, "block"),
            Self::Exit(name) => write!(f, "exit:{name}"),
            Self::Group(name) => write!(f, "group:{name}"),
        }
    }
}

/// Strategy used by an exit-node group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GroupStrategy {
    #[default]
    Failover,
    LowestRtt,
}

/// Member entry inside an exit-node group chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupMember {
    Exit(String),
    Block,
    Direct,
}

impl GroupMember {
    fn parse(group: &str, raw: &str) -> Result<Self, PolicyError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with("group:") {
            return Err(PolicyError::InvalidGroupMember {
                group: group.to_string(),
                member: raw.to_string(),
            });
        }
        if trimmed == "block" {
            return Ok(Self::Block);
        }
        if trimmed == "direct" {
            return Ok(Self::Direct);
        }
        if let Some(name) = trimmed.strip_prefix("exit:") {
            let name = name.trim();
            if name.is_empty() {
                return Err(PolicyError::InvalidGroupMember {
                    group: group.to_string(),
                    member: raw.to_string(),
                });
            }
            return Ok(Self::Exit(name.to_string()));
        }
        Ok(Self::Exit(trimmed.to_string()))
    }
}

/// Configuration for a named exit-node group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupConfig {
    pub strategy: GroupStrategy,
    pub members: Vec<GroupMember>,
}

/// Single ordered routing rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRule {
    pub name: Option<String>,
    pub when_src: String,
    pub expr: Expr,
    pub target: TargetAction,
}

/// Inline `@assert` pre-flight test case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyAssert {
    pub name: Option<String>,
    pub host: Option<String>,
    pub device: IpAddr,
    pub dst_ip: IpAddr,
    pub port: u16,
    pub proto: u8,
    pub hour: u8,
    pub is_cn: bool,
    pub expect: TargetAction,
}

/// Outcome of evaluating a [`SplitPolicy`] against an [`EvalContext`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchOutcome {
    pub rule_index: Option<usize>,
    pub action: TargetAction,
    pub reason: &'static str,
}

/// Failure details returned when an inline `@assert` mismatches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertFailure {
    pub index: usize,
    pub name: Option<String>,
    pub expected: TargetAction,
    pub actual: TargetAction,
    pub matched_rule: Option<usize>,
}

impl fmt::Display for AssertFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(name) = &self.name {
            write!(
                f,
                "@assert[{}] ({name}) failed: expected {}, got {}",
                self.index, self.expected, self.actual
            )
        } else {
            write!(
                f,
                "@assert[{}] failed: expected {}, got {}",
                self.index, self.expected, self.actual
            )
        }
    }
}

impl std::error::Error for AssertFailure {}

/// Error returned when parsing or validating a JSONC [`SplitPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    Json(String),
    InvalidGroupName { name: String },
    EmptyGroup { name: String },
    InvalidGroupMember { group: String, member: String },
    InvalidTarget { target: String },
    UndefinedGroup { name: String },
    InvalidRuleExpr { rule_index: usize, source: ExprError },
    InvalidAssert { index: usize, details: String },
    LimitExceeded {
        kind: &'static str,
        count: usize,
        max: usize,
    },
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(msg) => write!(f, "JSONC parse error: {msg}"),
            Self::InvalidGroupName { name } => write!(f, "invalid group name '{name}'"),
            Self::EmptyGroup { name } => {
                write!(f, "exit group '{name}' must contain at least one member")
            }
            Self::InvalidGroupMember { group, member } => {
                write!(f, "invalid member '{member}' in group '{group}'")
            }
            Self::InvalidTarget { target } => {
                write!(
                    f,
                    "invalid target '{target}' (expected 'direct', 'block', 'exit:<name>', or 'group:<name>')"
                )
            }
            Self::UndefinedGroup { name } => {
                write!(f, "reference to undefined group 'group:{name}'")
            }
            Self::InvalidRuleExpr { rule_index, source } => {
                write!(f, "invalid expression in rule[{rule_index}]: {source}")
            }
            Self::InvalidAssert { index, details } => {
                write!(f, "invalid @assert[{index}]: {details}")
            }
            Self::LimitExceeded { kind, count, max } => {
                write!(f, "policy {kind} count {count} exceeds maximum {max}")
            }
        }
    }
}

impl std::error::Error for PolicyError {}

/// Strip `//` line comments outside double-quoted JSON strings.
///
/// Correctly handles `\"` and `\\` escape sequences inside string literals and
/// preserves newline characters so `serde_json` line numbers remain accurate.
pub fn strip_jsonc_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut chars = src.chars().peekable();
    let mut in_string = false;

    while let Some(ch) = chars.next() {
        if in_string {
            out.push(ch);
            if ch == '\\' {
                if let Some(escaped) = chars.next() {
                    out.push(escaped);
                }
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
            out.push(ch);
        } else if ch == '/' && matches!(chars.peek(), Some('/')) {
            // Skip until newline, preserving the newline itself.
            chars.next();
            while let Some(&next_ch) = chars.peek() {
                if next_ch == '\n' {
                    break;
                }
                chars.next();
            }
        } else {
            out.push(ch);
        }
    }

    out
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    #[serde(default)]
    groups: BTreeMap<String, RawGroup>,
    #[serde(default)]
    rules: Vec<RawRule>,
    #[serde(default)]
    default: Option<String>,
    #[serde(default)]
    ecs_client_prefix: Option<IpNet>,
    #[serde(default)]
    cn_cidrs: Option<Vec<IpNet>>,
    #[serde(default, rename = "@assert", alias = "assert")]
    asserts: Vec<RawAssert>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawGroup {
    Shorthand(Vec<String>),
    Detailed(RawGroupDetailed),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGroupDetailed {
    #[serde(default)]
    strategy: GroupStrategy,
    members: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    #[serde(default)]
    name: Option<String>,
    when: String,
    target: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawProto {
    Num(u8),
    Name(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAssert {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    device: Option<IpAddr>,
    #[serde(default)]
    dst_ip: Option<IpAddr>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    proto: Option<RawProto>,
    #[serde(default)]
    hour: Option<u8>,
    #[serde(default)]
    cn: Option<bool>,
    expect: String,
}

/// Parsed and validated split-routing policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitPolicy {
    groups: BTreeMap<String, GroupConfig>,
    rules: Vec<PolicyRule>,
    default_action: TargetAction,
    ecs_client_prefix: Option<IpNet>,
    cn_cidrs: Option<Vec<IpNet>>,
    asserts: Vec<PolicyAssert>,
}

impl SplitPolicy {
    /// Parse and validate a JSONC split-routing policy document.
    pub fn from_jsonc(src: &str) -> Result<Self, PolicyError> {
        let stripped = strip_jsonc_comments(src);
        let raw: RawPolicy =
            serde_json::from_str(&stripped).map_err(|e| PolicyError::Json(e.to_string()))?;

        if raw.groups.len() > MAX_POLICY_GROUPS {
            return Err(PolicyError::LimitExceeded {
                kind: "groups",
                count: raw.groups.len(),
                max: MAX_POLICY_GROUPS,
            });
        }
        if raw.rules.len() > MAX_POLICY_RULES {
            return Err(PolicyError::LimitExceeded {
                kind: "rules",
                count: raw.rules.len(),
                max: MAX_POLICY_RULES,
            });
        }
        if raw.asserts.len() > MAX_POLICY_ASSERTS {
            return Err(PolicyError::LimitExceeded {
                kind: "asserts",
                count: raw.asserts.len(),
                max: MAX_POLICY_ASSERTS,
            });
        }

        let mut groups = BTreeMap::new();
        for (name, raw_group) in raw.groups {
            if name.trim().is_empty() {
                return Err(PolicyError::InvalidGroupName { name });
            }
            let (strategy, raw_members) = match raw_group {
                RawGroup::Shorthand(members) => (GroupStrategy::Failover, members),
                RawGroup::Detailed(d) => (d.strategy, d.members),
            };
            if raw_members.is_empty() {
                return Err(PolicyError::EmptyGroup { name });
            }
            let mut members = Vec::with_capacity(raw_members.len());
            for m in raw_members {
                members.push(GroupMember::parse(&name, &m)?);
            }
            groups.insert(name, GroupConfig { strategy, members });
        }

        let validate_target = |action: &TargetAction| -> Result<(), PolicyError> {
            if let TargetAction::Group(group_name) = action
                && !groups.contains_key(group_name)
            {
                return Err(PolicyError::UndefinedGroup {
                    name: group_name.clone(),
                });
            }
            Ok(())
        };

        let mut rules = Vec::with_capacity(raw.rules.len());
        for (idx, raw_rule) in raw.rules.into_iter().enumerate() {
            let expr =
                Expr::parse(&raw_rule.when).map_err(|source| PolicyError::InvalidRuleExpr {
                    rule_index: idx,
                    source,
                })?;
            let target = TargetAction::parse(&raw_rule.target)?;
            validate_target(&target)?;
            rules.push(PolicyRule {
                name: raw_rule.name,
                when_src: raw_rule.when,
                expr,
                target,
            });
        }

        let default_action = match raw.default {
            Some(ref s) => {
                let action = TargetAction::parse(s)?;
                validate_target(&action)?;
                action
            }
            None => TargetAction::Direct,
        };

        let mut asserts = Vec::with_capacity(raw.asserts.len());
        for (idx, raw_assert) in raw.asserts.into_iter().enumerate() {
            let hour = raw_assert.hour.unwrap_or(12);
            if hour > 23 {
                return Err(PolicyError::InvalidAssert {
                    index: idx,
                    details: format!("hour {hour} out of range 0..=23"),
                });
            }
            let proto = match raw_assert.proto {
                None => 6,
                Some(RawProto::Num(n)) => n,
                Some(RawProto::Name(s)) => {
                    parse_proto_name(&s).ok_or_else(|| PolicyError::InvalidAssert {
                        index: idx,
                        details: format!("unknown protocol '{s}'"),
                    })?
                }
            };
            let expect = TargetAction::parse(&raw_assert.expect)?;
            validate_target(&expect)?;
            asserts.push(PolicyAssert {
                name: raw_assert.name,
                host: raw_assert.host,
                device: raw_assert
                    .device
                    .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                dst_ip: raw_assert
                    .dst_ip
                    .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                port: raw_assert.port.unwrap_or(443),
                proto,
                hour,
                is_cn: raw_assert.cn.unwrap_or(false),
                expect,
            });
        }

        Ok(Self {
            groups,
            rules,
            default_action,
            ecs_client_prefix: raw.ecs_client_prefix,
            cn_cidrs: raw.cn_cidrs,
            asserts,
        })
    }

    /// Evaluate ordered rules top-down; falls back to `default` when no rule matches.
    pub fn evaluate(&self, ctx: &EvalContext<'_>) -> MatchOutcome {
        for (idx, rule) in self.rules.iter().enumerate() {
            if rule.expr.eval(ctx) {
                return MatchOutcome {
                    rule_index: Some(idx),
                    action: rule.target.clone(),
                    reason: "rule",
                };
            }
        }
        MatchOutcome {
            rule_index: None,
            action: self.default_action.clone(),
            reason: "default",
        }
    }

    /// Evaluate ordered rules top-down against zero or more active domains
    /// associated with `dst_ip`. A rule matches if any active host matches it
    /// (or with `host: None` when `hosts` is empty).
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_hosts(
        &self,
        hosts: &[&str],
        device: IpAddr,
        dst_ip: IpAddr,
        port: u16,
        proto: u8,
        hour: u8,
        is_cn: bool,
        exit_health: &dyn ExitHealthView,
    ) -> MatchOutcome {
        if hosts.is_empty() {
            let ctx = EvalContext {
                host: None,
                device,
                dst_ip,
                port,
                proto,
                hour,
                is_cn,
                exit_health,
            };
            return self.evaluate(&ctx);
        }
        for (idx, rule) in self.rules.iter().enumerate() {
            let matched = hosts.iter().any(|&h| {
                let ctx = EvalContext {
                    host: Some(h),
                    device,
                    dst_ip,
                    port,
                    proto,
                    hour,
                    is_cn,
                    exit_health,
                };
                rule.expr.eval(&ctx)
            });
            if matched {
                return MatchOutcome {
                    rule_index: Some(idx),
                    action: rule.target.clone(),
                    reason: "rule",
                };
            }
        }
        MatchOutcome {
            rule_index: None,
            action: self.default_action.clone(),
            reason: "default",
        }
    }

    /// Verify every inline `@assert` against the policy using `health`.
    ///
    /// Returns `Ok(count)` on success or the first [`AssertFailure`] on mismatch.
    pub fn verify_asserts(&self, health: &dyn ExitHealthView) -> Result<usize, AssertFailure> {
        for (index, case) in self.asserts.iter().enumerate() {
            let ctx = EvalContext {
                host: case.host.as_deref(),
                device: case.device,
                dst_ip: case.dst_ip,
                port: case.port,
                proto: case.proto,
                hour: case.hour,
                is_cn: case.is_cn,
                exit_health: health,
            };
            let outcome = self.evaluate(&ctx);
            if outcome.action != case.expect {
                return Err(AssertFailure {
                    index,
                    name: case.name.clone(),
                    expected: case.expect.clone(),
                    actual: outcome.action,
                    matched_rule: outcome.rule_index,
                });
            }
        }
        Ok(self.asserts.len())
    }

    pub fn groups(&self) -> &BTreeMap<String, GroupConfig> {
        &self.groups
    }

    pub fn group(&self, name: &str) -> Option<&GroupConfig> {
        self.groups.get(name)
    }

    pub fn rules(&self) -> &[PolicyRule] {
        &self.rules
    }

    pub fn default_action(&self) -> &TargetAction {
        &self.default_action
    }

    pub fn ecs_client_prefix(&self) -> Option<IpNet> {
        self.ecs_client_prefix
    }

    pub fn cn_cidrs(&self) -> Option<&[IpNet]> {
        self.cn_cidrs.as_deref()
    }

    pub fn asserts(&self) -> &[PolicyAssert] {
        &self.asserts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    struct StaticHealth;
    impl ExitHealthView for StaticHealth {
        fn is_up(&self, name: &str) -> bool {
            name == "home-isp" || name == "tokyo"
        }
        fn rtt_ms(&self, name: &str) -> Option<u32> {
            match name {
                "home-isp" => Some(18),
                "tokyo" => Some(45),
                _ => None,
            }
        }
    }

    #[test]
    fn strip_jsonc_preserves_slashes_inside_strings_and_escapes() {
        let input = r#"{
  // top comment
  "url": "https://example.com//path", // trailing comment
  "escaped_quote": "say \" // not a comment\"",
  "escaped_backslash": "ends with \\" // real comment after backslash
}"#;
        let stripped = strip_jsonc_comments(input);
        let val: serde_json::Value = serde_json::from_str(&stripped).unwrap();
        assert_eq!(val["url"], "https://example.com//path");
        assert_eq!(val["escaped_quote"], "say \" // not a comment\"");
        assert_eq!(val["escaped_backslash"], "ends with \\");
    }

    #[test]
    fn policy_jsonc_parses_evaluates_top_down_and_verifies_inline_asserts() {
        let jsonc = r#"
        {
            // Exit groups with fail-closed chain and latency group
            "groups": {
                "clean-home": ["home-isp", "block"],
                "fast-asia": {
                    "strategy": "lowest-rtt",
                    "members": ["tokyo", "osaka"]
                }
            },
            // Ordered rules — first match wins
            "rules": [
                {
                    "name": "openai-evening",
                    "when": "suffix('openai.com') and hour >= 19",
                    "target": "group:clean-home"
                },
                {
                    "name": "block-ads",
                    "when": "glob('ads*.example.com')",
                    "target": "block"
                },
                {
                    "name": "cn-direct",
                    "when": "cn",
                    "target": "direct"
                }
            ],
            "default": "group:fast-asia",
            "@assert": [
                {
                    "name": "openai-uses-clean-home",
                    "host": "api.openai.com",
                    "hour": 21,
                    "cn": false,
                    "expect": "group:clean-home"
                },
                {
                    "name": "domestic-goes-direct",
                    "host": "www.example.cn",
                    "hour": 12,
                    "cn": true,
                    "expect": "direct"
                }
            ]
        }
        "#;

        let policy = SplitPolicy::from_jsonc(jsonc).unwrap();
        let health = StaticHealth;

        // Top-down evaluation checks
        let outcome = policy.evaluate(&EvalContext {
            host: Some("api.openai.com"),
            device: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(104, 18, 7, 192)),
            port: 443,
            proto: 6,
            hour: 21,
            is_cn: false,
            exit_health: &health,
        });
        assert_eq!(outcome.rule_index, Some(0));
        assert_eq!(outcome.action, TargetAction::Group("clean-home".into()));
        assert_eq!(outcome.reason, "rule");

        // Unmatched traffic falls through to default
        let fallback = policy.evaluate(&EvalContext {
            host: Some("news.ycombinator.com"),
            device: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(209, 216, 230, 207)),
            port: 443,
            proto: 6,
            hour: 14,
            is_cn: false,
            exit_health: &health,
        });
        assert_eq!(fallback.rule_index, None);
        assert_eq!(fallback.action, TargetAction::Group("fast-asia".into()));
        assert_eq!(fallback.reason, "default");

        // Passing @assert verification
        assert_eq!(policy.verify_asserts(&health), Ok(2));

        // Failing @assert returns exact index, expected, and actual
        let bad_assert_jsonc = r#"
        {
            "groups": { "clean-home": ["home-isp", "block"] },
            "rules": [
                { "when": "cn", "target": "direct" }
            ],
            "default": "group:clean-home",
            "@assert": [
                { "host": "ok.cn", "cn": true, "expect": "direct" },
                { "host": "mismatch.com", "cn": false, "expect": "block" }
            ]
        }
        "#;
        let bad_policy = SplitPolicy::from_jsonc(bad_assert_jsonc).unwrap();
        let err = bad_policy.verify_asserts(&health).unwrap_err();
        assert_eq!(err.index, 1);
        assert_eq!(err.expected, TargetAction::Block);
        assert_eq!(err.actual, TargetAction::Group("clean-home".into()));
        assert_eq!(err.matched_rule, None);

        // Undefined group reference must be rejected at parse time
        let undef_group = r#"
        {
            "groups": {},
            "rules": [
                { "when": "true", "target": "group:missing" }
            ]
        }
        "#;
        assert!(matches!(
            SplitPolicy::from_jsonc(undef_group),
            Err(PolicyError::UndefinedGroup { name }) if name == "missing"
        ));

        // Empty group chain must be rejected at parse time
        let empty_group = r#"
        {
            "groups": { "empty": [] },
            "rules": []
        }
        "#;
        assert!(matches!(
            SplitPolicy::from_jsonc(empty_group),
            Err(PolicyError::EmptyGroup { name }) if name == "empty"
        ));
    }

    #[test]
    fn split_policy_rejects_excessive_rule_count() {
        let rules: Vec<String> = (0..=MAX_POLICY_RULES)
            .map(|i| format!(r#"{{"name":"r{i}","when":"cn","target":"direct"}}"#))
            .collect();
        let json = format!(r#"{{"rules":[{}]}}"#, rules.join(","));
        let err = SplitPolicy::from_jsonc(&json).unwrap_err();
        assert!(matches!(
            err,
            PolicyError::LimitExceeded {
                kind: "rules",
                count,
                max: MAX_POLICY_RULES,
            } if count == MAX_POLICY_RULES + 1
        ));

        let groups: Vec<String> = (0..=MAX_POLICY_GROUPS)
            .map(|i| format!(r#""g{i}":["exit-{i}"]"#))
            .collect();
        let groups_json = format!(r#"{{"groups":{{{}}}}}"#, groups.join(","));
        assert!(matches!(
            SplitPolicy::from_jsonc(&groups_json),
            Err(PolicyError::LimitExceeded {
                kind: "groups",
                count,
                max: MAX_POLICY_GROUPS,
            }) if count == MAX_POLICY_GROUPS + 1
        ));

        let asserts: Vec<String> = (0..=MAX_POLICY_ASSERTS)
            .map(|_| r#"{"expect":"direct"}"#.to_string())
            .collect();
        let asserts_json = format!(r#"{{"@assert":[{}]}}"#, asserts.join(","));
        assert!(matches!(
            SplitPolicy::from_jsonc(&asserts_json),
            Err(PolicyError::LimitExceeded {
                kind: "asserts",
                count,
                max: MAX_POLICY_ASSERTS,
            }) if count == MAX_POLICY_ASSERTS + 1
        ));
    }
}
