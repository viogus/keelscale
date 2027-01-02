use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

#[cfg(target_os = "linux")]
use super::dns::imp;
use super::*;
use super::{dumped_route_to_v4_entry, dumped_route_to_v6_entry, ordered_rule_specs};
use crate::{HostDns, HostRoutes};

#[test]
fn resolvectl_dns_argv_exact() {
    let ns = [Ipv4Addr::new(100, 100, 100, 100), Ipv4Addr::new(8, 8, 8, 8)];
    assert_eq!(
        resolvectl_dns_argv("tailscale0", &ns),
        vec![
            "--no-ask-password",
            "dns",
            "tailscale0",
            "100.100.100.100",
            "8.8.8.8",
        ]
    );
}

#[test]
fn resolvectl_default_route_argv_exact() {
    assert_eq!(
        resolvectl_default_route_argv("tailscale0", false),
        vec!["--no-ask-password", "default-route", "tailscale0", "false"]
    );
    assert_eq!(
        resolvectl_default_route_argv("tailscale0", true),
        vec!["--no-ask-password", "default-route", "tailscale0", "true"]
    );
}

#[test]
fn resolvectl_domain_argv_exact() {
    let domains = ["ts.net".to_owned(), "example.com".to_owned()];
    assert_eq!(
        resolvectl_domain_argv("tailscale0", &domains),
        vec![
            "--no-ask-password",
            "domain",
            "tailscale0",
            "ts.net",
            "example.com",
        ]
    );
}

#[test]
fn resolvectl_revert_argv_exact() {
    assert_eq!(
        resolvectl_revert_argv("tailscale0"),
        vec!["--no-ask-password", "revert", "tailscale0"]
    );
}

#[test]
fn exit_node_lan_suppression_policy_matrix() {
    assert!(should_suppress_main_non_default(false, false));
    assert!(should_suppress_main_non_default(false, true));
    assert!(!should_suppress_main_non_default(true, false));
    assert!(!should_suppress_main_non_default(true, true));
}

#[cfg(target_os = "linux")]
#[test]
fn sysctl_flag_disabled_and_host_ipv6_enabled_check() {
    let dir = std::env::temp_dir();
    let pid = std::process::id();
    let p_one = dir.join(format!("keelscale-sysctl-1-{pid}"));
    let p_zero = dir.join(format!("keelscale-sysctl-0-{pid}"));
    let p_missing = dir.join(format!("keelscale-sysctl-missing-{pid}"));
    std::fs::write(&p_one, " 1 \n").unwrap();
    std::fs::write(&p_zero, "0\n").unwrap();
    drop(std::fs::remove_file(&p_missing));

    assert!(imp::sysctl_flag_disabled(p_one.to_str().unwrap()));
    assert!(!imp::sysctl_flag_disabled(p_zero.to_str().unwrap()));
    assert!(!imp::sysctl_flag_disabled(p_missing.to_str().unwrap()));

    drop(std::fs::remove_file(&p_one));
    drop(std::fs::remove_file(&p_zero));

    let kernel_expected = std::path::Path::new("/proc/net/if_inet6").exists();
    assert_eq!(imp::kernel_ipv6_enabled(), kernel_expected);
    let iface_expected =
        kernel_expected && !imp::sysctl_flag_disabled("/proc/sys/net/ipv6/conf/lo/disable_ipv6");
    assert_eq!(imp::iface_ipv6_enabled("lo"), iface_expected);
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Op {
    IfIndex(String),
    LinkSetUp(u32),
    ListIfAddrsV4(u32),
    ListIfAddrsV6(u32),
    FlushTable(IpFamily, u32),
    ListTableRoutes(IpFamily, u32),
    PruneStale(IpFamily, u32),
    RouteReplace(u32, IpPrefix, RouteAction),
    RouteDel(u32, IpPrefix, RouteAction),
    AddrReplaceV4(u32, Ipv4Net),
    AddrDelV4(u32, Ipv4Net),
    AddrReplaceV6(u32, Ipv6Net),
    AddrDelV6(u32, Ipv6Net),
    ListRules(IpFamily),
    RuleAdd(FibRuleSpec),
    RuleDel(FibRuleSpec),
    LinkDel(String),
}

#[derive(Clone, Copy)]
struct StaticProbe {
    kernel_v6: bool,
    iface_v6: bool,
}

impl SysProbe for StaticProbe {
    fn kernel_ipv6_enabled(&self) -> bool {
        self.kernel_v6
    }

    fn iface_ipv6_enabled(&self, _if_name: &str) -> bool {
        self.iface_v6
    }
}

type RouteFailHook = Box<dyn Fn(usize, &IpPrefix, &RouteAction) -> bool + Send>;
type RuleFailHook = Box<dyn Fn(usize, &FibRuleSpec) -> bool + Send>;
type ListRulesFailHook = Box<dyn Fn(usize, IpFamily) -> bool + Send>;
type RuleAddMutateHook = Box<dyn Fn(usize, &FibRuleSpec, &mut Vec<FibRule>) + Send>;

#[derive(Default)]
struct FakeState {
    if_indices: BTreeMap<String, u32>,
    links_down: Vec<u32>,
    routes: Vec<(IpFamily, u32, IpPrefix, RouteAction)>,
    addrs_v4: Vec<(u32, Ipv4Net)>,
    addrs_v6: Vec<(u32, Ipv6Net)>,
    rules: Vec<FibRule>,
    ops: Vec<Op>,
    fail_link_set_up: bool,
    fail_list_if_addrs_v4: bool,
    fail_list_if_addrs_v6: bool,
    fail_route_replace: Option<RouteFailHook>,
    fail_route_replace_ack: Option<RouteFailHook>,
    fail_route_del: Option<RouteFailHook>,
    fail_route_del_ack: Option<RouteFailHook>,
    fail_addr_replace_v4: bool,
    fail_addr_replace_v4_ack: bool,
    fail_addr_del_v4: bool,
    fail_addr_replace_v6: bool,
    fail_addr_replace_v6_ack: bool,
    fail_addr_del_v6: bool,
    fail_rule_add: Option<RuleFailHook>,
    fail_rule_add_ack: Option<RuleFailHook>,
    fail_rule_del: Option<RuleFailHook>,
    fail_rule_del_ack: Option<RuleFailHook>,
    on_rule_add: Option<RuleAddMutateHook>,
    fail_list_rules: bool,
    fail_list_rules_if: Option<ListRulesFailHook>,
    v4_rules_unsupported: bool,
    v6_rules_unsupported: bool,
    fail_flush_table: Option<IpFamily>,
    fail_list_table_routes: Option<IpFamily>,
    fail_prune: bool,
    prune_collateral_del: Option<IpPrefix>,
    route_replace_calls: usize,
    route_del_calls: usize,
    rule_add_calls: usize,
    rule_del_calls: usize,
    list_rules_calls: usize,
}

#[derive(Clone, Default)]
struct FakeBackend(Arc<Mutex<FakeState>>);

impl FakeBackend {
    fn with_iface(if_name: &str, idx: u32) -> Self {
        let b = Self::default();
        b.0.lock()
            .unwrap()
            .if_indices
            .insert(if_name.to_owned(), idx);
        b
    }

    fn ops(&self) -> Vec<Op> {
        self.0.lock().unwrap().ops.clone()
    }

    fn clear_ops(&self) {
        self.0.lock().unwrap().ops.clear();
    }

    fn routes_in_table(&self, table: u32) -> Vec<(IpPrefix, RouteAction)> {
        self.0
            .lock()
            .unwrap()
            .routes
            .iter()
            .filter(|(_, t, _, _)| *t == table)
            .map(|(_, _, p, a)| (*p, *a))
            .collect()
    }

    fn rules(&self) -> Vec<FibRule> {
        self.0.lock().unwrap().rules.clone()
    }

    fn addrs_v4(&self) -> Vec<(u32, Ipv4Net)> {
        self.0.lock().unwrap().addrs_v4.clone()
    }

    fn addrs_v6(&self) -> Vec<(u32, Ipv6Net)> {
        self.0.lock().unwrap().addrs_v6.clone()
    }

    fn push_rule_from_spec(rules: &mut Vec<FibRule>, spec: &FibRuleSpec) {
        rules.push(FibRule {
            family: spec.family,
            priority: spec.priority,
            action: spec.action,
            table: spec.table.unwrap_or(0),
            fwmark: spec.fwmark.map(|(m, _)| m),
            fwmask: spec.fwmark.map(|(_, mask)| mask),
            suppress_prefixlen: spec.suppress_prefixlen,
            has_selectors: false,
        });
    }
}

fn canon(prefix: IpPrefix) -> IpPrefix {
    match prefix {
        IpPrefix::V4(n) => IpPrefix::V4(n.trunc()),
        IpPrefix::V6(n) => IpPrefix::V6(n.trunc()),
    }
}

fn prefix_family(prefix: IpPrefix) -> IpFamily {
    match prefix {
        IpPrefix::V4(_) => IpFamily::V4,
        IpPrefix::V6(_) => IpFamily::V6,
    }
}

impl NetlinkBackend for FakeBackend {
    fn if_index(&mut self, if_name: &str) -> Result<u32, HostNetError> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(Op::IfIndex(if_name.to_owned()));
        st.if_indices
            .get(if_name)
            .copied()
            .ok_or_else(|| HostNetError::Route(format!("missing iface {if_name}")))
    }

    fn link_set_up(&mut self, if_index: u32) -> Result<(), HostNetError> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(Op::LinkSetUp(if_index));
        if st.fail_link_set_up || !st.if_indices.values().any(|&i| i == if_index) {
            return Err(HostNetError::Route(format!(
                "injected link_set_up failure on {if_index}"
            )));
        }
        st.links_down.retain(|&i| i != if_index);
        Ok(())
    }

    fn list_if_addrs_v4(&mut self, if_index: u32) -> Result<Vec<Ipv4Net>, HostNetError> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(Op::ListIfAddrsV4(if_index));
        if st.fail_list_if_addrs_v4 {
            return Err(HostNetError::Route(format!(
                "injected list_if_addrs_v4 failure on {if_index}"
            )));
        }
        Ok(st
            .addrs_v4
            .iter()
            .filter_map(|(i, n)| (*i == if_index).then_some(*n))
            .collect())
    }

    fn list_if_addrs_v6(&mut self, if_index: u32) -> Result<Vec<Ipv6Net>, HostNetError> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(Op::ListIfAddrsV6(if_index));
        if st.fail_list_if_addrs_v6 {
            return Err(HostNetError::Route(format!(
                "injected list_if_addrs_v6 failure on {if_index}"
            )));
        }
        Ok(st
            .addrs_v6
            .iter()
            .filter_map(|(i, n)| (*i == if_index).then_some(*n))
            .collect())
    }

    fn addr_replace_v4(&mut self, if_index: u32, net: Ipv4Net) -> Result<(), HostNetError> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(Op::AddrReplaceV4(if_index, net));
        if st.fail_addr_replace_v4 {
            return Err(HostNetError::Route(format!(
                "injected addr_replace_v4 failure for {net} on {if_index}"
            )));
        }
        if !st.addrs_v4.contains(&(if_index, net)) {
            st.addrs_v4.push((if_index, net));
        }
        if st.fail_addr_replace_v4_ack {
            return Err(HostNetError::Route(format!(
                "injected addr_replace_v4 ACK failure for {net} on {if_index}"
            )));
        }
        Ok(())
    }

    fn addr_del_v4(&mut self, if_index: u32, net: Ipv4Net) -> Result<(), HostNetError> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(Op::AddrDelV4(if_index, net));
        if st.fail_addr_del_v4 {
            return Err(HostNetError::Route(format!(
                "injected addr_del_v4 failure for {net} on {if_index}"
            )));
        }
        let had_any = st.addrs_v4.iter().any(|(i, _)| *i == if_index);
        st.addrs_v4.retain(|(i, n)| !(*i == if_index && *n == net));
        let has_any = st.addrs_v4.iter().any(|(i, _)| *i == if_index);
        if had_any && !has_any {
            // Model Linux kernel `fib_inetaddr_event(NETDEV_DOWN)`: removing the last IPv4
            // address on `if_index` purges all IPv4 routes whose `oif == if_index`.
            st.routes.retain(|(f, _, _, a)| {
                !(*f == IpFamily::V4 && *a == RouteAction::Unicast { oif: if_index })
            });
        }
        Ok(())
    }

    fn route_replace(
        &mut self,
        table: u32,
        prefix: IpPrefix,
        action: RouteAction,
    ) -> Result<(), HostNetError> {
        let mut st = self.0.lock().unwrap();
        let prefix = canon(prefix);
        st.ops.push(Op::RouteReplace(table, prefix, action));
        let call_idx = st.route_replace_calls;
        st.route_replace_calls += 1;
        if st
            .fail_route_replace
            .as_ref()
            .is_some_and(|pred| pred(call_idx, &prefix, &action))
        {
            return Err(HostNetError::Route(format!(
                "injected route_replace failure at {call_idx} for {prefix:?}"
            )));
        }
        if let RouteAction::Unicast { oif } = action
            && st.links_down.contains(&oif)
        {
            return Err(HostNetError::Route(format!(
                "ENETDOWN: interface {oif} is down"
            )));
        }
        let fam = prefix_family(prefix);
        if let Some(slot) = st
            .routes
            .iter_mut()
            .find(|(f, t, p, _)| *f == fam && *t == table && *p == prefix)
        {
            slot.3 = action;
        } else {
            st.routes.push((fam, table, prefix, action));
        }
        if st
            .fail_route_replace_ack
            .as_ref()
            .is_some_and(|pred| pred(call_idx, &prefix, &action))
        {
            return Err(HostNetError::Route(format!(
                "injected route_replace ACK failure at {call_idx} for {prefix:?}"
            )));
        }
        Ok(())
    }

    fn route_del(
        &mut self,
        table: u32,
        prefix: IpPrefix,
        action: RouteAction,
    ) -> Result<(), HostNetError> {
        let mut st = self.0.lock().unwrap();
        let prefix = canon(prefix);
        st.ops.push(Op::RouteDel(table, prefix, action));
        let call_idx = st.route_del_calls;
        st.route_del_calls += 1;
        if st
            .fail_route_del
            .as_ref()
            .is_some_and(|pred| pred(call_idx, &prefix, &action))
        {
            return Err(HostNetError::Route(format!(
                "injected route_del failure at {call_idx} for {prefix:?}"
            )));
        }
        let fam = prefix_family(prefix);
        st.routes
            .retain(|(f, t, p, a)| !(*f == fam && *t == table && *p == prefix && *a == action));
        if st
            .fail_route_del_ack
            .as_ref()
            .is_some_and(|pred| pred(call_idx, &prefix, &action))
        {
            return Err(HostNetError::Route(format!(
                "injected route_del ACK failure at {call_idx} for {prefix:?}"
            )));
        }
        Ok(())
    }

    fn route_flush_table(&mut self, family: IpFamily, table: u32) -> Result<(), HostNetError> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(Op::FlushTable(family, table));
        if st.fail_flush_table == Some(family) {
            return Err(HostNetError::Route(format!(
                "injected route_flush_table failure for {family:?} table {table}"
            )));
        }
        st.routes
            .retain(|(f, t, _, _)| !(*f == family && *t == table));
        Ok(())
    }

    fn list_table_routes(
        &mut self,
        family: IpFamily,
        table: u32,
    ) -> Result<Vec<DumpedRoute>, HostNetError> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(Op::ListTableRoutes(family, table));
        if st.fail_list_table_routes == Some(family) {
            return Err(HostNetError::Route(format!(
                "injected list_table_routes failure for {family:?}"
            )));
        }
        let non_unicast_oif = (family == IpFamily::V6).then_some(1);
        let priority = match family {
            IpFamily::V4 => Some(0),
            IpFamily::V6 => Some(IP6_RT_PRIO_USER),
        };
        Ok(st
            .routes
            .iter()
            .filter(|(f, t, _, _)| *f == family && *t == table)
            .map(|(_, _, prefix, action)| {
                let (dst_len, dst_bytes) = prefix.truncated_dst_bytes();
                let (route_type, oif) = match action {
                    RouteAction::Unicast { oif } => (RTN_UNICAST, Some(*oif)),
                    RouteAction::Throw => (RTN_THROW, non_unicast_oif),
                    RouteAction::Blackhole => (RTN_BLACKHOLE, non_unicast_oif),
                };
                DumpedRoute {
                    family,
                    dst_len,
                    src_len: 0,
                    tos: 0,
                    table,
                    route_type,
                    dst: (dst_len > 0).then_some(dst_bytes),
                    src: None,
                    oif,
                    gateway: None,
                    via: None,
                    multipath: None,
                    priority,
                    nh_id: None,
                    has_extra_nexthop: false,
                }
            })
            .collect())
    }

    fn route_prune_stale(
        &mut self,
        family: IpFamily,
        table: u32,
        keep: &[(IpPrefix, RouteAction)],
    ) -> Result<(), HostNetError> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(Op::PruneStale(family, table));
        if let Some(victim) = st.prune_collateral_del {
            let victim = canon(victim);
            if let Some(pos) = st
                .routes
                .iter()
                .position(|(f, t, p, _)| *f == family && *t == table && *p == victim)
            {
                st.routes.remove(pos);
            }
        }
        if st.fail_prune {
            return Err(HostNetError::Route(
                "injected route_prune_stale failure".to_owned(),
            ));
        }
        st.routes.retain(|(f, t, prefix, action)| {
            if *f != family || *t != table {
                return true;
            }
            keep.iter()
                .any(|(kp, ka)| canon(*kp) == *prefix && ka == action)
        });
        Ok(())
    }

    fn addr_replace_v6(&mut self, if_index: u32, net: Ipv6Net) -> Result<(), HostNetError> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(Op::AddrReplaceV6(if_index, net));
        if st.fail_addr_replace_v6 {
            return Err(HostNetError::Route(format!(
                "injected addr_replace_v6 failure for {net} on {if_index}"
            )));
        }
        if !st.addrs_v6.contains(&(if_index, net)) {
            st.addrs_v6.push((if_index, net));
        }
        if st.fail_addr_replace_v6_ack {
            return Err(HostNetError::Route(format!(
                "injected addr_replace_v6 ACK failure for {net} on {if_index}"
            )));
        }
        Ok(())
    }

    fn addr_del_v6(&mut self, if_index: u32, net: Ipv6Net) -> Result<(), HostNetError> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(Op::AddrDelV6(if_index, net));
        if st.fail_addr_del_v6 {
            return Err(HostNetError::Route(format!(
                "injected addr_del_v6 failure for {net} on {if_index}"
            )));
        }
        st.addrs_v6.retain(|(i, n)| !(*i == if_index && *n == net));
        Ok(())
    }

    fn list_rules(&mut self, family: IpFamily) -> Result<RuleDump, HostNetError> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(Op::ListRules(family));
        let call_idx = st.list_rules_calls;
        st.list_rules_calls += 1;
        if st.fail_list_rules
            || st
                .fail_list_rules_if
                .as_ref()
                .is_some_and(|pred| pred(call_idx, family))
        {
            return Err(HostNetError::Route(
                "injected list_rules failure".to_owned(),
            ));
        }
        if (family == IpFamily::V4 && st.v4_rules_unsupported)
            || (family == IpFamily::V6 && st.v6_rules_unsupported)
        {
            return Ok(RuleDump::Unsupported);
        }
        Ok(RuleDump::Supported(
            st.rules
                .iter()
                .filter(|r| r.family == family)
                .cloned()
                .collect(),
        ))
    }

    fn rule_add(&mut self, spec: &FibRuleSpec) -> Result<bool, HostNetError> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(Op::RuleAdd(*spec));
        let call_idx = st.rule_add_calls;
        st.rule_add_calls += 1;
        if st
            .fail_rule_add
            .as_ref()
            .is_some_and(|pred| pred(call_idx, spec))
        {
            return Err(HostNetError::Route(format!(
                "injected rule_add failure for prio {}",
                spec.priority
            )));
        }
        if st.rules.iter().any(|r| r.matches(spec)) {
            return Ok(false);
        }
        Self::push_rule_from_spec(&mut st.rules, spec);
        if let Some(hook) = st.on_rule_add.take() {
            hook(call_idx, spec, &mut st.rules);
            st.on_rule_add = Some(hook);
        }
        if st
            .fail_rule_add_ack
            .as_ref()
            .is_some_and(|pred| pred(call_idx, spec))
        {
            return Err(HostNetError::Route(format!(
                "injected rule_add ACK failure for prio {}",
                spec.priority
            )));
        }
        Ok(true)
    }

    fn rule_del(&mut self, spec: &FibRuleSpec) -> Result<(), HostNetError> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(Op::RuleDel(*spec));
        let call_idx = st.rule_del_calls;
        st.rule_del_calls += 1;
        if st
            .fail_rule_del
            .as_ref()
            .is_some_and(|pred| pred(call_idx, spec))
        {
            return Err(HostNetError::Route(format!(
                "injected rule_del failure for prio {}",
                spec.priority
            )));
        }
        if let Some(pos) = st.rules.iter().position(|r| r.wildcard_matches(spec)) {
            st.rules.remove(pos);
        }
        if st
            .fail_rule_del_ack
            .as_ref()
            .is_some_and(|pred| pred(call_idx, spec))
        {
            return Err(HostNetError::Route(format!(
                "injected rule_del ACK failure for prio {}",
                spec.priority
            )));
        }
        Ok(())
    }

    fn link_del(&mut self, if_name: &str) -> Result<(), HostNetError> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(Op::LinkDel(if_name.to_owned()));
        st.if_indices.remove(if_name);
        Ok(())
    }
}

fn base_routes() -> HostRoutes {
    HostRoutes {
        if_name: "keel0".to_owned(),
        self_v4: "100.64.0.1/32".parse().unwrap(),
        routed: vec!["100.64.0.2/32".parse().unwrap()],
        self_v6: Some("fd7a:115c:a1e0::1/128".parse().unwrap()),
        routed_v6: vec!["fd7a:115c:a1e0::2/128".parse().unwrap()],
        local_subnets: Vec::new(),
        local_subnets_v6: Vec::new(),
        exit_node_allow_lan_access: false,
        exit_node_configured: false,
    }
}

#[test]
fn normal_v4_v6_apply_diff_update_and_strict_teardown() {
    let backend = FakeBackend::with_iface("keel0", 7);
    let probe = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    let mut core = LinuxHostNetCore::new(backend.clone(), probe);

    // First apply prunes stale table 5280 routes after install and sets up rules.
    core.apply_routes(&base_routes()).unwrap();
    assert_eq!(
        backend.routes_in_table(5280),
        vec![
            (
                IpPrefix::V4("100.64.0.2/32".parse().unwrap()),
                RouteAction::Unicast { oif: 7 }
            ),
            (
                IpPrefix::V6("fd7a:115c:a1e0::2/128".parse().unwrap()),
                RouteAction::Unicast { oif: 7 }
            ),
        ]
    );
    assert!(
        backend
            .rules()
            .iter()
            .any(|r| r.matches(&rule_suppress_main(IpFamily::V4)))
    );
    assert!(
        backend
            .rules()
            .iter()
            .any(|r| r.matches(&rule_lookup_table(IpFamily::V4)))
    );
    assert!(
        backend
            .rules()
            .iter()
            .any(|r| r.matches(&rule_suppress_main(IpFamily::V6)))
    );
    assert!(
        backend
            .rules()
            .iter()
            .any(|r| r.matches(&rule_lookup_table(IpFamily::V6)))
    );

    // Diff update swaps peer .2 for peer .3 without deleting kept routes.
    backend.clear_ops();
    let mut r2 = base_routes();
    r2.routed = vec!["100.64.0.3/32".parse().unwrap()];
    r2.routed_v6 = vec!["fd7a:115c:a1e0::3/128".parse().unwrap()];
    core.apply_routes(&r2).unwrap();
    assert_eq!(
        backend.routes_in_table(5280),
        vec![
            (
                IpPrefix::V4("100.64.0.3/32".parse().unwrap()),
                RouteAction::Unicast { oif: 7 }
            ),
            (
                IpPrefix::V6("fd7a:115c:a1e0::3/128".parse().unwrap()),
                RouteAction::Unicast { oif: 7 }
            ),
        ]
    );

    // Strict teardown order in non-exit mode: only active rules (`5265 -> 5260 -> 5245 -> 5240`)
    // are deleted BEFORE any route del or table flush, without issuing blind wildcard deletes
    // for absent `5267`/`5266` priorities.
    backend.clear_ops();
    core.teardown_routes();
    assert!(backend.routes_in_table(5280).is_empty());
    assert!(backend.rules().is_empty());

    let ops = backend.ops();
    assert!(!ops.iter().any(|o| matches!(
        o,
        Op::RuleDel(s) if s.priority == 5267 || s.priority == 5266
    )));
    let v4_rule_pos: Vec<usize> = [5265u32, 5260, 5245, 5240]
        .iter()
        .map(|&prio| {
            ops.iter()
                .position(|o| matches!(o, Op::RuleDel(s) if s.family == IpFamily::V4 && s.priority == prio))
                .unwrap()
        })
        .collect();
    assert!(
        v4_rule_pos.windows(2).all(|w| w[0] < w[1]),
        "v4 del order: {ops:?}"
    );
    let v4_route_del_pos = ops
        .iter()
        .position(|o| matches!(o, Op::RouteDel(5280, IpPrefix::V4(_), _)))
        .unwrap();
    let v4_flush_pos = ops
        .iter()
        .position(|o| matches!(o, Op::FlushTable(IpFamily::V4, 5280)))
        .unwrap();
    assert!(*v4_rule_pos.last().unwrap() < v4_route_del_pos);
    assert!(v4_route_del_pos < v4_flush_pos);

    let v6_rule_pos: Vec<usize> = [5265u32, 5260, 5245, 5240]
        .iter()
        .map(|&prio| {
            ops.iter()
                .position(|o| matches!(o, Op::RuleDel(s) if s.family == IpFamily::V6 && s.priority == prio))
                .unwrap()
        })
        .collect();
    assert!(
        v6_rule_pos.windows(2).all(|w| w[0] < w[1]),
        "v6 del order: {ops:?}"
    );
    let v6_route_del_pos = ops
        .iter()
        .position(|o| matches!(o, Op::RouteDel(5280, IpPrefix::V6(_), _)))
        .unwrap();
    let v6_flush_pos = ops
        .iter()
        .position(|o| matches!(o, Op::FlushTable(IpFamily::V6, 5280)))
        .unwrap();
    assert!(*v6_rule_pos.last().unwrap() < v6_route_del_pos);
    assert!(v6_route_del_pos < v6_flush_pos);

    // Exit-mode strict teardown order: `5267 -> 5266 -> 5265 -> 5245 -> 5240` BEFORE any route del
    // or flush, without issuing a blind wildcard delete for absent `5260`.
    let mut exit = r2;
    exit.routed.push("0.0.0.0/0".parse().unwrap());
    exit.exit_node_allow_lan_access = false;
    core.apply_routes(&exit).unwrap();
    backend.clear_ops();
    core.teardown_routes();
    assert!(backend.routes_in_table(5280).is_empty());
    assert!(backend.rules().is_empty());

    let exit_ops = backend.ops();
    assert!(
        !exit_ops
            .iter()
            .any(|o| matches!(o, Op::RuleDel(s) if s.priority == 5260))
    );
    for fam in [IpFamily::V4, IpFamily::V6] {
        let fam_pos: Vec<usize> = [5267u32, 5266, 5265, 5245, 5240]
            .iter()
            .map(|&prio| {
                exit_ops
                    .iter()
                    .position(
                        |o| matches!(o, Op::RuleDel(s) if s.family == fam && s.priority == prio),
                    )
                    .unwrap()
            })
            .collect();
        assert!(
            fam_pos.windows(2).all(|w| w[0] < w[1]),
            "{fam:?} exit del order: {exit_ops:?}"
        );
        let route_del_pos = exit_ops
            .iter()
            .position(|o| match fam {
                IpFamily::V4 => matches!(o, Op::RouteDel(5280, IpPrefix::V4(_), _)),
                IpFamily::V6 => matches!(o, Op::RouteDel(5280, IpPrefix::V6(_), _)),
            })
            .unwrap();
        let flush_pos = exit_ops
            .iter()
            .position(|o| matches!(o, Op::FlushTable(f, 5280) if *f == fam))
            .unwrap();
        assert!(*fam_pos.last().unwrap() < route_del_pos);
        assert!(route_del_pos < flush_pos);
    }
}

#[test]
fn exit_node_lan_throw_blackhole_and_allow_lan_toggle() {
    let backend = FakeBackend::with_iface("keel0", 5);
    let mut core = LinuxHostNetCore::new(
        backend.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: true,
        },
    );

    let mut exit_no_lan = base_routes();
    exit_no_lan.routed = vec![
        "100.64.0.2/32".parse().unwrap(),
        "0.0.0.0/0".parse().unwrap(),
    ];
    // Non-canonical host bits in local_subnets must be truncated and deduplicated before netlink!
    exit_no_lan.local_subnets = vec![
        "192.168.10.55/24".parse().unwrap(),
        "192.168.10.0/24".parse().unwrap(),
    ];
    exit_no_lan.local_subnets_v6 = vec!["fd00:10::5/64".parse().unwrap()];
    exit_no_lan.exit_node_allow_lan_access = false;

    core.apply_routes(&exit_no_lan).unwrap();
    let routes = backend.routes_in_table(5280);
    assert!(routes.contains(&(
        IpPrefix::V4("0.0.0.0/1".parse().unwrap()),
        RouteAction::Unicast { oif: 5 }
    )));
    assert!(routes.contains(&(
        IpPrefix::V4("128.0.0.0/1".parse().unwrap()),
        RouteAction::Unicast { oif: 5 }
    )));
    assert!(routes.contains(&(
        IpPrefix::V4("192.168.10.0/24".parse().unwrap()),
        RouteAction::Throw
    )));
    assert!(routes.contains(&(
        IpPrefix::V6("fd00:10::/64".parse().unwrap()),
        RouteAction::Throw
    )));
    assert!(routes.contains(&(
        IpPrefix::V6("::/1".parse().unwrap()),
        RouteAction::Blackhole
    )));
    assert!(routes.contains(&(
        IpPrefix::V6("8000::/1".parse().unwrap()),
        RouteAction::Blackhole
    )));

    // Both v4 and v6 should have post-table 5266/5267 instead of 5260.
    let rules = backend.rules();
    for fam in [IpFamily::V4, IpFamily::V6] {
        assert!(!rules.iter().any(|r| r.matches(&rule_suppress_main(fam))));
        assert!(
            rules
                .iter()
                .any(|r| r.matches(&rule_post_table_suppress_main(fam)))
        );
        assert!(
            rules
                .iter()
                .any(|r| r.matches(&rule_post_table_unreachable(fam)))
        );
    }

    // Now toggle allow_lan_access = true -> rule 5260 stays ABSENT (TunnelVision protection),
    // post-table 5266/5267 stay active, and table 5280 gains RFC 1918 + link-local + local_subnets
    // `throw` routes (falling through to 5266). Leaving exit mode completely removes throws/5266/5267
    // and restores non-exit rule 5260.
    let mut exit_allow_lan = exit_no_lan;
    exit_allow_lan.exit_node_allow_lan_access = true;
    core.apply_routes(&exit_allow_lan).unwrap();
    let rules2 = backend.rules();
    for fam in [IpFamily::V4, IpFamily::V6] {
        assert!(!rules2.iter().any(|r| r.matches(&rule_suppress_main(fam))));
        assert!(
            rules2
                .iter()
                .any(|r| r.matches(&rule_post_table_suppress_main(fam)))
        );
        assert!(
            rules2
                .iter()
                .any(|r| r.matches(&rule_post_table_unreachable(fam)))
        );
    }
    let routes2 = backend.routes_in_table(5280);
    for expected_throw in [
        IpPrefix::V4("10.0.0.0/8".parse().unwrap()),
        IpPrefix::V4("172.16.0.0/12".parse().unwrap()),
        IpPrefix::V4("192.168.0.0/16".parse().unwrap()),
        IpPrefix::V4("169.254.0.0/16".parse().unwrap()),
        IpPrefix::V4("192.168.10.0/24".parse().unwrap()),
        IpPrefix::V6("fe80::/10".parse().unwrap()),
        IpPrefix::V6("fd00:10::/64".parse().unwrap()),
    ] {
        assert!(
            routes2.contains(&(expected_throw, RouteAction::Throw)),
            "missing allow-LAN throw route {expected_throw:?} in {routes2:?}"
        );
    }

    // Leaving exit mode completely clears all throw/blackhole routes and restores non-exit 5260.
    core.apply_routes(&base_routes()).unwrap();
    let rules3 = backend.rules();
    for fam in [IpFamily::V4, IpFamily::V6] {
        assert!(rules3.iter().any(|r| r.matches(&rule_suppress_main(fam))));
        assert!(
            !rules3
                .iter()
                .any(|r| r.matches(&rule_post_table_suppress_main(fam)))
        );
        assert!(
            !rules3
                .iter()
                .any(|r| r.matches(&rule_post_table_unreachable(fam)))
        );
    }
    assert!(
        !backend
            .routes_in_table(5280)
            .iter()
            .any(|(_, a)| matches!(a, RouteAction::Throw))
    );
}

#[test]
fn exit_node_configured_kill_switch_before_exit_default_arrives() {
    let backend = FakeBackend::with_iface("keel0", 5);
    let mut core = LinuxHostNetCore::new(
        backend.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: false,
        },
    );
    let mut r = base_routes();
    r.exit_node_configured = true;
    r.exit_node_allow_lan_access = false;
    core.apply_routes(&r).unwrap();

    let routes = backend.routes_in_table(5280);
    assert!(routes.contains(&(
        IpPrefix::V4("0.0.0.0/1".parse().unwrap()),
        RouteAction::Unicast { oif: 5 }
    )));
    assert!(routes.contains(&(
        IpPrefix::V4("128.0.0.0/1".parse().unwrap()),
        RouteAction::Unicast { oif: 5 }
    )));
    assert!(routes.contains(&(
        IpPrefix::V6("::/1".parse().unwrap()),
        RouteAction::Blackhole
    )));
    assert!(routes.contains(&(
        IpPrefix::V6("8000::/1".parse().unwrap()),
        RouteAction::Blackhole
    )));
}

#[test]
fn legacy_cleanup_dedup_preserves_selector_rules_and_first_apply_cleans_orphans() {
    let backend = FakeBackend::with_iface("keel0", 3);
    {
        let mut st = backend.0.lock().unwrap();
        // Stale crashed route in table 5280.
        st.routes.push((
            IpFamily::V4,
            5280,
            IpPrefix::V4("10.1.0.0/16".parse().unwrap()),
            RouteAction::Unicast { oif: 99 },
        ));
        // Orphaned v6 exit rules from crashed predecessor.
        FakeBackend::push_rule_from_spec(
            &mut st.rules,
            &rule_post_table_suppress_main(IpFamily::V6),
        );
        FakeBackend::push_rule_from_spec(&mut st.rules, &rule_post_table_unreachable(IpFamily::V6));
        // Legacy 5280 & 5290 v4 rules + duplicate 5260 rules.
        FakeBackend::push_rule_from_spec(&mut st.rules, &legacy_rule_suppress_main(IpFamily::V4));
        FakeBackend::push_rule_from_spec(&mut st.rules, &legacy_rule_lookup_table(IpFamily::V4));
        FakeBackend::push_rule_from_spec(&mut st.rules, &rule_suppress_main(IpFamily::V4));
        FakeBackend::push_rule_from_spec(&mut st.rules, &rule_suppress_main(IpFamily::V4));
        // Unrelated admin rule at prio 5260 WITH iif selector (`has_selectors = true`): MUST be preserved!
        st.rules.push(FibRule {
            family: IpFamily::V4,
            priority: 5260,
            action: FR_ACT_TO_TBL,
            table: RT_TABLE_MAIN,
            fwmark: None,
            fwmask: None,
            suppress_prefixlen: Some(0),
            has_selectors: true,
        });
    }

    let mut core = LinuxHostNetCore::new(
        backend.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: false,
        },
    );
    let mut r = base_routes();
    r.routed_v6.clear();
    core.apply_routes(&r).unwrap();

    let routes = backend.routes_in_table(5280);
    assert!(
        !routes
            .iter()
            .any(|(p, _)| *p == IpPrefix::V4("10.1.0.0/16".parse().unwrap()))
    );

    let rules = backend.rules();
    assert!(
        !rules
            .iter()
            .any(|r| r.matches(&legacy_rule_suppress_main(IpFamily::V4)))
    );
    assert!(
        !rules
            .iter()
            .any(|r| r.matches(&legacy_rule_lookup_table(IpFamily::V4)))
    );
    assert_eq!(
        rules
            .iter()
            .filter(|r| r.matches(&rule_suppress_main(IpFamily::V4)))
            .count(),
        1
    );
    // Unrelated admin rule with selector at 5260 must remain untouched!
    assert!(rules.iter().any(|r| r.priority == 5260 && r.has_selectors));
    // Orphaned v6 rules cleaned on first_apply when no v6 exit/routes active!
    assert!(!rules.iter().any(|r| r.family == IpFamily::V6));
}

#[test]
fn rollback_restores_overwritten_throw_and_dev_routes_and_v6_rules_on_failures() {
    // Case 1: Mid-way v4 dev route failure restores an overwritten `throw` route on the same prefix.
    let backend = FakeBackend::with_iface("keel0", 5);
    let mut core = LinuxHostNetCore::new(
        backend.clone(),
        StaticProbe {
            kernel_v6: false,
            iface_v6: false,
        },
    );
    let mut s1 = base_routes();
    s1.routed = vec!["0.0.0.0/0".parse().unwrap()];
    s1.local_subnets = vec!["10.20.0.0/24".parse().unwrap()];
    core.apply_routes(&s1).unwrap();

    {
        let target = IpPrefix::V4("10.99.0.0/24".parse().unwrap());
        let mut st = backend.0.lock().unwrap();
        st.fail_route_replace = Some(Box::new(move |_, p, _| *p == target));
    }
    let mut s2 = base_routes();
    // Moves 10.20.0.0/24 from throw -> dev, then fails on 10.99.0.0/24 dev.
    s2.routed = vec![
        "10.20.0.0/24".parse().unwrap(),
        "10.99.0.0/24".parse().unwrap(),
        "0.0.0.0/0".parse().unwrap(),
    ];
    s2.local_subnets = vec![];
    assert!(core.apply_routes(&s2).is_err());
    assert!(backend.routes_in_table(5280).contains(&(
        IpPrefix::V4("10.20.0.0/24".parse().unwrap()),
        RouteAction::Throw
    )));

    // Case 2: Mid-way v4 throw failure restores an overwritten dev route back to Unicast.
    {
        let mut st = backend.0.lock().unwrap();
        st.fail_route_replace = None;
    }
    let mut s3 = base_routes();
    s3.routed = vec![
        "0.0.0.0/0".parse().unwrap(),
        "10.30.0.0/24".parse().unwrap(),
    ];
    core.apply_routes(&s3).unwrap();
    {
        let mut st = backend.0.lock().unwrap();
        st.fail_route_replace = Some(Box::new(|_, p, a| {
            *p == IpPrefix::V4("10.40.0.0/24".parse().unwrap()) && *a == RouteAction::Throw
        }));
    }
    let mut s4 = base_routes();
    s4.routed = vec!["0.0.0.0/0".parse().unwrap()];
    s4.local_subnets = vec![
        "10.30.0.0/24".parse().unwrap(),
        "10.40.0.0/24".parse().unwrap(),
    ];
    assert!(core.apply_routes(&s4).is_err());
    assert!(backend.routes_in_table(5280).contains(&(
        IpPrefix::V4("10.30.0.0/24".parse().unwrap()),
        RouteAction::Unicast { oif: 5 }
    )));

    // Case 3: v4 rule failure restores prior v6 `suppress_main` mode + rolls back newly added routes.
    let b3 = FakeBackend::with_iface("keel0", 5);
    let mut c3 = LinuxHostNetCore::new(
        b3.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: true,
        },
    );
    c3.apply_routes(&base_routes()).unwrap();
    assert!(
        b3.rules()
            .iter()
            .any(|r| r.matches(&rule_suppress_main(IpFamily::V6)))
    );

    {
        let mut st = b3.0.lock().unwrap();
        st.fail_rule_add = Some(Box::new(|_, s| {
            s.family == IpFamily::V4 && s.priority == 5266
        }));
    }
    let mut e3 = base_routes();
    e3.routed = vec!["0.0.0.0/0".parse().unwrap()];
    assert!(c3.apply_routes(&e3).is_err());
    // Prior v6 mode (`5260` present, `5266`/`5267` absent) must be restored!
    let r3 = b3.rules();
    assert!(
        r3.iter()
            .any(|r| r.matches(&rule_suppress_main(IpFamily::V6)))
    );
    assert!(
        !r3.iter()
            .any(|r| r.matches(&rule_post_table_suppress_main(IpFamily::V6)))
    );
    assert!(
        !b3.routes_in_table(5280)
            .iter()
            .any(|(p, _)| *p == IpPrefix::V6("::/1".parse().unwrap()))
    );

    // Case 4: v6 exit rule failure rolls back new v6 blackhole and v4 routes.
    let b4 = FakeBackend::with_iface("keel0", 5);
    let mut c4 = LinuxHostNetCore::new(
        b4.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: false,
        },
    );
    {
        let mut st = b4.0.lock().unwrap();
        st.fail_rule_add = Some(Box::new(|_, s| {
            s.family == IpFamily::V6 && s.priority == 5265
        }));
    }
    let mut e4 = base_routes();
    e4.routed = vec!["0.0.0.0/0".parse().unwrap()];
    assert!(c4.apply_routes(&e4).is_err());
    assert!(b4.routes_in_table(5280).is_empty());

    // Case 5: Mid-way rule_add/rule_del failure inside ensure_policy_rules leaves existing 5260 intact.
    let b5 = FakeBackend::with_iface("keel0", 5);
    let mut c5 = LinuxHostNetCore::new(
        b5.clone(),
        StaticProbe {
            kernel_v6: false,
            iface_v6: false,
        },
    );
    c5.apply_routes(&base_routes()).unwrap();
    {
        let mut st = b5.0.lock().unwrap();
        st.fail_rule_add = Some(Box::new(|_, s| {
            s.family == IpFamily::V4 && s.priority == 5267
        }));
    }
    let mut e5 = base_routes();
    e5.routed = vec!["0.0.0.0/0".parse().unwrap()];
    assert!(c5.apply_routes(&e5).is_err());
    assert!(
        b5.rules()
            .iter()
            .any(|r| r.matches(&rule_suppress_main(IpFamily::V4)))
    );
    assert!(
        !b5.rules()
            .iter()
            .any(|r| r.matches(&rule_post_table_suppress_main(IpFamily::V4)))
    );
}

#[test]
fn if_index_change_reinstalls_routes_onto_new_index() {
    let backend = FakeBackend::with_iface("keel0", 7);
    let mut core = LinuxHostNetCore::new(
        backend.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: true,
        },
    );
    core.apply_routes(&base_routes()).unwrap();

    // Simulate kernel interface recreation under the same name with a new ifindex.
    backend
        .0
        .lock()
        .unwrap()
        .if_indices
        .insert("keel0".to_owned(), 19);
    backend.clear_ops();
    core.apply_routes(&base_routes()).unwrap();

    let routes = backend.routes_in_table(5280);
    assert_eq!(
        routes,
        vec![
            (
                IpPrefix::V4("100.64.0.2/32".parse().unwrap()),
                RouteAction::Unicast { oif: 19 }
            ),
            (
                IpPrefix::V6("fd7a:115c:a1e0::2/128".parse().unwrap()),
                RouteAction::Unicast { oif: 19 }
            ),
        ]
    );
}

#[test]
fn list_rules_error_fails_closed() {
    let backend = FakeBackend::with_iface("keel0", 7);
    backend.0.lock().unwrap().fail_list_rules = true;
    let mut core = LinuxHostNetCore::new(
        backend.clone(),
        StaticProbe {
            kernel_v6: false,
            iface_v6: false,
        },
    );
    assert!(core.apply_routes(&base_routes()).is_err());
    assert!(backend.routes_in_table(5280).is_empty());
}

#[test]
fn delete_policy_rules_wildcard_preserves_admin_selector_rules() {
    // 1. `count == 0` guard: admin selector rules at priorities with 0 Keelscale rules must
    // never trigger wildcard `rule_del` during `first_apply` cleanup or `teardown_routes`.
    let backend = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = backend.0.lock().unwrap();
        for (fam, prio) in [
            (IpFamily::V4, 5266u32),
            (IpFamily::V4, 5267),
            (IpFamily::V6, 5260),
            (IpFamily::V6, 5265),
            (IpFamily::V6, 5266),
            (IpFamily::V6, 5267),
        ] {
            st.rules.push(FibRule {
                family: fam,
                priority: prio,
                action: FR_ACT_TO_TBL,
                table: RT_TABLE_MAIN,
                fwmark: None,
                fwmask: None,
                suppress_prefixlen: Some(0),
                has_selectors: true,
            });
        }
    }
    let mut core = LinuxHostNetCore::new(
        backend.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: false,
        },
    );
    let mut r = base_routes();
    r.routed_v6.clear();
    core.apply_routes(&r).unwrap();

    assert_eq!(
        backend.rules().iter().filter(|r| r.has_selectors).count(),
        6
    );
    core.teardown_routes();
    let remaining = backend.rules();
    assert_eq!(remaining.len(), 6);
    assert!(remaining.iter().all(|r| r.has_selectors));

    // 2. `blocked == true` admin-ahead guard: when an admin selector rule sits AHEAD of a
    // Keelscale rule at prio 5260, `teardown_routes` must NOT wildcard-delete the admin rule,
    // while still cleanly removing unshadowed Keelscale rules (5265, 5245, 5240) and routes.
    let b2 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b2.0.lock().unwrap();
        st.rules.push(FibRule {
            family: IpFamily::V4,
            priority: 5260,
            action: FR_ACT_TO_TBL,
            table: RT_TABLE_MAIN,
            fwmark: None,
            fwmask: None,
            suppress_prefixlen: Some(0),
            has_selectors: true,
        });
        FakeBackend::push_rule_from_spec(&mut st.rules, &rule_suppress_main(IpFamily::V4));
    }
    let mut c2 = LinuxHostNetCore::new(
        b2.clone(),
        StaticProbe {
            kernel_v6: false,
            iface_v6: false,
        },
    );
    c2.apply_routes(&base_routes()).unwrap();
    c2.teardown_routes();

    let rem2 = b2.rules();
    assert!(
        rem2.iter()
            .any(|r| r.family == IpFamily::V4 && r.priority == 5260 && r.has_selectors)
    );
    assert!(
        !rem2
            .iter()
            .any(|r| matches!(r.priority, 5265 | 5245 | 5240))
    );
    assert!(b2.routes_in_table(5280).is_empty());
}

#[test]
fn conflicting_selector_rule_ahead_of_5260_fails_closed_when_entering_exit() {
    let backend = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = backend.0.lock().unwrap();
        // Admin rule with iif/src selector sits AHEAD of Keelscale's un-selected 5260 rule.
        st.rules.push(FibRule {
            family: IpFamily::V4,
            priority: 5260,
            action: FR_ACT_TO_TBL,
            table: RT_TABLE_MAIN,
            fwmark: None,
            fwmask: None,
            suppress_prefixlen: Some(0),
            has_selectors: true,
        });
        FakeBackend::push_rule_from_spec(&mut st.rules, &rule_suppress_main(IpFamily::V4));
    }

    let mut core = LinuxHostNetCore::new(
        backend.clone(),
        StaticProbe {
            kernel_v6: false,
            iface_v6: false,
        },
    );
    core.apply_routes(&base_routes()).unwrap();

    let mut exit = base_routes();
    exit.routed = vec!["0.0.0.0/0".parse().unwrap()];
    exit.exit_node_allow_lan_access = false;
    assert!(core.apply_routes(&exit).is_err());

    // Must fail closed without deleting the admin selector rule or Keelscale's 5260 rule,
    // and without installing post-table 5266/5267 exit rules.
    let rules = backend.rules();
    assert!(
        rules
            .iter()
            .any(|r| r.family == IpFamily::V4 && r.priority == 5260 && r.has_selectors)
    );
    assert!(
        rules
            .iter()
            .any(|r| r.matches(&rule_suppress_main(IpFamily::V4)))
    );
    assert!(
        !rules
            .iter()
            .any(|r| r.matches(&rule_post_table_suppress_main(IpFamily::V4)))
    );
    assert!(
        !rules
            .iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V4)))
    );
}

#[test]
fn ensure_policy_rules_midway_rule_del_failure_restores_5267_before_removing_5260() {
    let backend = FakeBackend::with_iface("keel0", 5);
    let mut core = LinuxHostNetCore::new(
        backend.clone(),
        StaticProbe {
            kernel_v6: false,
            iface_v6: false,
        },
    );
    let mut exit_no_lan = base_routes();
    exit_no_lan.routed = vec!["0.0.0.0/0".parse().unwrap()];
    exit_no_lan.exit_node_allow_lan_access = false;
    core.apply_routes(&exit_no_lan).unwrap();

    backend.clear_ops();
    {
        let mut st = backend.0.lock().unwrap();
        st.fail_rule_del = Some(Box::new(|_, s| {
            s.family == IpFamily::V4 && s.priority == 5266
        }));
    }

    let non_exit = HostRoutes {
        routed_v6: Vec::new(),
        ..base_routes()
    };
    assert!(core.apply_routes(&non_exit).is_err());

    let rules = backend.rules();
    assert!(
        rules
            .iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V4)))
    );
    assert!(
        rules
            .iter()
            .any(|r| r.matches(&rule_post_table_suppress_main(IpFamily::V4)))
    );
    assert!(
        !rules
            .iter()
            .any(|r| r.matches(&rule_suppress_main(IpFamily::V4)))
    );

    // Rollback must restore 5267 BEFORE deleting added 5260 to avoid a kill-switch hole.
    let ops = backend.ops();
    let failed_5266_del = ops
        .iter()
        .position(|o| matches!(o, Op::RuleDel(s) if s.priority == 5266))
        .unwrap();
    let restore_5267_pos = ops[failed_5266_del..]
        .iter()
        .position(|o| matches!(o, Op::RuleAdd(s) if s.priority == 5267))
        .unwrap();
    let rollback_5260_del_pos = ops[failed_5266_del..]
        .iter()
        .position(|o| matches!(o, Op::RuleDel(s) if s.priority == 5260))
        .unwrap();
    assert!(restore_5267_pos < rollback_5260_del_pos, "ops: {ops:?}");
}

#[test]
fn first_apply_installs_routes_before_pruning_stale_and_retries_after_failure() {
    let backend = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = backend.0.lock().unwrap();
        st.routes.push((
            IpFamily::V4,
            5280,
            IpPrefix::V4("10.88.0.0/16".parse().unwrap()),
            RouteAction::Unicast { oif: 99 },
        ));
        FakeBackend::push_rule_from_spec(&mut st.rules, &rule_post_table_unreachable(IpFamily::V6));
        let target = IpPrefix::V4("100.64.0.2/32".parse().unwrap());
        st.fail_route_replace = Some(Box::new(move |_, p, _| *p == target));
    }

    let mut core = LinuxHostNetCore::new(
        backend.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: false,
        },
    );
    let mut r = base_routes();
    r.routed_v6.clear();
    assert!(core.apply_routes(&r).is_err());

    // Failed first apply must NOT have wiped stale crash-recovery routes yet.
    assert!(
        backend
            .routes_in_table(5280)
            .iter()
            .any(|(p, _)| *p == IpPrefix::V4("10.88.0.0/16".parse().unwrap()))
    );
    assert!(
        !backend
            .ops()
            .iter()
            .any(|o| matches!(o, Op::PruneStale(_, _)))
    );

    // Retry after transient failure must still install new routes BEFORE pruning stale entries
    // and still clean orphaned v6 rules (`v6_orphans_cleaned` must not be skipped on retry).
    backend.0.lock().unwrap().fail_route_replace = None;
    backend.clear_ops();
    core.apply_routes(&r).unwrap();

    assert!(
        !backend
            .routes_in_table(5280)
            .iter()
            .any(|(p, _)| *p == IpPrefix::V4("10.88.0.0/16".parse().unwrap()))
    );
    assert!(!backend.rules().iter().any(|r| r.family == IpFamily::V6));

    let ops = backend.ops();
    let install_pos = ops
        .iter()
        .position(|o| {
            matches!(
                o,
                Op::RouteReplace(5280, IpPrefix::V4(_), RouteAction::Unicast { oif: 5 })
            )
        })
        .unwrap();
    let prune_pos = ops
        .iter()
        .position(|o| matches!(o, Op::PruneStale(IpFamily::V4, 5280)))
        .unwrap();
    assert!(install_pos < prune_pos, "ops: {ops:?}");
}

#[test]
fn if_index_change_rollback_handles_enodev_and_non_exit_v6_failure_cleans_old_oif() {
    // Part A: when restoring old_oif fails (ENODEV), rollback deletes newly added route.
    let b1 = FakeBackend::with_iface("keel0", 7);
    let mut c1 = LinuxHostNetCore::new(
        b1.clone(),
        StaticProbe {
            kernel_v6: false,
            iface_v6: false,
        },
    );
    let mut r1 = base_routes();
    r1.routed = vec![
        "100.64.0.2/32".parse().unwrap(),
        "100.64.0.3/32".parse().unwrap(),
    ];
    c1.apply_routes(&r1).unwrap();

    {
        let second = IpPrefix::V4("100.64.0.3/32".parse().unwrap());
        let mut st = b1.0.lock().unwrap();
        st.if_indices.insert("keel0".to_owned(), 19);
        st.fail_route_replace = Some(Box::new(move |_, p, a| {
            (*p == second && *a == RouteAction::Unicast { oif: 19 })
                || *a == RouteAction::Unicast { oif: 7 }
        }));
    }
    assert!(c1.apply_routes(&r1).is_err());
    let first = IpPrefix::V4("100.64.0.2/32".parse().unwrap());
    assert!(
        !b1.routes_in_table(5280)
            .iter()
            .any(|(p, a)| *p == first && *a == RouteAction::Unicast { oif: 19 })
    );

    // Part B: `!same_if_index` + non-exit IPv6 failure deletes stale old-`oif` v6 route.
    let b2 = FakeBackend::with_iface("keel0", 7);
    let mut c2 = LinuxHostNetCore::new(
        b2.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: true,
        },
    );
    c2.apply_routes(&base_routes()).unwrap();

    {
        let mut st = b2.0.lock().unwrap();
        st.if_indices.insert("keel0".to_owned(), 19);
        let v6_peer = IpPrefix::V6("fd7a:115c:a1e0::2/128".parse().unwrap());
        st.fail_route_replace = Some(Box::new(move |_, p, a| {
            *p == v6_peer && *a == RouteAction::Unicast { oif: 19 }
        }));
    }
    c2.apply_routes(&base_routes()).unwrap();
    assert!(
        !b2.routes_in_table(5280)
            .iter()
            .any(|(p, _)| matches!(p, IpPrefix::V6(_)))
    );
}

#[test]
fn v6_blackhole_dev_rollback_half_exit_v4_only_teardown_and_ifname_change_reapply() {
    // 1. IPv6 `Blackhole -> Unicast` mid-way failure rolls back `::/1` to `Blackhole`.
    let b1 = FakeBackend::with_iface("keel0", 5);
    let probe_v6 = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe_v6);
    let mut bh_routes = base_routes();
    bh_routes.exit_node_configured = true;
    bh_routes.exit_node_allow_lan_access = false;
    c1.apply_routes(&bh_routes).unwrap();

    {
        let high = IpPrefix::V6("8000::/1".parse().unwrap());
        let mut st = b1.0.lock().unwrap();
        st.fail_route_replace = Some(Box::new(move |_, p, a| {
            *p == high && *a == RouteAction::Unicast { oif: 5 }
        }));
    }
    let mut v6_exit = bh_routes;
    v6_exit.routed_v6.push("::/0".parse().unwrap());
    assert!(c1.apply_routes(&v6_exit).is_err());
    let routes1 = b1.routes_in_table(5280);
    assert!(routes1.contains(&(
        IpPrefix::V6("::/1".parse().unwrap()),
        RouteAction::Blackhole
    )));
    assert!(routes1.contains(&(
        IpPrefix::V6("8000::/1".parse().unwrap()),
        RouteAction::Blackhole
    )));

    // 2. Half-exit IPv6 (`::/1` without `8000::/1`) installs fail-closed blackholes instead of half unicast.
    let b2 = FakeBackend::with_iface("keel0", 5);
    let mut c2 = LinuxHostNetCore::new(b2.clone(), probe_v6);
    let mut half_exit = base_routes();
    half_exit.routed_v6.push("::/1".parse().unwrap());
    c2.apply_routes(&half_exit).unwrap();
    let routes2 = b2.routes_in_table(5280);
    assert!(routes2.contains(&(
        IpPrefix::V6("::/1".parse().unwrap()),
        RouteAction::Blackhole
    )));
    assert!(routes2.contains(&(
        IpPrefix::V6("8000::/1".parse().unwrap()),
        RouteAction::Blackhole
    )));

    // 3. IPv4-only kernel skips all IPv6 netlink teardown calls AND `teardown_routes()` -> re-apply with
    // a different `if_name` succeeds cleanly without stale `if_name`/`same_if_index` state.
    let b3 = FakeBackend::with_iface("keel0", 5);
    b3.0.lock()
        .unwrap()
        .if_indices
        .insert("keel1".to_owned(), 9);
    let mut c3 = LinuxHostNetCore::new(
        b3.clone(),
        StaticProbe {
            kernel_v6: false,
            iface_v6: false,
        },
    );
    c3.apply_routes(&base_routes()).unwrap();
    b3.clear_ops();
    c3.teardown_routes();
    let ops3 = b3.ops();
    assert!(!ops3.iter().any(|o| matches!(
        o,
        Op::FlushTable(IpFamily::V6, _) | Op::ListRules(IpFamily::V6)
    ) || matches!(o, Op::RuleDel(s) if s.family == IpFamily::V6)));

    let mut other_if = base_routes();
    other_if.if_name = "keel1".to_owned();
    c3.apply_routes(&other_if).unwrap();
    assert!(b3.routes_in_table(5280).contains(&(
        IpPrefix::V4("100.64.0.2/32".parse().unwrap()),
        RouteAction::Unicast { oif: 9 }
    )));
}

#[test]
fn preflight_conflict_on_add_prevents_wildcard_rollback_and_undeletable_5267() {
    let probe_v4 = StaticProbe {
        kernel_v6: false,
        iface_v6: false,
    };

    // 1. Existing admin selector rule at `pref 5267` fails preflight on entering exit mode with
    // ZERO `RuleAdd`/`RuleDel` mutations (never adds an undeletable `5267 unreachable`).
    let b1 = FakeBackend::with_iface("keel0", 5);
    b1.0.lock().unwrap().rules.push(FibRule {
        family: IpFamily::V4,
        priority: 5267,
        action: FR_ACT_UNREACHABLE,
        table: 0,
        fwmark: None,
        fwmask: None,
        suppress_prefixlen: None,
        has_selectors: true,
    });
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe_v4);
    c1.apply_routes(&base_routes()).unwrap();
    b1.clear_ops();
    let mut exit1 = base_routes();
    exit1.routed = vec!["0.0.0.0/0".parse().unwrap()];
    exit1.exit_node_allow_lan_access = false;
    assert!(c1.apply_routes(&exit1).is_err());
    assert!(
        !b1.ops()
            .iter()
            .any(|o| matches!(o, Op::RuleAdd(_) | Op::RuleDel(_)))
    );
    assert_eq!(b1.rules().iter().filter(|r| r.priority == 5267).count(), 1);
    assert!(
        b1.rules()
            .iter()
            .any(|r| r.priority == 5267 && r.has_selectors)
    );

    // 2. Existing admin selector rule at `pref 5260` fails preflight on normal apply with zero mutations.
    let b2 = FakeBackend::with_iface("keel0", 5);
    b2.0.lock().unwrap().rules.push(FibRule {
        family: IpFamily::V4,
        priority: 5260,
        action: FR_ACT_TO_TBL,
        table: RT_TABLE_MAIN,
        fwmark: None,
        fwmask: None,
        suppress_prefixlen: Some(0),
        has_selectors: true,
    });
    let mut c2 = LinuxHostNetCore::new(b2.clone(), probe_v4);
    assert!(c2.apply_routes(&base_routes()).is_err());
    assert!(
        !b2.ops()
            .iter()
            .any(|o| matches!(o, Op::RuleAdd(_) | Op::RuleDel(_)))
    );
    assert!(
        b2.rules()
            .iter()
            .any(|r| r.priority == 5260 && r.has_selectors)
    );

    // 3. Simulated concurrent admin selector rule inserted ahead of newly added `5260` BEFORE
    // a later `rule_del(5267)` failure: `safe_rule_del_rollback` re-checks `list_rules` and
    // refuses to wildcard-delete the concurrently inserted admin rule.
    let b3 = FakeBackend::with_iface("keel0", 5);
    let mut c3 = LinuxHostNetCore::new(b3.clone(), probe_v4);
    let mut exit_no_lan = base_routes();
    exit_no_lan.routed = vec!["0.0.0.0/0".parse().unwrap()];
    exit_no_lan.exit_node_allow_lan_access = false;
    c3.apply_routes(&exit_no_lan).unwrap();

    {
        let mut st = b3.0.lock().unwrap();
        st.on_rule_add = Some(Box::new(|_, spec, rules| {
            if spec.priority == 5260 {
                rules.insert(
                    0,
                    FibRule {
                        family: IpFamily::V4,
                        priority: 5260,
                        action: FR_ACT_TO_TBL,
                        table: RT_TABLE_MAIN,
                        fwmark: None,
                        fwmask: None,
                        suppress_prefixlen: Some(0),
                        has_selectors: true,
                    },
                );
            }
        }));
        st.fail_rule_del = Some(Box::new(|_, spec| spec.priority == 5267));
    }
    let mut non_exit = base_routes();
    non_exit.routed_v6.clear();
    assert!(c3.apply_routes(&non_exit).is_err());
    assert!(
        b3.rules()
            .iter()
            .any(|r| r.priority == 5260 && r.has_selectors)
    );
}

#[test]
fn leaving_v6_exit_mode_with_peer_routes_fails_closed_when_rule_transition_fails() {
    let backend = FakeBackend::with_iface("keel0", 5);
    let mut core = LinuxHostNetCore::new(
        backend.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: true,
        },
    );
    let mut exit_v6 = base_routes();
    exit_v6.routed = vec!["0.0.0.0/0".parse().unwrap()];
    exit_v6.routed_v6 = vec![
        "fd7a:115c:a1e0::2/128".parse().unwrap(),
        "::/0".parse().unwrap(),
    ];
    exit_v6.exit_node_allow_lan_access = false;
    core.apply_routes(&exit_v6).unwrap();

    // Fail leaving V6 exit rules (`5267 unreachable` deletion) while retaining a V6 peer route.
    backend.0.lock().unwrap().fail_rule_del = Some(Box::new(|_, s| {
        s.family == IpFamily::V6 && s.priority == 5267
    }));

    let non_exit = base_routes();
    assert!(core.apply_routes(&non_exit).is_err());

    // `::/1` and `8000::/1` MUST remain installed in table 5280 so host IPv6 is not blackholed
    // behind the surviving `5267 unreachable` rule.
    let routes = backend.routes_in_table(5280);
    assert!(routes.contains(&(
        IpPrefix::V6("::/1".parse().unwrap()),
        RouteAction::Unicast { oif: 5 }
    )));
    assert!(routes.contains(&(
        IpPrefix::V6("8000::/1".parse().unwrap()),
        RouteAction::Unicast { oif: 5 }
    )));
    assert!(
        backend
            .rules()
            .iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V6)))
    );
}

#[test]
fn crash_recovery_v6_kill_switch_survives_failed_first_apply_v4_rule_error() {
    let backend = FakeBackend::with_iface("keel0", 5);
    let [v6_low, v6_high] = ipv6_blackhole_prefixes();
    let v4_low: Ipv4Net = "0.0.0.0/1".parse().unwrap();
    let v4_high: Ipv4Net = "128.0.0.0/1".parse().unwrap();
    {
        let mut st = backend.0.lock().unwrap();
        // Surviving crash-recovery state from killed predecessor in exit mode.
        st.routes.push((
            IpFamily::V4,
            5280,
            IpPrefix::V4(v4_low),
            RouteAction::Unicast { oif: 5 },
        ));
        st.routes.push((
            IpFamily::V4,
            5280,
            IpPrefix::V4(v4_high),
            RouteAction::Unicast { oif: 5 },
        ));
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6(v6_low),
            RouteAction::Blackhole,
        ));
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6(v6_high),
            RouteAction::Blackhole,
        ));
        for spec in [
            rule_fwmark_main(IpFamily::V6),
            rule_fwmark_default(IpFamily::V6),
            rule_lookup_table(IpFamily::V6),
            rule_post_table_suppress_main(IpFamily::V6),
            rule_post_table_unreachable(IpFamily::V6),
        ] {
            FakeBackend::push_rule_from_spec(&mut st.rules, &spec);
        }
        st.fail_rule_add = Some(Box::new(|_, s| {
            s.family == IpFamily::V4 && s.priority == 5266
        }));
    }

    let mut core = LinuxHostNetCore::new(
        backend.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: false,
        },
    );
    let mut exit = base_routes();
    exit.routed = vec!["0.0.0.0/0".parse().unwrap()];
    exit.routed_v6.clear();
    exit.exit_node_allow_lan_access = false;
    assert!(core.apply_routes(&exit).is_err());

    // Pre-existing crash-recovery V6 rules, V6 `/1` blackholes, and V4 `/1` routes stay intact!
    let rules = backend.rules();
    for spec in [
        rule_fwmark_main(IpFamily::V6),
        rule_fwmark_default(IpFamily::V6),
        rule_lookup_table(IpFamily::V6),
        rule_post_table_suppress_main(IpFamily::V6),
        rule_post_table_unreachable(IpFamily::V6),
    ] {
        assert!(rules.iter().any(|r| r.matches(&spec)), "missing {spec:?}");
    }
    let routes = backend.routes_in_table(5280);
    assert!(routes.contains(&(IpPrefix::V6(v6_low), RouteAction::Blackhole)));
    assert!(routes.contains(&(IpPrefix::V6(v6_high), RouteAction::Blackhole)));
    assert!(routes.contains(&(IpPrefix::V4(v4_low), RouteAction::Unicast { oif: 5 })));
    assert!(routes.contains(&(IpPrefix::V4(v4_high), RouteAction::Unicast { oif: 5 })));
}

#[test]
fn v6_deactivation_and_crash_recovery_detach_rules_before_deleting_routes_and_pruning() {
    let probe = StaticProbe {
        kernel_v6: true,
        iface_v6: false,
    };
    let [v6_low, v6_high] = ipv6_blackhole_prefixes();

    // Part A: leaving V6 exit blackhole mode with `routed_v6 = []` detaches `5267` BEFORE
    // deleting `::/1` and `8000::/1` blackholes.
    let b1 = FakeBackend::with_iface("keel0", 5);
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe);
    let mut exit_no_lan = base_routes();
    exit_no_lan.routed = vec!["0.0.0.0/0".parse().unwrap()];
    exit_no_lan.routed_v6.clear();
    exit_no_lan.exit_node_allow_lan_access = false;
    c1.apply_routes(&exit_no_lan).unwrap();

    b1.clear_ops();
    let mut non_exit = base_routes();
    non_exit.routed_v6.clear();
    c1.apply_routes(&non_exit).unwrap();
    let ops1 = b1.ops();
    let detach_v6_pos = ops1
        .iter()
        .position(|o| matches!(o, Op::RuleDel(s) if s.family == IpFamily::V6 && s.priority == 5267))
        .unwrap();
    let del_bh_low = ops1
        .iter()
        .position(|o| matches!(o, Op::RouteDel(5280, p, RouteAction::Blackhole) if *p == IpPrefix::V6(v6_low)))
        .unwrap();
    let del_bh_high = ops1
        .iter()
        .position(|o| matches!(o, Op::RouteDel(5280, p, RouteAction::Blackhole) if *p == IpPrefix::V6(v6_high)))
        .unwrap();
    assert!(
        detach_v6_pos < del_bh_low && detach_v6_pos < del_bh_high,
        "ops: {ops1:?}"
    );

    // Part B: crash recovery from orphaned V6 `5267` + `::/1`/`8000::/1` blackholes detaches
    // `5267` BEFORE `PruneStale(IpFamily::V6, 5280)`.
    let b2 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b2.0.lock().unwrap();
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6(v6_low),
            RouteAction::Blackhole,
        ));
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6(v6_high),
            RouteAction::Blackhole,
        ));
        for spec in [
            rule_post_table_suppress_main(IpFamily::V6),
            rule_post_table_unreachable(IpFamily::V6),
        ] {
            FakeBackend::push_rule_from_spec(&mut st.rules, &spec);
        }
    }
    let mut c2 = LinuxHostNetCore::new(b2.clone(), probe);
    c2.apply_routes(&non_exit).unwrap();
    let ops2 = b2.ops();
    let detach_orphan_pos = ops2
        .iter()
        .position(|o| matches!(o, Op::RuleDel(s) if s.family == IpFamily::V6 && s.priority == 5267))
        .unwrap();
    let prune_v6_pos = ops2
        .iter()
        .position(|o| matches!(o, Op::PruneStale(IpFamily::V6, 5280)))
        .unwrap();
    assert!(detach_orphan_pos < prune_v6_pos, "ops: {ops2:?}");
    assert!(
        b2.routes_in_table(5280)
            .iter()
            .all(|(p, _)| matches!(p, IpPrefix::V4(_)))
    );
    assert!(!b2.rules().iter().any(|r| r.family == IpFamily::V6));
}

#[test]
fn transient_list_rules_and_prune_failures_do_not_blind_delete_or_latch_init() {
    // Part A: transient `list_rules(V6)` and `route_prune_stale` failures do not blind-delete
    // or prematurely latch `v6_orphans_cleaned` / `table_initialized`.
    let b1 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b1.0.lock().unwrap();
        st.routes.push((
            IpFamily::V4,
            5280,
            IpPrefix::V4("10.77.0.0/16".parse().unwrap()),
            RouteAction::Unicast { oif: 99 },
        ));
        st.rules.push(FibRule {
            family: IpFamily::V6,
            priority: 5267,
            action: FR_ACT_UNREACHABLE,
            table: 0,
            fwmark: None,
            fwmask: None,
            suppress_prefixlen: None,
            has_selectors: true,
        });
        FakeBackend::push_rule_from_spec(
            &mut st.rules,
            &rule_post_table_suppress_main(IpFamily::V6),
        );
        st.fail_list_rules_if = Some(Box::new(|_, fam| fam == IpFamily::V6));
        st.fail_prune = true;
    }
    let mut c1 = LinuxHostNetCore::new(
        b1.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: false,
        },
    );
    let mut r = base_routes();
    r.routed_v6.clear();
    c1.apply_routes(&r).unwrap();

    // Must NOT emit blind `RuleDel(V6, ...)` while `list_rules(V6)` failed.
    assert!(
        !b1.ops()
            .iter()
            .any(|o| matches!(o, Op::RuleDel(s) if s.family == IpFamily::V6))
    );
    assert!(
        b1.rules()
            .iter()
            .any(|r| r.family == IpFamily::V6 && r.priority == 5267 && r.has_selectors)
    );
    assert!(
        b1.rules()
            .iter()
            .any(|r| r.matches(&rule_post_table_suppress_main(IpFamily::V6)))
    );
    assert!(
        b1.routes_in_table(5280)
            .iter()
            .any(|(p, _)| *p == IpPrefix::V4("10.77.0.0/16".parse().unwrap()))
    );

    // Next apply with failures cleared retries BOTH stale route prune and V6 orphan cleanup.
    {
        let mut st = b1.0.lock().unwrap();
        st.fail_list_rules_if = None;
        st.fail_prune = false;
    }
    c1.apply_routes(&r).unwrap();
    assert!(
        !b1.routes_in_table(5280)
            .iter()
            .any(|(p, _)| *p == IpPrefix::V4("10.77.0.0/16".parse().unwrap()))
    );
    assert!(
        !b1.rules()
            .iter()
            .any(|r| r.matches(&rule_post_table_suppress_main(IpFamily::V6)))
    );
    assert!(
        b1.rules()
            .iter()
            .any(|r| r.family == IpFamily::V6 && r.priority == 5267 && r.has_selectors)
    );

    // Part B: `list_rules` failure on `teardown_routes()` restricts fallback deletes strictly to
    // tracked active priorities (never legacy 5280/5290 or inactive priorities).
    let b2 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b2.0.lock().unwrap();
        for prio in [5267u32, 5266, 5280, 5290] {
            st.rules.push(FibRule {
                family: IpFamily::V4,
                priority: prio,
                action: FR_ACT_TO_TBL,
                table: RT_TABLE_MAIN,
                fwmark: None,
                fwmask: None,
                suppress_prefixlen: None,
                has_selectors: true,
            });
        }
    }
    let probe_v4 = StaticProbe {
        kernel_v6: false,
        iface_v6: false,
    };
    let mut c2 = LinuxHostNetCore::new(b2.clone(), probe_v4);
    c2.apply_routes(&base_routes()).unwrap();
    b2.0.lock().unwrap().fail_list_rules = true;
    b2.clear_ops();
    c2.teardown_routes();
    let del_prios: Vec<u32> = b2
        .ops()
        .iter()
        .filter_map(|o| match o {
            Op::RuleDel(s) if s.family == IpFamily::V4 => Some(s.priority),
            _ => None,
        })
        .collect();
    assert_eq!(del_prios, vec![5265, 5260, 5245, 5240]);
    assert_eq!(b2.rules().len(), 4);

    let b3 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b3.0.lock().unwrap();
        for prio in [5260u32, 5280, 5290] {
            st.rules.push(FibRule {
                family: IpFamily::V4,
                priority: prio,
                action: FR_ACT_TO_TBL,
                table: RT_TABLE_MAIN,
                fwmark: None,
                fwmask: None,
                suppress_prefixlen: None,
                has_selectors: true,
            });
        }
    }
    let mut c3 = LinuxHostNetCore::new(b3.clone(), probe_v4);
    let mut exit = base_routes();
    exit.routed = vec!["0.0.0.0/0".parse().unwrap()];
    exit.exit_node_allow_lan_access = false;
    c3.apply_routes(&exit).unwrap();
    b3.0.lock().unwrap().fail_list_rules = true;
    b3.clear_ops();
    c3.teardown_routes();
    let exit_del_prios: Vec<u32> = b3
        .ops()
        .iter()
        .filter_map(|o| match o {
            Op::RuleDel(s) if s.family == IpFamily::V4 => Some(s.priority),
            _ => None,
        })
        .collect();
    assert_eq!(exit_del_prios, vec![5267, 5266, 5265, 5245, 5240]);
    assert_eq!(b3.rules().len(), 3);
}

#[test]
fn legacy_rules_preserved_when_new_policy_rule_add_fails() {
    let backend = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = backend.0.lock().unwrap();
        FakeBackend::push_rule_from_spec(&mut st.rules, &legacy_rule_suppress_main(IpFamily::V4));
        FakeBackend::push_rule_from_spec(&mut st.rules, &legacy_rule_lookup_table(IpFamily::V4));
        st.fail_rule_add = Some(Box::new(|_, s| {
            s.family == IpFamily::V4 && s.priority == 5265
        }));
    }
    let mut core = LinuxHostNetCore::new(
        backend.clone(),
        StaticProbe {
            kernel_v6: false,
            iface_v6: false,
        },
    );
    assert!(core.apply_routes(&base_routes()).is_err());

    let rules = backend.rules();
    assert!(
        rules
            .iter()
            .any(|r| r.matches(&legacy_rule_suppress_main(IpFamily::V4)))
    );
    assert!(
        rules
            .iter()
            .any(|r| r.matches(&legacy_rule_lookup_table(IpFamily::V4)))
    );
}

#[test]
fn uncommitted_first_apply_failure_followed_by_teardown_preserves_crash_recovery_kill_switch() {
    let backend = FakeBackend::with_iface("keel0", 5);
    let [v6_low, v6_high] = ipv6_blackhole_prefixes();
    let v4_low: Ipv4Net = "0.0.0.0/1".parse().unwrap();
    let v4_high: Ipv4Net = "128.0.0.0/1".parse().unwrap();
    {
        let mut st = backend.0.lock().unwrap();
        st.routes.push((
            IpFamily::V4,
            5280,
            IpPrefix::V4(v4_low),
            RouteAction::Unicast { oif: 5 },
        ));
        st.routes.push((
            IpFamily::V4,
            5280,
            IpPrefix::V4(v4_high),
            RouteAction::Unicast { oif: 5 },
        ));
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6(v6_low),
            RouteAction::Blackhole,
        ));
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6(v6_high),
            RouteAction::Blackhole,
        ));
        for fam in [IpFamily::V4, IpFamily::V6] {
            for spec in [
                rule_fwmark_main(fam),
                rule_fwmark_default(fam),
                rule_lookup_table(fam),
                rule_post_table_suppress_main(fam),
                rule_post_table_unreachable(fam),
            ] {
                FakeBackend::push_rule_from_spec(&mut st.rules, &spec);
            }
        }
        // Fail V4 rule_add/check during initial apply; `TunActor` calls `teardown()` on Err.
        st.fail_rule_del = Some(Box::new(|_, _| true));
    }

    let mut core = LinuxHostNetCore::new(
        backend.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: false,
        },
    );
    // Transition attempt from surviving exit state fails -> `teardown_routes()` MUST be a no-op
    // because this instance never committed host state (`!apply_committed`).
    let mut non_exit = base_routes();
    non_exit.routed_v6.clear();
    assert!(core.apply_routes(&non_exit).is_err());

    backend.clear_ops();
    core.teardown_routes();
    assert!(
        backend.ops().is_empty(),
        "uncommitted teardown must be no-op"
    );
    for fam in [IpFamily::V4, IpFamily::V6] {
        for spec in [
            rule_fwmark_main(fam),
            rule_fwmark_default(fam),
            rule_lookup_table(fam),
            rule_post_table_suppress_main(fam),
            rule_post_table_unreachable(fam),
        ] {
            assert!(
                backend.rules().iter().any(|r| r.matches(&spec)),
                "missing surviving rule {spec:?}"
            );
        }
    }
    let routes = backend.routes_in_table(5280);
    assert!(routes.contains(&(IpPrefix::V4(v4_low), RouteAction::Unicast { oif: 5 })));
    assert!(routes.contains(&(IpPrefix::V4(v4_high), RouteAction::Unicast { oif: 5 })));
    assert!(routes.contains(&(IpPrefix::V6(v6_low), RouteAction::Blackhole)));
    assert!(routes.contains(&(IpPrefix::V6(v6_high), RouteAction::Blackhole)));
}

#[test]
fn leaving_v6_exit_to_empty_v6_fails_closed_and_resets_orphan_latch() {
    let probe = StaticProbe {
        kernel_v6: true,
        iface_v6: false,
    };
    let [v6_low, v6_high] = ipv6_blackhole_prefixes();

    // Subcase A: Leaving V6 blackhole exit mode (`routed_v6 = []`) when `5267` deletion fails
    // MUST fail closed before mutating V4 rules or deleting `::/1` / `8000::/1` blackholes.
    let b1 = FakeBackend::with_iface("keel0", 5);
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe);
    let mut exit_no_lan = base_routes();
    exit_no_lan.routed = vec!["0.0.0.0/0".parse().unwrap()];
    exit_no_lan.routed_v6.clear();
    exit_no_lan.exit_node_allow_lan_access = false;
    c1.apply_routes(&exit_no_lan).unwrap();

    b1.0.lock().unwrap().fail_rule_del = Some(Box::new(|_, s| {
        s.family == IpFamily::V6 && s.priority == 5267
    }));
    let mut non_exit = base_routes();
    non_exit.routed_v6.clear();
    assert!(c1.apply_routes(&non_exit).is_err());

    let r1 = b1.rules();
    for spec in [
        rule_post_table_unreachable(IpFamily::V6),
        rule_post_table_suppress_main(IpFamily::V6),
        rule_lookup_table(IpFamily::V6),
        rule_fwmark_default(IpFamily::V6),
        rule_fwmark_main(IpFamily::V6),
    ] {
        assert!(r1.iter().any(|r| r.matches(&spec)), "missing {spec:?}");
    }
    // V4 exit rules must also remain intact because V6 detach failed BEFORE V4 rules.
    assert!(
        r1.iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V4)))
    );
    let tbl1 = b1.routes_in_table(5280);
    assert!(tbl1.contains(&(IpPrefix::V6(v6_low), RouteAction::Blackhole)));
    assert!(tbl1.contains(&(IpPrefix::V6(v6_high), RouteAction::Blackhole)));

    // Separately verify that a concurrently inserted selector rule blocking `5267` also
    // fails closed on leaving V6 exit mode AND during `teardown_routes()` stops before
    // stripping bypass rules `5266..5240` or flushing `table 5280`.
    {
        let mut st = b1.0.lock().unwrap();
        st.fail_rule_del = None;
        st.rules.insert(
            0,
            FibRule {
                family: IpFamily::V6,
                priority: 5267,
                action: FR_ACT_UNREACHABLE,
                table: 0,
                fwmark: None,
                fwmask: None,
                suppress_prefixlen: None,
                has_selectors: true,
            },
        );
    }
    assert!(c1.apply_routes(&non_exit).is_err());
    assert!(
        b1.rules()
            .iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V6)))
    );

    b1.clear_ops();
    c1.teardown_routes();
    // Because `5267 unreachable` V6 is blocked, `teardown_routes()` must NOT strip V6
    // `5266..5240` or flush V6 `table 5280` ahead of it!
    assert!(
        !b1.ops()
            .iter()
            .any(|o| matches!(o, Op::FlushTable(IpFamily::V6, 5280)))
    );
    assert!(
        b1.rules()
            .iter()
            .any(|r| r.matches(&rule_post_table_suppress_main(IpFamily::V6)))
    );
    assert!(
        b1.routes_in_table(5280)
            .contains(&(IpPrefix::V6(v6_low), RouteAction::Blackhole))
    );

    // Subcase B: Crash recovery into non-exit `routed_v6 = []` with transient `list_rules(V6)`
    // failure must NOT prune V6 `table 5280` blackholes while `v6_orphans_cleaned == false`,
    // and recovers cleanly on the next apply once `list_rules(V6)` succeeds.
    let b2 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b2.0.lock().unwrap();
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6(v6_low),
            RouteAction::Blackhole,
        ));
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6(v6_high),
            RouteAction::Blackhole,
        ));
        for spec in [
            rule_post_table_suppress_main(IpFamily::V6),
            rule_post_table_unreachable(IpFamily::V6),
        ] {
            FakeBackend::push_rule_from_spec(&mut st.rules, &spec);
        }
        st.fail_list_rules_if = Some(Box::new(|_, fam| fam == IpFamily::V6));
    }
    let mut c2 = LinuxHostNetCore::new(b2.clone(), probe);
    c2.apply_routes(&non_exit).unwrap();
    assert!(
        !b2.ops()
            .iter()
            .any(|o| matches!(o, Op::PruneStale(IpFamily::V6, 5280)))
    );
    assert!(
        b2.routes_in_table(5280)
            .contains(&(IpPrefix::V6(v6_low), RouteAction::Blackhole))
    );

    b2.0.lock().unwrap().fail_list_rules_if = None;
    c2.apply_routes(&non_exit).unwrap();
    assert!(!b2.rules().iter().any(|r| r.family == IpFamily::V6));
    assert!(
        !b2.routes_in_table(5280)
            .iter()
            .any(|(p, _)| matches!(p, IpPrefix::V6(_)))
    );
}

#[test]
fn crash_recovery_non_exit_with_v6_peers_fails_closed_if_orphaned_5267_cannot_be_removed() {
    let backend = FakeBackend::with_iface("keel0", 5);
    let [v6_low, v6_high] = ipv6_blackhole_prefixes();
    {
        let mut st = backend.0.lock().unwrap();
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6(v6_low),
            RouteAction::Blackhole,
        ));
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6(v6_high),
            RouteAction::Blackhole,
        ));
        for spec in [
            rule_lookup_table(IpFamily::V6),
            rule_post_table_suppress_main(IpFamily::V6),
            rule_post_table_unreachable(IpFamily::V6),
        ] {
            FakeBackend::push_rule_from_spec(&mut st.rules, &spec);
        }
        st.fail_rule_del = Some(Box::new(|_, s| {
            s.family == IpFamily::V6 && s.priority == 5267
        }));
    }
    let mut core = LinuxHostNetCore::new(
        backend.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: true,
        },
    );
    // Fresh process (`prev_v6_suppress == None`) with non-exit IPv6 peer route fails closed
    // instead of swallowing V6 rule transition error and pruning `::/1`/`8000::/1` blackholes!
    assert!(core.apply_routes(&base_routes()).is_err());
    let routes = backend.routes_in_table(5280);
    assert!(routes.contains(&(IpPrefix::V6(v6_low), RouteAction::Blackhole)));
    assert!(routes.contains(&(IpPrefix::V6(v6_high), RouteAction::Blackhole)));
    assert!(
        backend
            .rules()
            .iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V6)))
    );
}

#[test]
fn list_table_routes_error_and_v6_throw_error_and_delta_preexisting_rollback() {
    // 1. `list_table_routes` error before `!table_initialized` fails closed with zero mutations.
    let b1 = FakeBackend::with_iface("keel0", 5);
    b1.0.lock().unwrap().fail_list_table_routes = Some(IpFamily::V4);
    let mut c1 = LinuxHostNetCore::new(
        b1.clone(),
        StaticProbe {
            kernel_v6: false,
            iface_v6: false,
        },
    );
    assert!(c1.apply_routes(&base_routes()).is_err());
    assert!(
        !b1.ops()
            .iter()
            .any(|o| matches!(o, Op::RouteReplace(_, _, _) | Op::RuleAdd(_)))
    );

    // 2. `desired_throws_v6` failure during exit mode fails closed and rolls back.
    let b2 = FakeBackend::with_iface("keel0", 5);
    let bad_throw_v6 = IpPrefix::V6("fd00:99::/64".parse().unwrap());
    b2.0.lock().unwrap().fail_route_replace = Some(Box::new(move |_, p, a| {
        *p == bad_throw_v6 && *a == RouteAction::Throw
    }));
    let mut c2 = LinuxHostNetCore::new(
        b2.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: true,
        },
    );
    let mut exit_v6 = base_routes();
    exit_v6.routed = vec!["0.0.0.0/0".parse().unwrap()];
    exit_v6.routed_v6.push("::/0".parse().unwrap());
    exit_v6.local_subnets_v6 = vec!["fd00:99::/64".parse().unwrap()];
    exit_v6.exit_node_allow_lan_access = false;
    assert!(c2.apply_routes(&exit_v6).is_err());
    assert!(b2.routes_in_table(5280).is_empty());

    // 3. When V4 `rule_add` fails after V6 added `5267 unreachable`, V6 rollback uses
    // `PolicyRuleDelta.pre_existing` so even if `list_rules(V6)` fails during rollback,
    // newly added V6 `5267 unreachable` is STILL deleted cleanly!
    let b3 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b3.0.lock().unwrap();
        // call 0: preflight list_rules(V4) succeeds
        // call 1: preflight list_rules(V6) succeeds
        // call 2+: rollback list_rules(V6) fails!
        st.fail_list_rules_if = Some(Box::new(|call_idx, fam| {
            call_idx >= 2 && fam == IpFamily::V6
        }));
        st.fail_rule_add = Some(Box::new(|_, s| {
            s.family == IpFamily::V4 && s.priority == 5266
        }));
    }
    let mut c3 = LinuxHostNetCore::new(
        b3.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: false,
        },
    );
    let mut exit_bh = base_routes();
    exit_bh.routed = vec!["0.0.0.0/0".parse().unwrap()];
    exit_bh.routed_v6.clear();
    exit_bh.exit_node_allow_lan_access = false;
    assert!(c3.apply_routes(&exit_bh).is_err());
    assert!(
        !b3.rules()
            .iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V6)))
    );
    assert!(b3.routes_in_table(5280).is_empty());

    // 4. `dumped_route_to_v4_entry` & `dumped_route_to_v6_entry` metric filtering.
    let v4_default = DumpedRoute {
        family: IpFamily::V4,
        dst_len: 24,
        src_len: 0,
        tos: 0,
        table: 5280,
        route_type: RTN_UNICAST,
        dst: Some(vec![10, 0, 0, 0]),
        src: None,
        oif: Some(5),
        gateway: None,
        via: None,
        multipath: None,
        priority: Some(0),
        nh_id: None,
        has_extra_nexthop: false,
    };
    assert!(dumped_route_to_v4_entry(&v4_default).is_some());
    assert!(
        dumped_route_to_v4_entry(&DumpedRoute {
            priority: Some(50),
            ..v4_default
        })
        .is_none()
    );

    let v6_default = DumpedRoute {
        family: IpFamily::V6,
        dst_len: 1,
        src_len: 0,
        tos: 0,
        table: 5280,
        route_type: RTN_BLACKHOLE,
        dst: Some(vec![0; 16]),
        src: None,
        oif: Some(1),
        gateway: None,
        via: None,
        multipath: None,
        priority: Some(IP6_RT_PRIO_USER),
        nh_id: None,
        has_extra_nexthop: false,
    };
    assert!(dumped_route_to_v6_entry(&v6_default).is_some());
    assert!(
        dumped_route_to_v6_entry(&DumpedRoute {
            priority: Some(256),
            ..v6_default
        })
        .is_none()
    );
}

#[test]
fn detach_v6_rollback_restores_bypasses_top_down_before_5267_and_guards_unbypassed_5267() {
    let probe = StaticProbe {
        kernel_v6: true,
        iface_v6: false,
    };
    let [v6_low, v6_high] = ipv6_blackhole_prefixes();

    // Part A: Leaving V6 exit mode (`detach_policy_rules_from_snapshot` succeeds) followed by V4
    // `ensure_policy_rules` failure rolls back V6 rules in strict TOP-DOWN order:
    // `5240 -> 5245 -> 5265 -> 5266 -> 5267`, keeping V6 exit blackholes and state intact.
    let b1 = FakeBackend::with_iface("keel0", 5);
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe);
    let mut exit_no_lan = base_routes();
    exit_no_lan.routed = vec!["0.0.0.0/0".parse().unwrap()];
    exit_no_lan.routed_v6.clear();
    exit_no_lan.exit_node_allow_lan_access = false;
    c1.apply_routes(&exit_no_lan).unwrap();

    b1.clear_ops();
    b1.0.lock().unwrap().fail_rule_add = Some(Box::new(|_, s| {
        s.family == IpFamily::V4 && s.priority == 5260
    }));
    let mut non_exit = base_routes();
    non_exit.routed_v6.clear();
    assert!(c1.apply_routes(&non_exit).is_err());

    let v6_add_prios: Vec<u32> = b1
        .ops()
        .iter()
        .filter_map(|o| match o {
            Op::RuleAdd(s) if s.family == IpFamily::V6 => Some(s.priority),
            _ => None,
        })
        .collect();
    assert_eq!(v6_add_prios, vec![5240, 5245, 5265, 5266, 5267]);
    for spec in [
        rule_fwmark_main(IpFamily::V6),
        rule_fwmark_default(IpFamily::V6),
        rule_lookup_table(IpFamily::V6),
        rule_post_table_suppress_main(IpFamily::V6),
        rule_post_table_unreachable(IpFamily::V6),
    ] {
        assert!(
            b1.rules().iter().any(|r| r.matches(&spec)),
            "missing {spec:?}"
        );
    }
    assert!(
        b1.routes_in_table(5280)
            .contains(&(IpPrefix::V6(v6_low), RouteAction::Blackhole))
    );
    assert!(
        b1.routes_in_table(5280)
            .contains(&(IpPrefix::V6(v6_high), RouteAction::Blackhole))
    );
    assert!(c1.rules_v6_installed);
    assert_eq!(c1.rules_v6_suppress_main, Some(false));
    assert_eq!(c1.installed_v6_blackholes.len(), 2);

    // Part B: If restoring a bypass rule (`5265 lookup 5280`) fails during detach rollback,
    // rollback MUST refuse to re-add an unbypassed `5267 unreachable` catch-all rule.
    let b2 = FakeBackend::with_iface("keel0", 5);
    let mut c2 = LinuxHostNetCore::new(b2.clone(), probe);
    c2.apply_routes(&exit_no_lan).unwrap();
    b2.0.lock().unwrap().fail_rule_add = Some(Box::new(|_, s| {
        (s.family == IpFamily::V4 && s.priority == 5260)
            || (s.family == IpFamily::V6 && s.priority == 5265)
    }));
    assert!(c2.apply_routes(&non_exit).is_err());
    assert!(
        !b2.rules()
            .iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V6)))
    );

    // Part C: If Keelscale's `5266` sat ahead of an admin selector rule at `5266`, leaving V6
    // exit deletes `5267` + `keel_5266`; if V4 then fails, rollback MUST skip restoring `5266`
    // behind the admin selector rule AND refuse `5267` so retry/cleanup succeeds cleanly.
    let b3 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b3.0.lock().unwrap();
        FakeBackend::push_rule_from_spec(
            &mut st.rules,
            &rule_post_table_suppress_main(IpFamily::V6),
        );
        st.rules.push(FibRule {
            family: IpFamily::V6,
            priority: 5266,
            action: FR_ACT_TO_TBL,
            table: RT_TABLE_MAIN,
            fwmark: None,
            fwmask: None,
            suppress_prefixlen: Some(0),
            has_selectors: true,
        });
    }
    let mut c3 = LinuxHostNetCore::new(b3.clone(), probe);
    c3.apply_routes(&exit_no_lan).unwrap();
    b3.0.lock().unwrap().fail_rule_add = Some(Box::new(|_, s| {
        s.family == IpFamily::V4 && s.priority == 5260
    }));
    assert!(c3.apply_routes(&non_exit).is_err());
    assert!(
        !b3.rules()
            .iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V6)))
    );
    assert_eq!(
        b3.rules()
            .iter()
            .filter(|r| r.family == IpFamily::V6 && r.priority == 5266)
            .count(),
        1,
        "shadowed keel_5266 must not be re-added behind admin selector rule"
    );
    b3.0.lock().unwrap().fail_rule_add = None;
    c3.apply_routes(&non_exit).unwrap();
    assert!(!c3.rules_v6_installed);
    assert!(c3.installed_v6_blackholes.is_empty());
    assert!(
        b3.routes_in_table(5280)
            .iter()
            .all(|(p, _)| matches!(p, IpPrefix::V4(_)))
    );

    // Part D: Same for `5265 lookup 5280`: if `[keel_5265, admin_sel_5265]` existed and leaving
    // V6 exit fails after deleting `keel_5265`, rollback MUST NOT append `keel_5265` behind
    // `admin_sel_5265` or re-add `5267`, allowing retry and teardown to leave table 5280 clean.
    let b4 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b4.0.lock().unwrap();
        FakeBackend::push_rule_from_spec(&mut st.rules, &rule_lookup_table(IpFamily::V6));
        st.rules.push(FibRule {
            family: IpFamily::V6,
            priority: 5265,
            action: FR_ACT_TO_TBL,
            table: KEEL_ROUTE_TABLE_ID,
            fwmark: None,
            fwmask: None,
            suppress_prefixlen: None,
            has_selectors: true,
        });
    }
    let mut c4 = LinuxHostNetCore::new(b4.clone(), probe);
    c4.apply_routes(&exit_no_lan).unwrap();
    b4.0.lock().unwrap().fail_rule_add = Some(Box::new(|_, s| {
        s.family == IpFamily::V4 && s.priority == 5260
    }));
    assert!(c4.apply_routes(&non_exit).is_err());
    assert_eq!(
        b4.rules()
            .iter()
            .filter(|r| r.family == IpFamily::V6 && r.priority == 5265)
            .count(),
        1
    );
    assert!(
        !b4.rules()
            .iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V6)))
    );
    b4.0.lock().unwrap().fail_rule_add = None;
    c4.apply_routes(&non_exit).unwrap();
    c4.teardown_routes();
    assert!(b4.routes_in_table(5280).is_empty());
    assert_eq!(b4.rules().len(), 1);
    assert!(b4.rules()[0].has_selectors);
}

#[test]
fn shadowed_5266_and_v6_preflight_conflict_detach_orphans_without_wedging() {
    // 1. Pre-existing `[admin_sel_5266, keel_5266]` (`blocked_5266 == true`):
    //    - entering exit no-LAN (`!suppress_main_non_default`) fails closed cleanly with zero mutations;
    //    - applying non-exit or `exit_node_allow_lan_access = true` warns & skips `5266` cleanly.
    let b1 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b1.0.lock().unwrap();
        st.rules.push(FibRule {
            family: IpFamily::V4,
            priority: 5266,
            action: FR_ACT_TO_TBL,
            table: RT_TABLE_MAIN,
            fwmark: None,
            fwmask: None,
            suppress_prefixlen: Some(0),
            has_selectors: true,
        });
        FakeBackend::push_rule_from_spec(
            &mut st.rules,
            &rule_post_table_suppress_main(IpFamily::V4),
        );
    }
    let probe_v4 = StaticProbe {
        kernel_v6: false,
        iface_v6: false,
    };
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe_v4);
    let mut exit_no_lan = base_routes();
    exit_no_lan.routed = vec!["0.0.0.0/0".parse().unwrap()];
    exit_no_lan.routed_v6.clear();
    exit_no_lan.exit_node_allow_lan_access = false;
    assert!(c1.apply_routes(&exit_no_lan).is_err());
    assert!(!b1.ops().iter().any(|o| matches!(
        o,
        Op::RuleAdd(_) | Op::RuleDel(_) | Op::RouteReplace(_, _, _)
    )));

    c1.apply_routes(&base_routes()).unwrap();
    assert_eq!(
        b1.rules()
            .iter()
            .filter(|r| r.family == IpFamily::V4 && r.priority == 5266)
            .count(),
        2
    );
    let mut exit_allow_lan = exit_no_lan;
    exit_allow_lan.exit_node_allow_lan_access = true;
    assert!(c1.apply_routes(&exit_allow_lan).is_err());

    // 2. Crash-leftover V6 `5265` + stale V6 route + admin selector conflict at V6 `5260`:
    //    non-exit dual-stack `apply_routes` clears `desired_v6`, detaches orphaned V6 `5265`,
    //    prunes stale V6 `table 5280` route, and latches `table_initialized = true`.
    let b2 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b2.0.lock().unwrap();
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6("fd7a:115c:a1e0::99/128".parse().unwrap()),
            RouteAction::Unicast { oif: 9 },
        ));
        FakeBackend::push_rule_from_spec(&mut st.rules, &rule_lookup_table(IpFamily::V6));
        st.rules.push(FibRule {
            family: IpFamily::V6,
            priority: 5260,
            action: FR_ACT_TO_TBL,
            table: RT_TABLE_MAIN,
            fwmark: None,
            fwmask: None,
            suppress_prefixlen: Some(0),
            has_selectors: true,
        });
    }
    let mut c2 = LinuxHostNetCore::new(
        b2.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: true,
        },
    );
    c2.apply_routes(&base_routes()).unwrap();
    assert!(c2.table_initialized);
    assert!(c2.v6_orphans_cleaned);
    assert!(
        !b2.rules()
            .iter()
            .any(|r| r.matches(&rule_lookup_table(IpFamily::V6)))
    );
    assert!(
        b2.routes_in_table(5280)
            .iter()
            .all(|(p, _)| matches!(p, IpPrefix::V4(_)))
    );

    // 3. `kernel_ipv6_enabled == false` gates `iface_ipv6_enabled == true`, installing zero V6
    // routes or `self_v6` addresses.
    let b3 = FakeBackend::with_iface("keel0", 5);
    let mut c3 = LinuxHostNetCore::new(
        b3.clone(),
        StaticProbe {
            kernel_v6: false,
            iface_v6: true,
        },
    );
    c3.apply_routes(&base_routes()).unwrap();
    assert!(b3.addrs_v6().is_empty());
    assert!(
        b3.routes_in_table(5280)
            .iter()
            .all(|(p, _)| matches!(p, IpPrefix::V4(_)))
    );
}

#[test]
fn multiple_tables_disabled_never_clobbers_main_degrades_non_exit_v6_and_fails_exit() {
    // 1. `CONFIG_IP_MULTIPLE_TABLES=n`: fail closed at preflight before any table 5280 call!
    let b1 = FakeBackend::with_iface("keel0", 5);
    b1.0.lock().unwrap().v4_rules_unsupported = true;
    let mut c1 = LinuxHostNetCore::new(
        b1.clone(),
        StaticProbe {
            kernel_v6: false,
            iface_v6: false,
        },
    );
    assert!(c1.apply_routes(&base_routes()).is_err());
    assert!(!b1.ops().iter().any(|o| matches!(
        o,
        Op::ListTableRoutes(_, _) | Op::RouteReplace(_, _, _) | Op::RuleAdd(_)
    )));

    // 2. `CONFIG_IPV6_MULTIPLE_TABLES=n`: non-exit dual-stack succeeds with zero V6 table/rule
    // mutations, assigns and tracks `self_v6` `/128`, latches both `v6_rules_unsupported` and
    // `table_initialized`, and removes `self_v6` cleanly on change and teardown.
    let b2 = FakeBackend::with_iface("keel0", 5);
    b2.0.lock().unwrap().v6_rules_unsupported = true;
    let mut c2 = LinuxHostNetCore::new(
        b2.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: true,
        },
    );
    let mut r = base_routes();
    c2.apply_routes(&r).unwrap();
    assert!(c2.v6_rules_unsupported);
    assert!(c2.table_initialized);
    assert!(!b2.ops().iter().any(|o| {
        matches!(
            o,
            Op::ListTableRoutes(IpFamily::V6, _)
                | Op::RouteReplace(5280, IpPrefix::V6(_), _)
                | Op::PruneStale(IpFamily::V6, _)
        ) || matches!(o, Op::RuleAdd(s) if s.family == IpFamily::V6)
    }));
    let self_v6_a: Ipv6Net = "fd7a:115c:a1e0::1/128".parse().unwrap();
    assert_eq!(b2.addrs_v6(), vec![(5, self_v6_a)]);

    // Subsequent apply skips `ListRules(V6)` and `ListTableRoutes(V6)` completely, and emits
    // zero route/address replacements when live kernel V4 state is intact.
    b2.clear_ops();
    c2.apply_routes(&r).unwrap();
    assert!(!b2.ops().iter().any(|o| matches!(
        o,
        Op::ListRules(IpFamily::V6)
            | Op::ListTableRoutes(IpFamily::V6, _)
            | Op::RouteReplace(_, _, _)
            | Op::AddrReplaceV4(_, _)
            | Op::AddrReplaceV6(_, _)
    )));

    // Rotating `self_v6` deletes old `/128` before adding new `/128`.
    let self_v6_b: Ipv6Net = "fd7a:115c:a1e0::9/128".parse().unwrap();
    r.self_v6 = Some(self_v6_b);
    c2.apply_routes(&r).unwrap();
    assert_eq!(b2.addrs_v6(), vec![(5, self_v6_b)]);

    // Teardown removes `self_v6` without issuing V6 rule dump or V6 table flush.
    b2.clear_ops();
    c2.teardown_routes();
    assert!(b2.addrs_v6().is_empty());
    assert!(!b2.ops().iter().any(|o| matches!(
        o,
        Op::ListRules(IpFamily::V6) | Op::FlushTable(IpFamily::V6, _)
    )));

    // 3. `CONFIG_IPV6_MULTIPLE_TABLES=n` with exit node configured fails closed at preflight
    // before any `RouteReplace` (never writes `/1` blackholes or routes into `fib6_main_tbl`).
    let b3 = FakeBackend::with_iface("keel0", 5);
    b3.0.lock().unwrap().v6_rules_unsupported = true;
    let mut c3 = LinuxHostNetCore::new(
        b3.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: true,
        },
    );
    let mut exit_v6 = base_routes();
    exit_v6.exit_node_configured = true;
    assert!(c3.apply_routes(&exit_v6).is_err());
    assert!(
        !b3.ops()
            .iter()
            .any(|o| matches!(o, Op::RouteReplace(_, _, _) | Op::ListTableRoutes(_, _)))
    );
}

#[test]
fn stuck_5265_or_5267_and_unverified_v6_orphan_preserve_bypasses_and_allow_new_ifname() {
    let probe = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    let [v6_low, v6_high] = ipv6_blackhole_prefixes();

    // 1. `blocked_5265` during `teardown_routes()` stops BEFORE stripping `5260/5245/5240` or
    // flushing `table 5280`, AND during `detach_policy_rules` preserves V6 `5260/5245/5240`
    // (deferring in non-exit mode with tracked flags intact, and failing closed in exit mode).
    let b1 = FakeBackend::with_iface("keel0", 5);
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe);
    c1.apply_routes(&base_routes()).unwrap();
    {
        let mut st = b1.0.lock().unwrap();
        for fam in [IpFamily::V4, IpFamily::V6] {
            st.rules.insert(
                0,
                FibRule {
                    family: fam,
                    priority: 5265,
                    action: FR_ACT_TO_TBL,
                    table: KEEL_ROUTE_TABLE_ID,
                    fwmark: None,
                    fwmask: None,
                    suppress_prefixlen: None,
                    has_selectors: true,
                },
            );
        }
    }
    let mut non_exit_v6_empty = base_routes();
    non_exit_v6_empty.routed_v6.clear();
    b1.clear_ops();
    c1.apply_routes(&non_exit_v6_empty).unwrap();
    // V6 detach deferred because `5265` is blocked: `5260/5245/5240` stayed, `rules_v6_installed`
    // and `rules_v6_suppress_main` remained truthful (`Some(true)`), and no V6 rules were deleted.
    assert!(c1.rules_v6_installed);
    assert_eq!(c1.rules_v6_suppress_main, Some(true));
    assert!(
        b1.rules()
            .iter()
            .any(|r| r.matches(&rule_suppress_main(IpFamily::V6)))
    );
    assert!(
        !b1.ops()
            .iter()
            .any(|o| matches!(o, Op::RuleDel(s) if s.family == IpFamily::V6))
    );

    // When leaving V6 exit mode (`prev_v6_suppress == Some(false)`), V6 `blocked_5265` fails closed!
    let b1_exit = FakeBackend::with_iface("keel0", 5);
    let mut c1_exit = LinuxHostNetCore::new(b1_exit.clone(), probe);
    let mut exit_r = base_routes();
    exit_r.routed = vec!["0.0.0.0/0".parse().unwrap()];
    exit_r.exit_node_allow_lan_access = false;
    c1_exit.apply_routes(&exit_r).unwrap();
    b1_exit.0.lock().unwrap().rules.insert(
        0,
        FibRule {
            family: IpFamily::V6,
            priority: 5265,
            action: FR_ACT_TO_TBL,
            table: KEEL_ROUTE_TABLE_ID,
            fwmark: None,
            fwmask: None,
            suppress_prefixlen: None,
            has_selectors: true,
        },
    );
    b1_exit.clear_ops();
    assert!(c1_exit.apply_routes(&non_exit_v6_empty).is_err());
    assert!(
        !b1_exit
            .ops()
            .iter()
            .any(|o| matches!(o, Op::RuleDel(_) | Op::RuleAdd(_)))
    );

    b1.clear_ops();
    c1.teardown_routes();
    assert!(
        !b1.ops()
            .iter()
            .any(|o| matches!(o, Op::FlushTable(IpFamily::V4 | IpFamily::V6, 5280)))
    );
    assert!(
        b1.rules()
            .iter()
            .any(|r| r.matches(&rule_suppress_main(IpFamily::V4)))
    );
    assert!(
        b1.rules()
            .iter()
            .any(|r| r.matches(&rule_fwmark_main(IpFamily::V4)))
    );
    assert!(
        b1.rules()
            .iter()
            .any(|r| r.matches(&rule_suppress_main(IpFamily::V6)))
    );
    assert!(b1.routes_in_table(5280).contains(&(
        IpPrefix::V4("100.64.0.2/32".parse().unwrap()),
        RouteAction::Unicast { oif: 5 }
    )));

    // 2. Unverified V6 orphan (`!v6_orphans_cleaned`) + `list_rules(V6)` failing at teardown
    // treats `UnknownNoFallback` as `v6_stuck = true` and preserves V6 `table 5280` blackholes,
    // then cleans up completely once `list_rules(V6)` recovers.
    let b2 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b2.0.lock().unwrap();
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6(v6_low),
            RouteAction::Blackhole,
        ));
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6(v6_high),
            RouteAction::Blackhole,
        ));
        for spec in [
            rule_post_table_suppress_main(IpFamily::V6),
            rule_post_table_unreachable(IpFamily::V6),
        ] {
            FakeBackend::push_rule_from_spec(&mut st.rules, &spec);
        }
        st.fail_list_rules_if = Some(Box::new(|_, fam| fam == IpFamily::V6));
    }
    let mut c2 = LinuxHostNetCore::new(
        b2.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: false,
        },
    );
    let mut non_exit = base_routes();
    non_exit.routed_v6.clear();
    c2.apply_routes(&non_exit).unwrap();
    assert!(!c2.v6_orphans_cleaned);

    b2.clear_ops();
    c2.teardown_routes();
    assert!(
        !b2.ops()
            .iter()
            .any(|o| matches!(o, Op::FlushTable(IpFamily::V6, 5280)))
    );
    assert!(
        b2.routes_in_table(5280)
            .contains(&(IpPrefix::V6(v6_low), RouteAction::Blackhole))
    );

    b2.0.lock().unwrap().fail_list_rules_if = None;
    c2.teardown_routes();
    assert!(b2.routes_in_table(5280).is_empty());
    assert!(b2.rules().is_empty());

    // 3. `v6_stuck` teardown followed by `apply_routes` with a new `if_name` (`"keel1"`)
    // does not panic on `if_name` change, resets `table_initialized`, and drops `self_v6`
    // when `self_v6` becomes `None`.
    let b3 = FakeBackend::with_iface("keel0", 5);
    b3.0.lock()
        .unwrap()
        .if_indices
        .insert("keel1".to_owned(), 9);
    let mut c3 = LinuxHostNetCore::new(b3.clone(), probe);
    c3.apply_routes(&base_routes()).unwrap();
    {
        let mut st = b3.0.lock().unwrap();
        st.rules.insert(
            0,
            FibRule {
                family: IpFamily::V6,
                priority: 5265,
                action: FR_ACT_TO_TBL,
                table: KEEL_ROUTE_TABLE_ID,
                fwmark: None,
                fwmask: None,
                suppress_prefixlen: None,
                has_selectors: true,
            },
        );
    }
    c3.teardown_routes();
    assert!(!c3.table_initialized);

    // Removing `self_v6` cleanly removes old `/128`, and new `"keel1"` succeeds cleanly!
    let mut keel1_routes = base_routes();
    keel1_routes.if_name = "keel1".to_owned();
    keel1_routes.self_v6 = None;
    c3.apply_routes(&keel1_routes).unwrap();
    assert!(b3.addrs_v6().is_empty());
    assert!(b3.routes_in_table(5280).contains(&(
        IpPrefix::V4("100.64.0.2/32".parse().unwrap()),
        RouteAction::Unicast { oif: 9 }
    )));
}

#[test]
fn apply_dns_with_retains_dns_if_on_disable_iface_change_and_teardown_revert_errors() {
    let mut dns_if: Option<String> = None;
    let mut calls: Vec<Vec<String>> = Vec::new();
    let make_dns = |if_name: &str, domains: &[&str], ns: &[Ipv4Addr]| HostDns {
        if_name: if_name.to_owned(),
        nameservers: ns.to_vec(),
        match_domains: domains.iter().map(|s| (*s).to_owned()).collect(),
        ..Default::default()
    };

    // 1. Initial apply sets default-route -> domain -> dns in order and records `dns_if`.
    let d0 = make_dns("keel0", &["ts.net"], &[Ipv4Addr::new(100, 100, 100, 100)]);
    apply_dns_with(&mut dns_if, &d0, |argv| {
        calls.push(argv.to_vec());
        Ok(true)
    })
    .unwrap();
    assert_eq!(dns_if.as_deref(), Some("keel0"));
    assert_eq!(
        calls,
        vec![
            vec!["--no-ask-password", "default-route", "keel0", "false"],
            vec!["--no-ask-password", "domain", "keel0", "ts.net"],
            vec!["--no-ask-password", "dns", "keel0", "100.100.100.100"],
        ]
    );

    // 2. Disable failure on `revert` returns `Err` AND retains `dns_if` for subsequent retry.
    let d_off = make_dns("keel0", &[], &[]);
    let err = apply_dns_with(&mut dns_if, &d_off, |_| {
        Err(HostNetError::Dns("dbus timeout".to_owned()))
    });
    assert!(err.is_err());
    assert_eq!(dns_if.as_deref(), Some("keel0"));

    // Retry succeeds and clears `dns_if`.
    calls.clear();
    apply_dns_with(&mut dns_if, &d_off, |argv| {
        calls.push(argv.to_vec());
        Ok(true)
    })
    .unwrap();
    assert!(dns_if.is_none());
    assert_eq!(calls, vec![vec!["--no-ask-password", "revert", "keel0"]]);

    // 3. Interface change where `revert` of old iface fails retains old `dns_if` and does not
    // configure the new interface; retry succeeds cleanly.
    apply_dns_with(&mut dns_if, &d0, |_| Ok(true)).unwrap();
    let d1 = make_dns("keel1", &["ts.net"], &[Ipv4Addr::new(100, 100, 100, 100)]);
    calls.clear();
    let err2 = apply_dns_with(&mut dns_if, &d1, |argv| {
        calls.push(argv.to_vec());
        Err(HostNetError::Dns("revert failed".to_owned()))
    });
    assert!(err2.is_err());
    assert_eq!(dns_if.as_deref(), Some("keel0"));
    assert_eq!(calls, vec![vec!["--no-ask-password", "revert", "keel0"]]);

    calls.clear();
    apply_dns_with(&mut dns_if, &d1, |argv| {
        calls.push(argv.to_vec());
        Ok(true)
    })
    .unwrap();
    assert_eq!(dns_if.as_deref(), Some("keel1"));
    assert_eq!(calls[0], vec!["--no-ask-password", "revert", "keel0"]);
    assert_eq!(
        calls[1],
        vec!["--no-ask-password", "default-route", "keel1", "false"]
    );

    // 4. Teardown revert failure retains `dns_if`; subsequent retry clears it.
    teardown_dns_with(&mut dns_if, |_| {
        Err(HostNetError::Dns("transient".to_owned()))
    });
    assert_eq!(dns_if.as_deref(), Some("keel1"));
    teardown_dns_with(&mut dns_if, |_| Ok(true));
    assert!(dns_if.is_none());

    // 5. `Ok(false)` (binary missing / disappeared mid-apply) on `revert` NEVER clears `dns_if`.
    apply_dns_with(&mut dns_if, &d0, |_| Ok(true)).unwrap();
    assert_eq!(dns_if.as_deref(), Some("keel0"));
    assert!(apply_dns_with(&mut dns_if, &d_off, |_| Ok(false)).is_err());
    assert_eq!(dns_if.as_deref(), Some("keel0"));
    teardown_dns_with(&mut dns_if, |_| Ok(false));
    assert_eq!(dns_if.as_deref(), Some("keel0"));
    // Mid-apply disappearance (`default-route` Ok(true), `domain` & rollback `revert` Ok(false)).
    assert!(
        apply_dns_with(&mut dns_if, &d0, |argv| {
            Ok(argv.get(1).map(String::as_str) == Some("default-route"))
        })
        .is_err()
    );
    assert_eq!(dns_if.as_deref(), Some("keel0"));
}

#[test]
fn post_commit_route_and_addr_del_errors_surface_retain_state_and_recover_on_retry() {
    let probe = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    let v4_low: Ipv4Net = "0.0.0.0/1".parse().unwrap();
    let [v6_low, v6_high] = ipv6_blackhole_prefixes();

    // Part A: Failed post-commit V4 obsolete route delete surfaces `Err`, resets
    // `table_initialized = false`, retains the stuck prefix, and cleans up on retry.
    let b1 = FakeBackend::with_iface("keel0", 5);
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe);
    let mut exit_v4 = base_routes();
    exit_v4.exit_node_configured = true;
    exit_v4.routed_v6.clear();
    c1.apply_routes(&exit_v4).unwrap();
    assert!(c1.table_initialized);

    let non_exit_v4 = HostRoutes {
        routed_v6: Vec::new(),
        ..base_routes()
    };
    b1.0.lock().unwrap().fail_route_del = Some(Box::new(move |_, p, a| {
        *p == IpPrefix::V4(v4_low) && *a == RouteAction::Unicast { oif: 5 }
    }));
    assert!(c1.apply_routes(&non_exit_v4).is_err());
    assert!(!c1.table_initialized);
    assert!(!c1.installed_routes.contains(&v4_low));
    assert!(c1.pending_del_routes.contains(&(5, v4_low)));
    assert!(
        b1.routes_in_table(5280)
            .contains(&(IpPrefix::V4(v4_low), RouteAction::Unicast { oif: 5 }))
    );
    b1.0.lock().unwrap().fail_route_del = None;
    c1.apply_routes(&non_exit_v4).unwrap();
    assert!(c1.table_initialized);
    assert!(!c1.installed_routes.contains(&v4_low));
    assert!(c1.pending_del_routes.is_empty());
    assert!(
        !b1.routes_in_table(5280)
            .iter()
            .any(|(p, _)| *p == IpPrefix::V4(v4_low))
    );

    // Part B: Partial blackhole delete failure (only `8000::/1` fails) surfaces `Err`,
    // retains `[8000::/1]` in `installed_v6_blackholes`, re-installs `::/1` if exit mode
    // is re-applied, and cleans both cleanly once `fail_route_del` clears.
    let b2 = FakeBackend::with_iface("keel0", 5);
    let mut c2 = LinuxHostNetCore::new(b2.clone(), probe);
    c2.apply_routes(&exit_v4).unwrap();
    assert_eq!(c2.installed_v6_blackholes, vec![v6_low, v6_high]);

    b2.0.lock().unwrap().fail_route_del = Some(Box::new(move |_, p, a| {
        *p == IpPrefix::V6(v6_high) && *a == RouteAction::Blackhole
    }));
    assert!(c2.apply_routes(&non_exit_v4).is_err());
    assert!(!c2.table_initialized);
    assert!(c2.installed_v6_blackholes.is_empty());
    assert_eq!(c2.pending_del_v6_blackholes, vec![v6_high]);
    assert!(
        !b2.routes_in_table(5280)
            .contains(&(IpPrefix::V6(v6_low), RouteAction::Blackhole))
    );
    assert!(
        b2.routes_in_table(5280)
            .contains(&(IpPrefix::V6(v6_high), RouteAction::Blackhole))
    );

    // Re-entering V4-only exit mode must re-install the deleted `::/1` blackhole.
    b2.0.lock().unwrap().fail_route_del = None;
    c2.apply_routes(&exit_v4).unwrap();
    assert_eq!(c2.installed_v6_blackholes, vec![v6_low, v6_high]);
    assert!(
        b2.routes_in_table(5280)
            .contains(&(IpPrefix::V6(v6_low), RouteAction::Blackhole))
    );
    assert!(
        b2.routes_in_table(5280)
            .contains(&(IpPrefix::V6(v6_high), RouteAction::Blackhole))
    );
    c2.apply_routes(&non_exit_v4).unwrap();
    assert!(c2.table_initialized);
    assert!(c2.installed_v6_blackholes.is_empty());
    assert!(
        !b2.routes_in_table(5280)
            .iter()
            .any(|(_, a)| *a == RouteAction::Blackhole)
    );

    // Part C: `addr_del_v6` failure when updating `self_v6` retains old `installed_self_v6`
    // without leaking a second `/128`, and retry removes the old address and adds the new one.
    let b3 = FakeBackend::with_iface("keel0", 5);
    let mut c3 = LinuxHostNetCore::new(b3.clone(), probe);
    let old_self: Ipv6Net = "fd7a:115c:a1e0::1/128".parse().unwrap();
    let new_self: Ipv6Net = "fd7a:115c:a1e0::9/128".parse().unwrap();
    c3.apply_routes(&base_routes()).unwrap();
    assert_eq!(c3.installed_self_v6, Some((5, old_self)));

    b3.0.lock().unwrap().fail_addr_del_v6 = true;
    let updated_self = HostRoutes {
        self_v6: Some(new_self),
        ..base_routes()
    };
    c3.apply_routes(&updated_self).unwrap();
    assert_eq!(c3.installed_self_v6, Some((5, old_self)));
    assert_eq!(b3.addrs_v6(), vec![(5, old_self)]);

    b3.0.lock().unwrap().fail_addr_del_v6 = false;
    c3.apply_routes(&updated_self).unwrap();
    assert_eq!(c3.installed_self_v6, Some((5, new_self)));
    assert_eq!(b3.addrs_v6(), vec![(5, new_self)]);
}

#[test]
fn exit_allow_lan_v6_recovery_prunes_blackholes_behind_blocked_5265_and_fails_on_list_err() {
    let probe = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    let [v6_low, v6_high] = ipv6_blackhole_prefixes();

    // Part A: Crash-leftover V6 rules `[5240, 5245, 5260, admin_selector_5265, keel_5265]`
    // (confirmed no `5267`) and V6 blackholes in `table 5280` -> non-exit `apply_routes`
    // immediately prunes V6 `table 5280` blackholes while keeping `table_initialized = false`
    // until the blocking selector rule at `5265` clears.
    let b1 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b1.0.lock().unwrap();
        for spec in [
            rule_fwmark_main(IpFamily::V6),
            rule_fwmark_default(IpFamily::V6),
            rule_suppress_main(IpFamily::V6),
        ] {
            FakeBackend::push_rule_from_spec(&mut st.rules, &spec);
        }
        st.rules.push(FibRule {
            family: IpFamily::V6,
            priority: 5265,
            action: FR_ACT_TO_TBL,
            table: KEEL_ROUTE_TABLE_ID,
            fwmark: None,
            fwmask: None,
            suppress_prefixlen: None,
            has_selectors: true,
        });
        FakeBackend::push_rule_from_spec(&mut st.rules, &rule_lookup_table(IpFamily::V6));
        st.routes.push((
            IpFamily::V6,
            KEEL_ROUTE_TABLE_ID,
            IpPrefix::V6(v6_low),
            RouteAction::Blackhole,
        ));
        st.routes.push((
            IpFamily::V6,
            KEEL_ROUTE_TABLE_ID,
            IpPrefix::V6(v6_high),
            RouteAction::Blackhole,
        ));
    }
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe);
    let non_exit_v4_only = HostRoutes {
        routed_v6: Vec::new(),
        ..base_routes()
    };
    c1.apply_routes(&non_exit_v4_only).unwrap();
    assert!(!c1.v6_orphans_cleaned);
    assert!(!c1.table_initialized);
    assert!(
        b1.routes_in_table(5280)
            .iter()
            .all(|(p, _)| matches!(p, IpPrefix::V4(_))),
        "V6 blackholes in table 5280 must be pruned immediately behind blocked 5265 when 5267 is confirmed absent"
    );

    // Once admin selector rule clears, retry detaches `5265` and completes `table_initialized`.
    b1.0.lock()
        .unwrap()
        .rules
        .retain(|r| !(r.family == IpFamily::V6 && r.priority == 5265 && r.has_selectors));
    c1.apply_routes(&non_exit_v4_only).unwrap();
    assert!(c1.v6_orphans_cleaned);
    assert!(c1.table_initialized);

    // Part B: Active V6 exit-allow-LAN (`rules_v6_suppress_main == Some(true)` with
    // `installed_v6_blackholes`) MUST fail closed if `list_rules(V6)` fails when leaving exit.
    let b2 = FakeBackend::with_iface("keel0", 5);
    let mut c2 = LinuxHostNetCore::new(b2.clone(), probe);
    let mut exit_allow_lan = base_routes();
    exit_allow_lan.exit_node_configured = true;
    exit_allow_lan.exit_node_allow_lan_access = true;
    exit_allow_lan.routed_v6.clear();
    c2.apply_routes(&exit_allow_lan).unwrap();
    assert_eq!(c2.rules_v6_suppress_main, Some(false));
    assert_eq!(c2.installed_v6_blackholes, vec![v6_low, v6_high]);

    b2.0.lock().unwrap().fail_list_rules_if = Some(Box::new(|_, fam| fam == IpFamily::V6));
    assert!(c2.apply_routes(&non_exit_v4_only).is_err());

    b2.0.lock().unwrap().fail_list_rules_if = None;
    c2.apply_routes(&non_exit_v4_only).unwrap();
    assert!(!c2.rules_v6_installed);
    assert!(c2.installed_v6_blackholes.is_empty());
    assert!(
        b2.routes_in_table(5280)
            .iter()
            .all(|(p, _)| matches!(p, IpPrefix::V4(_)))
    );
}

#[test]
fn rollback_refuses_5267_when_critical_bypass_was_missing_and_dns_update_disappearance_errors() {
    let probe = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };

    // Part A: Pre-existing V6 rules `[5240, 5245, 5266, 5267]` (missing `5265`): upgrading
    // V6 rules adds `5265` (`added_5265 = true`) and deletes `5267` (`deleted_5267 = true`);
    // if V4 rule setup subsequently fails, rollback strips newly added `5265` and MUST NOT
    // re-add `5267 unreachable` without `5265`.
    let b1 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b1.0.lock().unwrap();
        for spec in [
            rule_fwmark_main(IpFamily::V6),
            rule_fwmark_default(IpFamily::V6),
            rule_post_table_suppress_main(IpFamily::V6),
            rule_post_table_unreachable(IpFamily::V6),
        ] {
            FakeBackend::push_rule_from_spec(&mut st.rules, &spec);
        }
    }
    b1.0.lock().unwrap().fail_rule_add = Some(Box::new(|_, s| {
        s.family == IpFamily::V4 && s.priority == 5260
    }));
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe);
    let mut non_exit = base_routes();
    non_exit.routed_v6.clear();
    assert!(c1.apply_routes(&non_exit).is_err());
    assert!(
        !b1.rules()
            .iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V6))),
        "rollback must not restore 5267 unreachable when critical bypass 5265 was missing pre-transition"
    );
    assert!(
        !b1.rules()
            .iter()
            .any(|r| r.matches(&rule_lookup_table(IpFamily::V6))),
        "rollback must remove newly added 5265"
    );
    assert!(
        !b1.rules()
            .iter()
            .any(|r| r.matches(&rule_suppress_main(IpFamily::V6))),
        "rollback must also remove newly added 5260 so rules never leak across teardown"
    );
    c1.teardown_routes();
    assert!(
        !b1.rules()
            .iter()
            .any(|r| r.matches(&rule_suppress_main(IpFamily::V6)))
    );

    // Part B: In-place split-DNS update when `dns_if` is already `Some("keel0")` and
    // `resolvectl default-route` returns `Ok(false)` (binary missing) MUST error and retain
    // `dns_if`.
    let mut dns_if = None;
    let d0 = HostDns {
        if_name: "keel0".to_owned(),
        nameservers: vec![Ipv4Addr::new(100, 100, 100, 100)],
        match_domains: vec!["ts.net".to_owned()],
        ..Default::default()
    };
    apply_dns_with(&mut dns_if, &d0, |_| Ok(true)).unwrap();
    assert_eq!(dns_if.as_deref(), Some("keel0"));

    let d_update = HostDns {
        if_name: "keel0".to_owned(),
        nameservers: vec![Ipv4Addr::new(100, 100, 100, 101)],
        match_domains: vec!["corp.ts.net".to_owned()],
        ..Default::default()
    };
    assert!(apply_dns_with(&mut dns_if, &d_update, |_| Ok(false)).is_err());
    assert_eq!(dns_if.as_deref(), Some("keel0"));
}

#[test]
fn rollback_removes_added_5260_when_5267_unrestored_and_fails_closed_on_list_err() {
    let probe = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };

    // Part A: Strict exit mode with `[keel_5266, admin_selector_5266]` in V6 RPDB:
    // transitioning to `exit_node_allow_lan_access = true` adds V6 `5260`, deletes `5267` and
    // `keel_5266`, then fails on V4 `rule_add(5260)`. Rollback refuses shadowed `5266`/`5267`
    // AND removes newly-added V6 `5260` so strict exit mode never leaks plaintext LAN traffic.
    let b1 = FakeBackend::with_iface("keel0", 5);
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe);
    let mut exit_no_lan = base_routes();
    exit_no_lan.exit_node_configured = true;
    exit_no_lan.exit_node_allow_lan_access = false;
    exit_no_lan.routed_v6.clear();
    c1.apply_routes(&exit_no_lan).unwrap();
    b1.0.lock().unwrap().rules.push(FibRule {
        family: IpFamily::V6,
        priority: 5266,
        action: FR_ACT_TO_TBL,
        table: RT_TABLE_MAIN,
        fwmark: None,
        fwmask: None,
        suppress_prefixlen: Some(0),
        has_selectors: true,
    });

    b1.0.lock().unwrap().fail_rule_add = Some(Box::new(|_, s| {
        s.family == IpFamily::V4 && s.priority == 5260
    }));
    let non_exit = HostRoutes {
        routed_v6: Vec::new(),
        ..base_routes()
    };
    assert!(c1.apply_routes(&non_exit).is_err());
    assert!(
        !b1.rules()
            .iter()
            .any(|r| r.matches(&rule_suppress_main(IpFamily::V6))),
        "strict exit rollback must remove newly-added pref 5260 even when 5267 cannot be restored"
    );
    assert!(
        !b1.rules()
            .iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V6)))
    );

    // Part B: Detaching V6 exit rules deletes `5267`, then an unrecorded ACK failure deletes
    // `5265` in the kernel while returning `Err`; if rollback's `list_rules` also fails
    // (`live_dump == None`), rollback MUST refuse to re-add unbypassed `5267 unreachable`.
    let b2 = FakeBackend::with_iface("keel0", 5);
    let mut c2 = LinuxHostNetCore::new(b2.clone(), probe);
    c2.apply_routes(&exit_no_lan).unwrap();
    {
        let mut st = b2.0.lock().unwrap();
        st.fail_rule_del_ack = Some(Box::new(|_, s| {
            s.family == IpFamily::V6 && s.priority == 5265
        }));
        let base_calls = st.list_rules_calls;
        // Preflight reads V4 (base_calls) + V6 (base_calls + 1); rollback runs after detach's
        // post-5267 check (base_calls + 2) and must fail (`call_idx >= base_calls + 3`).
        st.fail_list_rules_if = Some(Box::new(move |call_idx, fam| {
            fam == IpFamily::V6 && call_idx >= base_calls + 3
        }));
    }
    let non_exit_v4 = HostRoutes {
        routed_v6: Vec::new(),
        ..base_routes()
    };
    assert!(c2.apply_routes(&non_exit_v4).is_err());
    assert!(
        b2.rules()
            .iter()
            .any(|r| r.matches(&rule_lookup_table(IpFamily::V6))),
        "pre-marked deleted 5265 must still be restored during rollback after ACK loss"
    );
    assert!(
        !b2.rules()
            .iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V6))),
        "rollback must not re-add 5267 unreachable when live RPDB verification failed"
    );
}

#[test]
fn cross_if_index_route_del_failure_tracks_pending_del_and_surfaces_err_until_cleared() {
    let probe = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    let v4_low: Ipv4Net = "0.0.0.0/1".parse().unwrap();
    let v6_low: Ipv6Net = "::/1".parse().unwrap();

    // Part A: Cross-`if_index` leave-exit failure (`oif 5 -> 6`) tracks `(5, net)` in
    // `pending_del_routes` / `pending_del_routes_v6` so retries keep returning `Err` instead of
    // swallowing repeated delete failures via `route_prune_best_effort`, and succeed once cleared.
    let b1 = FakeBackend::with_iface("keel0", 5);
    b1.0.lock()
        .unwrap()
        .if_indices
        .insert("keel1".to_owned(), 6);
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe);
    let mut exit_dual = base_routes();
    exit_dual.exit_node_configured = true;
    exit_dual.routed_v6.push("::/0".parse().unwrap());
    c1.apply_routes(&exit_dual).unwrap();

    b1.0.lock().unwrap().fail_route_del = Some(Box::new(move |_, p, a| {
        *a == RouteAction::Unicast { oif: 5 }
            && (*p == IpPrefix::V4(v4_low) || *p == IpPrefix::V6(v6_low))
    }));
    let mut non_exit_keel1 = base_routes();
    non_exit_keel1.if_name = "keel1".to_owned();
    non_exit_keel1.routed_v6.clear();

    assert!(c1.apply_routes(&non_exit_keel1).is_err());
    assert!(!c1.table_initialized);
    assert_eq!(c1.pending_del_routes, vec![(5, v4_low)]);
    assert_eq!(c1.pending_del_routes_v6, vec![(5, v6_low)]);

    // Retry with same_if_index == true while failure persists must STILL return `Err`.
    assert!(c1.apply_routes(&non_exit_keel1).is_err());
    assert!(!c1.table_initialized);
    assert_eq!(c1.pending_del_routes, vec![(5, v4_low)]);
    assert_eq!(c1.pending_del_routes_v6, vec![(5, v6_low)]);

    b1.0.lock().unwrap().fail_route_del = None;
    c1.apply_routes(&non_exit_keel1).unwrap();
    assert!(c1.table_initialized);
    assert!(c1.pending_del_routes.is_empty());
    assert!(c1.pending_del_routes_v6.is_empty());
    assert!(
        !b1.routes_in_table(5280)
            .iter()
            .any(|(p, _)| *p == IpPrefix::V4(v4_low) || *p == IpPrefix::V6(v6_low))
    );

    // Part B: Overwriting a pending cross-`if_index` prefix in-place on `oif 6` drops the
    // superseded `pending_del_routes` entry without deleting the new `oif 6` route.
    let b2 = FakeBackend::with_iface("keel0", 5);
    b2.0.lock()
        .unwrap()
        .if_indices
        .insert("keel1".to_owned(), 6);
    let mut c2 = LinuxHostNetCore::new(b2.clone(), probe);
    c2.apply_routes(&exit_dual).unwrap();
    b2.0.lock().unwrap().fail_route_del = Some(Box::new(move |_, p, a| {
        *p == IpPrefix::V4(v4_low) && *a == RouteAction::Unicast { oif: 5 }
    }));
    assert!(c2.apply_routes(&non_exit_keel1).is_err());
    assert_eq!(c2.pending_del_routes, vec![(5, v4_low)]);

    let mut exit_keel1 = exit_dual;
    exit_keel1.if_name = "keel1".to_owned();
    c2.apply_routes(&exit_keel1).unwrap();
    assert!(c2.pending_del_routes.is_empty());
    assert!(
        b2.routes_in_table(5280)
            .contains(&(IpPrefix::V4(v4_low), RouteAction::Unicast { oif: 6 }))
    );
}

#[test]
fn ack_failed_route_del_reinstalls_missing_routes_from_live_dump_and_rolls_back_truthfully() {
    let probe = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    let v4_low: Ipv4Net = "0.0.0.0/1".parse().unwrap();
    let v4_high: Ipv4Net = "128.0.0.0/1".parse().unwrap();
    let [v6_low, v6_high] = ipv6_blackhole_prefixes();

    let b1 = FakeBackend::with_iface("keel0", 5);
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe);
    let mut exit_v4 = base_routes();
    exit_v4.exit_node_configured = true;
    exit_v4.exit_node_allow_lan_access = true;
    exit_v4.routed_v6.clear();
    c1.apply_routes(&exit_v4).unwrap();

    // Kernel deletes `0.0.0.0/1` and `::/1 Blackhole`, then ACK fails (`ENOBUFS` / timeout).
    b1.0.lock().unwrap().fail_route_del_ack = Some(Box::new(move |_, p, a| {
        (*p == IpPrefix::V4(v4_low) && *a == RouteAction::Unicast { oif: 5 })
            || (*p == IpPrefix::V6(v6_low) && *a == RouteAction::Blackhole)
    }));
    let non_exit = HostRoutes {
        routed_v6: Vec::new(),
        ..base_routes()
    };
    assert!(c1.apply_routes(&non_exit).is_err());
    assert!(!c1.table_initialized);
    assert!(
        !b1.routes_in_table(5280)
            .iter()
            .any(|(p, _)| *p == IpPrefix::V4(v4_low) || *p == IpPrefix::V6(v6_low))
    );
    b1.0.lock().unwrap().fail_route_del_ack = None;

    // If re-entering exit mode now fails midway (before rule commit), `!table_init` rollback
    // deletes the newly-installed `0.0.0.0/1` and `::/1` rather than keeping phantoms.
    b1.0.lock().unwrap().fail_rule_add = Some(Box::new(|_, s| {
        s.family == IpFamily::V6 && s.priority == 5267
    }));
    assert!(c1.apply_routes(&exit_v4).is_err());
    assert!(
        !b1.routes_in_table(5280)
            .iter()
            .any(|(p, _)| *p == IpPrefix::V4(v4_low) || *p == IpPrefix::V6(v6_low))
    );
    b1.0.lock().unwrap().fail_rule_add = None;

    // Re-applying exit mode checks `pre_v4_routes` / `pre_v6_routes` live dump and re-installs
    // both missing `/1` routes despite phantom in-memory entries.
    c1.apply_routes(&exit_v4).unwrap();
    assert!(c1.table_initialized);
    let routes = b1.routes_in_table(5280);
    assert!(routes.contains(&(IpPrefix::V4(v4_low), RouteAction::Unicast { oif: 5 })));
    assert!(routes.contains(&(IpPrefix::V4(v4_high), RouteAction::Unicast { oif: 5 })));
    assert!(routes.contains(&(IpPrefix::V6(v6_low), RouteAction::Blackhole)));
    assert!(routes.contains(&(IpPrefix::V6(v6_high), RouteAction::Blackhole)));
}

#[test]
fn rule_add_ack_failure_and_stuck_5267_or_5265_rollback_preserve_bypasses_and_allow_teardown() {
    let probe_v4 = StaticProbe {
        kernel_v6: false,
        iface_v6: false,
    };
    let probe_dual = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    let mut exit_no_lan = base_routes();
    exit_no_lan.exit_node_configured = true;
    exit_no_lan.exit_node_allow_lan_access = false;
    exit_no_lan.routed_v6.clear();

    // Part A1: `rule_add` ACK failure on `5240` still removes the kernel-added `5240` rule.
    let b0 = FakeBackend::with_iface("keel0", 5);
    b0.0.lock().unwrap().fail_rule_add_ack = Some(Box::new(|_, s| {
        s.family == IpFamily::V4 && s.priority == 5240
    }));
    let mut c0 = LinuxHostNetCore::new(b0.clone(), probe_v4);
    assert!(c0.apply_routes(&base_routes()).is_err());
    assert!(b0.rules().is_empty());

    // Part A2: `rule_add` ACK failure on `5267` on a fresh host rolls back `5267` AND bypasses.
    let b1 = FakeBackend::with_iface("keel0", 5);
    b1.0.lock().unwrap().fail_rule_add_ack = Some(Box::new(|_, s| {
        s.family == IpFamily::V4 && s.priority == 5267
    }));
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe_v4);
    assert!(c1.apply_routes(&exit_no_lan).is_err());
    assert!(b1.rules().is_empty());
    assert!(b1.routes_in_table(5280).is_empty());

    // Part B1: Concurrent selector rule blocks `safe_rule_del_rollback` on newly-added `5267`:
    // rollback MUST preserve `5266/5265/5245/5240` bypasses ahead of surviving `5267`.
    let b2 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b2.0.lock().unwrap();
        st.on_rule_add = Some(Box::new(|_, s, rules| {
            if s.family == IpFamily::V6 && s.priority == 5267 {
                rules.insert(
                    0,
                    FibRule {
                        family: IpFamily::V6,
                        priority: 5267,
                        action: FR_ACT_UNREACHABLE,
                        table: 0,
                        fwmark: None,
                        fwmask: None,
                        suppress_prefixlen: None,
                        has_selectors: true,
                    },
                );
            }
        }));
        st.fail_rule_add = Some(Box::new(|_, s| {
            s.family == IpFamily::V4 && s.priority == 5267
        }));
    }
    let mut c2 = LinuxHostNetCore::new(b2.clone(), probe_dual);
    assert!(c2.apply_routes(&exit_no_lan).is_err());
    let r2 = b2.rules();
    assert!(
        r2.iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V6)))
    );
    for spec in [
        rule_post_table_suppress_main(IpFamily::V6),
        rule_lookup_table(IpFamily::V6),
        rule_fwmark_default(IpFamily::V6),
        rule_fwmark_main(IpFamily::V6),
    ] {
        assert!(
            r2.iter().any(|r| r.matches(&spec)),
            "bypasses must remain intact ahead of stuck 5267: missing {spec:?}"
        );
    }

    // Part B2: Transient `rule_del` failure on newly-added `5267` preserves bypasses and marks
    // stuck rules so subsequent `teardown_routes()` cleans up `5267..5240` once cleared.
    let b3 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b3.0.lock().unwrap();
        st.fail_rule_add_ack = Some(Box::new(|_, s| {
            s.family == IpFamily::V4 && s.priority == 5267
        }));
        st.fail_rule_del = Some(Box::new(|_, s| {
            s.family == IpFamily::V4 && s.priority == 5267
        }));
    }
    let mut c3 = LinuxHostNetCore::new(b3.clone(), probe_v4);
    assert!(c3.apply_routes(&exit_no_lan).is_err());
    let r3 = b3.rules();
    for spec in [
        rule_post_table_unreachable(IpFamily::V4),
        rule_post_table_suppress_main(IpFamily::V4),
        rule_lookup_table(IpFamily::V4),
        rule_fwmark_default(IpFamily::V4),
        rule_fwmark_main(IpFamily::V4),
    ] {
        assert!(r3.iter().any(|r| r.matches(&spec)));
    }
    assert!(c3.rules_v4_installed);
    {
        let mut st = b3.0.lock().unwrap();
        st.fail_rule_add_ack = None;
        st.fail_rule_del = None;
    }
    c3.teardown_routes();
    assert!(b3.rules().is_empty());

    // Part C: Concurrent selector rule blocks `safe_rule_del_rollback` on newly-added `5265`:
    // rollback MUST stop before stripping `5260/5245/5240` bypasses ahead of `5265`.
    let b4 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b4.0.lock().unwrap();
        st.on_rule_add = Some(Box::new(|_, s, rules| {
            if s.family == IpFamily::V6 && s.priority == 5265 {
                rules.insert(
                    0,
                    FibRule {
                        family: IpFamily::V6,
                        priority: 5265,
                        action: FR_ACT_TO_TBL,
                        table: KEEL_ROUTE_TABLE_ID,
                        fwmark: None,
                        fwmask: None,
                        suppress_prefixlen: None,
                        has_selectors: true,
                    },
                );
            }
        }));
        st.fail_rule_add = Some(Box::new(|_, s| {
            s.family == IpFamily::V4 && s.priority == 5265
        }));
    }
    let mut c4 = LinuxHostNetCore::new(b4.clone(), probe_dual);
    assert!(c4.apply_routes(&base_routes()).is_err());
    let r4 = b4.rules();
    assert!(
        r4.iter()
            .any(|r| r.matches(&rule_lookup_table(IpFamily::V6)))
    );
    for spec in [
        rule_suppress_main(IpFamily::V6),
        rule_fwmark_default(IpFamily::V6),
        rule_fwmark_main(IpFamily::V6),
    ] {
        assert!(r4.iter().any(|r| r.matches(&spec)));
    }
    assert!(c4.rules_v6_installed);
}

#[test]
fn rule_del_ack_failures_restore_deleted_bypasses_and_killswitch_on_rollback() {
    let probe_dual = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    let probe_v4 = StaticProbe {
        kernel_v6: false,
        iface_v6: false,
    };
    let mut exit_no_lan = base_routes();
    exit_no_lan.exit_node_configured = true;
    exit_no_lan.exit_node_allow_lan_access = false;
    exit_no_lan.routed_v6.clear();
    let non_exit_v4 = HostRoutes {
        routed_v6: Vec::new(),
        ..base_routes()
    };

    // Trace A: `rule_del(V6 5265)` deletes `5265` in kernel then fails on ACK (`list_rules`
    // succeeds in rollback) -> rollback restores `5265`, `5266`, and `5267 unreachable`.
    let b1 = FakeBackend::with_iface("keel0", 5);
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe_dual);
    c1.apply_routes(&exit_no_lan).unwrap();
    b1.0.lock().unwrap().fail_rule_del_ack = Some(Box::new(|_, s| {
        s.family == IpFamily::V6 && s.priority == 5265
    }));
    assert!(c1.apply_routes(&non_exit_v4).is_err());
    let r1 = b1.rules();
    assert!(
        r1.iter()
            .any(|r| r.matches(&rule_lookup_table(IpFamily::V6)))
    );
    assert!(
        r1.iter()
            .any(|r| r.matches(&rule_post_table_suppress_main(IpFamily::V6)))
    );
    assert!(
        r1.iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V6)))
    );

    // Trace B: `rule_del(V6 5245)` ACK failure -> rollback restores `5245`, `5265`, `5266`, `5267`.
    let b2 = FakeBackend::with_iface("keel0", 5);
    let mut c2 = LinuxHostNetCore::new(b2.clone(), probe_dual);
    c2.apply_routes(&exit_no_lan).unwrap();
    b2.0.lock().unwrap().fail_rule_del_ack = Some(Box::new(|_, s| {
        s.family == IpFamily::V6 && s.priority == 5245
    }));
    assert!(c2.apply_routes(&non_exit_v4).is_err());
    let r2 = b2.rules();
    assert!(
        r2.iter()
            .any(|r| r.matches(&rule_fwmark_default(IpFamily::V6)))
    );
    assert!(
        r2.iter()
            .any(|r| r.matches(&rule_lookup_table(IpFamily::V6)))
    );
    assert!(
        r2.iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V6)))
    );

    // Trace C: Strict-exit -> allow-LAN ACK failure on `rule_del(V4 5266)` restores `5266` and
    // `5267 unreachable` and strips `added_5260`.
    let b3 = FakeBackend::with_iface("keel0", 5);
    let mut c3 = LinuxHostNetCore::new(b3.clone(), probe_v4);
    let mut strict_lan = exit_no_lan.clone();
    strict_lan.local_subnets = vec!["192.168.0.0/16".parse().unwrap()];
    c3.apply_routes(&strict_lan).unwrap();
    b3.0.lock().unwrap().fail_rule_del_ack = Some(Box::new(|_, s| {
        s.family == IpFamily::V4 && s.priority == 5266
    }));
    assert!(c3.apply_routes(&non_exit_v4).is_err());
    let r3 = b3.rules();
    assert!(
        r3.iter()
            .any(|r| r.matches(&rule_post_table_suppress_main(IpFamily::V4)))
    );
    assert!(
        r3.iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V4)))
    );
    assert!(
        !r3.iter()
            .any(|r| r.matches(&rule_suppress_main(IpFamily::V4)))
    );

    // Trace D: Non-exit -> strict-exit ACK failure on `rule_del(V4 5260)` restores `5260` and
    // deletes `added_5267` / `added_5266`.
    let b4 = FakeBackend::with_iface("keel0", 5);
    let mut c4 = LinuxHostNetCore::new(b4.clone(), probe_v4);
    c4.apply_routes(&non_exit_v4).unwrap();
    b4.0.lock().unwrap().fail_rule_del_ack = Some(Box::new(|_, s| {
        s.family == IpFamily::V4 && s.priority == 5260
    }));
    assert!(c4.apply_routes(&exit_no_lan).is_err());
    let r4 = b4.rules();
    assert!(
        r4.iter()
            .any(|r| r.matches(&rule_suppress_main(IpFamily::V4)))
    );
    assert!(
        !r4.iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V4)))
    );
    assert!(
        !r4.iter()
            .any(|r| r.matches(&rule_post_table_suppress_main(IpFamily::V4)))
    );
}

#[test]
fn teardown_fallback_preserves_conflicted_selector_rules_and_deduplicates_5265() {
    let probe_v4 = StaticProbe {
        kernel_v6: false,
        iface_v6: false,
    };

    // Trace A1: `[admin_selector_5260, keel_5260]` fallback teardown on `list_rules` error skips
    // `5260` so `admin_selector_5260` is preserved while `5265/5245/5240` are deleted.
    let b1 = FakeBackend::with_iface("keel0", 5);
    b1.0.lock().unwrap().rules.push(FibRule {
        family: IpFamily::V4,
        priority: 5260,
        action: FR_ACT_TO_TBL,
        table: RT_TABLE_MAIN,
        fwmark: None,
        fwmask: None,
        suppress_prefixlen: Some(0),
        has_selectors: true,
    });
    FakeBackend::push_rule_from_spec(
        &mut b1.0.lock().unwrap().rules,
        &rule_suppress_main(IpFamily::V4),
    );
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe_v4);
    c1.apply_routes(&base_routes()).unwrap();
    b1.0.lock().unwrap().fail_list_rules = true;
    c1.teardown_routes();
    assert!(
        b1.rules()
            .iter()
            .any(|r| r.priority == 5260 && r.has_selectors),
        "admin selector rule at 5260 must never be wildcard-deleted by teardown fallback"
    );
    assert!(
        !b1.rules()
            .iter()
            .any(|r| r.matches(&rule_lookup_table(IpFamily::V4)))
    );

    // Trace A2: `[admin_selector_5265, keel_5265]` sets `BlockedCritical`, so fallback teardown
    // refuses blind deletion on `list_rules` error and preserves `admin_selector_5265`, bypasses,
    // and `table 5280`; even when `list_rules` recovers, `blocked_5265` stays `Stuck` while
    // `admin_selector_5265` sits ahead of `keel_5265`, and cleans once the blocker clears.
    let b2 = FakeBackend::with_iface("keel0", 5);
    b2.0.lock().unwrap().rules.push(FibRule {
        family: IpFamily::V4,
        priority: 5265,
        action: FR_ACT_TO_TBL,
        table: KEEL_ROUTE_TABLE_ID,
        fwmark: None,
        fwmask: None,
        suppress_prefixlen: None,
        has_selectors: true,
    });
    FakeBackend::push_rule_from_spec(
        &mut b2.0.lock().unwrap().rules,
        &rule_lookup_table(IpFamily::V4),
    );
    let mut c2 = LinuxHostNetCore::new(b2.clone(), probe_v4);
    c2.apply_routes(&base_routes()).unwrap();
    b2.0.lock().unwrap().fail_list_rules = true;
    c2.teardown_routes();
    let r2 = b2.rules();
    assert!(r2.iter().any(|r| r.priority == 5265 && r.has_selectors));
    assert!(
        r2.iter()
            .any(|r| r.matches(&rule_lookup_table(IpFamily::V4)))
    );
    assert!(
        r2.iter()
            .any(|r| r.matches(&rule_fwmark_main(IpFamily::V4)))
    );
    assert!(!b2.routes_in_table(5280).is_empty());

    b2.0.lock().unwrap().fail_list_rules = false;
    c2.teardown_routes();
    assert_eq!(b2.rules().len(), 5);
    b2.0.lock().unwrap().rules.retain(|r| !r.has_selectors);
    c2.teardown_routes();
    assert!(b2.rules().is_empty());
    assert!(b2.routes_in_table(5280).is_empty());

    // When `[keel_5265, admin_selector_5265]` (`admin` behind `keel`), fallback still returns
    // `BlockedCritical` while `list_rules` fails, then safely deletes only `keel_5265` once
    // `list_rules` recovers, leaving the admin selector rule intact.
    let b2b = FakeBackend::with_iface("keel0", 5);
    FakeBackend::push_rule_from_spec(
        &mut b2b.0.lock().unwrap().rules,
        &rule_lookup_table(IpFamily::V4),
    );
    b2b.0.lock().unwrap().rules.push(FibRule {
        family: IpFamily::V4,
        priority: 5265,
        action: FR_ACT_TO_TBL,
        table: KEEL_ROUTE_TABLE_ID,
        fwmark: None,
        fwmask: None,
        suppress_prefixlen: None,
        has_selectors: true,
    });
    let mut c2b = LinuxHostNetCore::new(b2b.clone(), probe_v4);
    c2b.apply_routes(&base_routes()).unwrap();
    b2b.0.lock().unwrap().fail_list_rules = true;
    c2b.teardown_routes();
    assert_eq!(b2b.rules().len(), 5);
    b2b.0.lock().unwrap().fail_list_rules = false;
    c2b.teardown_routes();
    assert_eq!(b2b.rules().len(), 1);
    assert!(b2b.rules()[0].has_selectors);
    assert!(b2b.routes_in_table(5280).is_empty());

    // Trace B: Duplicate `5265` rules are deduplicated to 1 on apply so fallback teardown removes
    // all `keelscale` rules completely when `list_rules` fails.
    let b3 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b3.0.lock().unwrap();
        FakeBackend::push_rule_from_spec(&mut st.rules, &rule_lookup_table(IpFamily::V4));
        FakeBackend::push_rule_from_spec(&mut st.rules, &rule_lookup_table(IpFamily::V4));
    }
    let mut c3 = LinuxHostNetCore::new(b3.clone(), probe_v4);
    c3.apply_routes(&base_routes()).unwrap();
    assert_eq!(
        b3.rules()
            .iter()
            .filter(|r| r.matches(&rule_lookup_table(IpFamily::V4)))
            .count(),
        1
    );
    b3.0.lock().unwrap().fail_list_rules = true;
    c3.teardown_routes();
    assert!(b3.rules().is_empty());
}

#[test]
fn route_replace_ack_failures_undo_kernel_mutation_and_force_reconcile() {
    let probe_dual = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    let v4_low: Ipv4Net = "0.0.0.0/1".parse().unwrap();
    let v6_low: Ipv6Net = "::/1".parse().unwrap();

    // Case 1: With `table_initialized == true`, `route_replace` ACK failure on `0.0.0.0/1` (and
    // separately on `::/1 Blackhole`) undoes the kernel-installed route and resets `table_initialized`.
    let b1 = FakeBackend::with_iface("keel0", 5);
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe_dual);
    c1.apply_routes(&base_routes()).unwrap();
    assert!(c1.table_initialized);

    b1.0.lock().unwrap().fail_route_replace_ack = Some(Box::new(move |_, p, a| {
        *p == IpPrefix::V4(v4_low) && *a == RouteAction::Unicast { oif: 5 }
    }));
    let mut exit_v4 = base_routes();
    exit_v4.exit_node_configured = true;
    exit_v4.routed_v6.clear();
    assert!(c1.apply_routes(&exit_v4).is_err());
    assert!(!c1.table_initialized);
    assert!(
        !b1.routes_in_table(5280)
            .iter()
            .any(|(p, _)| *p == IpPrefix::V4(v4_low))
    );

    b1.0.lock().unwrap().fail_route_replace_ack = None;
    c1.apply_routes(&base_routes()).unwrap();
    assert!(c1.table_initialized);

    b1.0.lock().unwrap().fail_route_replace_ack = Some(Box::new(move |_, p, a| {
        *p == IpPrefix::V6(v6_low) && *a == RouteAction::Blackhole
    }));
    assert!(c1.apply_routes(&exit_v4).is_err());
    assert!(!c1.table_initialized);
    assert!(
        !b1.routes_in_table(5280)
            .iter()
            .any(|(p, _)| *p == IpPrefix::V6(v6_low))
    );

    // Case 2: `table_initialized == true` overwriting `Unicast` -> `Throw` with ACK failure
    // restores `192.168.1.0/24` back to `Unicast { oif: 5 }` and clears `table_initialized`.
    let b2 = FakeBackend::with_iface("keel0", 5);
    let mut c2 = LinuxHostNetCore::new(b2.clone(), probe_dual);
    let lan: Ipv4Net = "192.168.1.0/24".parse().unwrap();
    let mut r2 = base_routes();
    r2.routed.push(lan);
    c2.apply_routes(&r2).unwrap();
    assert!(c2.table_initialized);

    b2.0.lock().unwrap().fail_route_replace_ack = Some(Box::new(move |_, p, a| {
        *p == IpPrefix::V4(lan) && *a == RouteAction::Throw
    }));
    let mut exit_lan = base_routes();
    exit_lan.exit_node_configured = true;
    exit_lan.local_subnets = vec![lan];
    assert!(c2.apply_routes(&exit_lan).is_err());
    assert!(!c2.table_initialized);
    assert!(
        b2.routes_in_table(5280)
            .contains(&(IpPrefix::V4(lan), RouteAction::Unicast { oif: 5 }))
    );

    // Case 3: Best-effort non-exit V6 `route_replace` ACK failure clears `table_initialized = false`
    // so post-commit `route_prune_best_effort` immediately removes the untracked V6 route.
    let b3 = FakeBackend::with_iface("keel0", 5);
    let mut c3 = LinuxHostNetCore::new(b3.clone(), probe_dual);
    c3.apply_routes(&base_routes()).unwrap();
    assert!(c3.table_initialized);

    let v6_extra: Ipv6Net = "fd7a:115c:a1e0::9/128".parse().unwrap();
    b3.0.lock().unwrap().fail_route_replace_ack = Some(Box::new(move |_, p, a| {
        *p == IpPrefix::V6(v6_extra) && *a == RouteAction::Unicast { oif: 5 }
    }));
    let mut r3 = base_routes();
    r3.routed_v6.push(v6_extra);
    c3.apply_routes(&r3).unwrap();
    assert!(c3.table_initialized);
    assert!(
        !b3.routes_in_table(5280)
            .iter()
            .any(|(p, _)| *p == IpPrefix::V6(v6_extra)),
        "post-commit reconciliation must prune best-effort V6 route installed before ACK failure"
    );
}

#[test]
fn non_exit_v6_route_replace_ack_failure_undoes_throw_and_flushes_dirty_uncommitted_table() {
    let probe_dual = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    let lan_v6: Ipv6Net = "fd00:1::/64".parse().unwrap();

    // Trace A: Strict-exit `RTN_THROW` local subnet overwritten by non-`/1` V6 `route_replace`
    // that fails on ACK + later V4 rule error must restore `Throw` immediately in `table 5280`.
    let b1 = FakeBackend::with_iface("keel0", 5);
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe_dual);
    let mut strict = base_routes();
    strict.exit_node_configured = true;
    strict.exit_node_allow_lan_access = false;
    strict.routed_v6.push("::/0".parse().unwrap());
    strict.local_subnets_v6 = vec![lan_v6];
    c1.apply_routes(&strict).unwrap();
    assert!(
        b1.routes_in_table(5280)
            .contains(&(IpPrefix::V6(lan_v6), RouteAction::Throw))
    );

    {
        let mut st = b1.0.lock().unwrap();
        st.fail_route_replace_ack = Some(Box::new(move |_, p, a| {
            *p == IpPrefix::V6(lan_v6) && *a == RouteAction::Unicast { oif: 5 }
        }));
        st.fail_rule_del = Some(Box::new(|_, s| {
            s.family == IpFamily::V4 && s.priority == 5267
        }));
    }
    let mut non_exit_with_lan_peer = base_routes();
    non_exit_with_lan_peer.routed_v6 = vec![lan_v6];
    assert!(c1.apply_routes(&non_exit_with_lan_peer).is_err());
    assert!(
        b1.routes_in_table(5280)
            .contains(&(IpPrefix::V6(lan_v6), RouteAction::Throw)),
        "failed apply_routes after non-/1 V6 route_replace ACK loss must restore overwritten Throw"
    );

    // Trace B: Clean uncommitted host with non-/1 V6 `route_replace` ACK failure where
    // `undo_v6_route` also fails + later V4 rule failure sets `v6_table_dirty` so
    // `teardown_routes()` flushes `table 5280` V6, whereas crash-recovery rules do not.
    let b2 = FakeBackend::with_iface("keel0", 5);
    let v6_peer: Ipv6Net = "fd7a:115c:a1e0::9/128".parse().unwrap();
    {
        let mut st = b2.0.lock().unwrap();
        st.fail_route_replace_ack = Some(Box::new(move |_, p, a| {
            *p == IpPrefix::V6(v6_peer) && *a == RouteAction::Unicast { oif: 5 }
        }));
        st.fail_route_del = Some(Box::new(move |_, p, _| *p == IpPrefix::V6(v6_peer)));
        st.fail_rule_add = Some(Box::new(|_, s| {
            s.family == IpFamily::V4 && s.priority == 5260
        }));
    }
    let mut c2 = LinuxHostNetCore::new(b2.clone(), probe_dual);
    let mut r2 = base_routes();
    r2.routed_v6 = vec![v6_peer];
    assert!(c2.apply_routes(&r2).is_err());
    assert!(c2.v6_table_dirty);
    assert!(
        b2.routes_in_table(5280)
            .contains(&(IpPrefix::V6(v6_peer), RouteAction::Unicast { oif: 5 }))
    );
    {
        let mut st = b2.0.lock().unwrap();
        st.fail_route_replace_ack = None;
        st.fail_route_del = None;
        st.fail_rule_add = None;
    }
    c2.teardown_routes();
    assert!(!c2.v6_table_dirty);
    assert!(b2.routes_in_table(5280).is_empty());

    let b3 = FakeBackend::with_iface("keel0", 5);
    let [v6_low, v6_high] = ipv6_blackhole_prefixes();
    {
        let mut st = b3.0.lock().unwrap();
        FakeBackend::push_rule_from_spec(&mut st.rules, &rule_fwmark_main(IpFamily::V6));
        FakeBackend::push_rule_from_spec(&mut st.rules, &rule_fwmark_default(IpFamily::V6));
        FakeBackend::push_rule_from_spec(&mut st.rules, &rule_suppress_main(IpFamily::V6));
        FakeBackend::push_rule_from_spec(&mut st.rules, &rule_lookup_table(IpFamily::V6));
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6(v6_low),
            RouteAction::Blackhole,
        ));
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6(v6_high),
            RouteAction::Blackhole,
        ));
        st.fail_route_replace_ack = Some(Box::new(move |_, p, a| {
            *p == IpPrefix::V6(v6_peer) && *a == RouteAction::Unicast { oif: 5 }
        }));
        st.fail_route_del = Some(Box::new(move |_, p, _| *p == IpPrefix::V6(v6_peer)));
        st.fail_rule_add = Some(Box::new(|_, s| {
            s.family == IpFamily::V4 && s.priority == 5260
        }));
    }
    let mut c3 = LinuxHostNetCore::new(b3.clone(), probe_dual);
    assert!(c3.apply_routes(&r2).is_err());
    assert!(!c3.v6_table_dirty);
    b3.clear_ops();
    c3.teardown_routes();
    assert!(
        b3.ops().is_empty(),
        "crash-recovery state must remain untouched"
    );
}

#[test]
fn teardown_fallback_refreshes_on_defer_detach_preflight_err_and_omits_deleted_5260() {
    let probe_dual = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };

    // Part A: `non-exit -> strict-exit` deletes `5260` and must omit `s5260` from committed
    // `TeardownFallback` so a subsequent `5260` admin selector rule cannot be wildcard-deleted.
    let b1 = FakeBackend::with_iface("keel0", 5);
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe_dual);
    c1.apply_routes(&base_routes()).unwrap();
    let mut strict = base_routes();
    strict.exit_node_configured = true;
    strict.exit_node_allow_lan_access = false;
    c1.apply_routes(&strict).unwrap();
    for fam in [IpFamily::V4, IpFamily::V6] {
        b1.0.lock().unwrap().rules.push(FibRule {
            family: fam,
            priority: 5260,
            action: FR_ACT_TO_TBL,
            table: RT_TABLE_MAIN,
            fwmark: None,
            fwmask: None,
            suppress_prefixlen: Some(0),
            has_selectors: true,
        });
    }
    b1.0.lock().unwrap().fail_list_rules = true;
    b1.clear_ops();
    c1.teardown_routes();
    assert!(
        !b1.ops()
            .iter()
            .any(|o| matches!(o, Op::RuleDel(s) if s.priority == 5260)),
        "committed strict-exit fallback must not include already-deleted 5260"
    );
    assert_eq!(b1.rules().len(), 2);

    // Part B1: `V6RulePlan::DeferDetach` refreshes `v6_teardown_fallback` from live `list_rules`
    // to `BlockedCritical` when `admin_selector_5265` appears.
    let b2 = FakeBackend::with_iface("keel0", 5);
    let mut c2 = LinuxHostNetCore::new(b2.clone(), probe_dual);
    c2.apply_routes(&base_routes()).unwrap();
    b2.0.lock().unwrap().rules.insert(
        0,
        FibRule {
            family: IpFamily::V6,
            priority: 5265,
            action: FR_ACT_TO_TBL,
            table: KEEL_ROUTE_TABLE_ID,
            fwmark: None,
            fwmask: None,
            suppress_prefixlen: None,
            has_selectors: true,
        },
    );
    let non_exit_v4_only = HostRoutes {
        routed_v6: Vec::new(),
        ..base_routes()
    };
    c2.apply_routes(&non_exit_v4_only).unwrap();
    b2.0.lock().unwrap().fail_list_rules = true;
    b2.clear_ops();
    c2.teardown_routes();
    assert!(
        !b2.ops()
            .iter()
            .any(|o| matches!(o, Op::RuleDel(s) if s.family == IpFamily::V6)),
        "DeferDetach must persist BlockedCritical into v6_teardown_fallback"
    );
    assert!(
        b2.rules()
            .iter()
            .any(|r| r.family == IpFamily::V6 && r.priority == 5265 && r.has_selectors)
    );
    assert!(
        b2.rules()
            .iter()
            .any(|r| r.matches(&rule_lookup_table(IpFamily::V6)))
    );

    // Part B2: Preflight `Err` on V4 refreshes `v4_teardown_fallback` to `BlockedCritical`.
    let b3 = FakeBackend::with_iface("keel0", 5);
    let mut c3 = LinuxHostNetCore::new(b3.clone(), probe_dual);
    c3.apply_routes(&base_routes()).unwrap();
    b3.0.lock().unwrap().rules.insert(
        0,
        FibRule {
            family: IpFamily::V4,
            priority: 5265,
            action: FR_ACT_TO_TBL,
            table: KEEL_ROUTE_TABLE_ID,
            fwmark: None,
            fwmask: None,
            suppress_prefixlen: None,
            has_selectors: true,
        },
    );
    assert!(c3.apply_routes(&strict).is_err());
    b3.0.lock().unwrap().fail_list_rules = true;
    b3.clear_ops();
    c3.teardown_routes();
    assert!(
        !b3.ops()
            .iter()
            .any(|o| matches!(o, Op::RuleDel(s) if s.family == IpFamily::V4)),
        "preflight Err must persist BlockedCritical into v4_teardown_fallback"
    );
    assert!(
        b3.rules()
            .iter()
            .any(|r| r.family == IpFamily::V4 && r.priority == 5265 && r.has_selectors)
    );
    assert!(!b3.routes_in_table(5280).is_empty());
}

#[test]
fn addr_replace_v6_ack_failure_rolls_back_and_retries_tracked_cleanup() {
    let probe_dual = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    let old_self: Ipv6Net = "fd7a:115c:a1e0::1/128".parse().unwrap();
    let new_self: Ipv6Net = "fd7a:115c:a1e0::9/128".parse().unwrap();

    // Part A: `addr_replace_v6` ACK failure on untracked `/128` immediately rolls back via `addr_del_v6`.
    let b1 = FakeBackend::with_iface("keel0", 5);
    b1.0.lock().unwrap().fail_addr_replace_v6_ack = true;
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe_dual);
    c1.apply_routes(&base_routes()).unwrap();
    assert!(b1.addrs_v6().is_empty());
    assert_eq!(c1.installed_self_v6, None);

    // Part B: If `addr_del_v6` rollback also fails, retain `installed_self_v6` so rotation & teardown clean up.
    let b2 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b2.0.lock().unwrap();
        st.fail_addr_replace_v6_ack = true;
        st.fail_addr_del_v6 = true;
    }
    let mut c2 = LinuxHostNetCore::new(b2.clone(), probe_dual);
    c2.apply_routes(&base_routes()).unwrap();
    assert_eq!(c2.installed_self_v6, Some((5, old_self)));
    assert_eq!(b2.addrs_v6(), vec![(5, old_self)]);
    {
        let mut st = b2.0.lock().unwrap();
        st.fail_addr_replace_v6_ack = false;
        st.fail_addr_del_v6 = false;
    }
    let rotated = HostRoutes {
        self_v6: Some(new_self),
        ..base_routes()
    };
    c2.apply_routes(&rotated).unwrap();
    assert_eq!(c2.installed_self_v6, Some((5, new_self)));
    assert_eq!(b2.addrs_v6(), vec![(5, new_self)]);
    c2.teardown_routes();
    assert!(b2.addrs_v6().is_empty());

    // Part C: Re-apply of an already-installed `/128` whose `addr_replace_v6` transiently fails
    // must preserve `installed_self_v6` without deleting it.
    let b3 = FakeBackend::with_iface("keel0", 5);
    let mut c3 = LinuxHostNetCore::new(b3.clone(), probe_dual);
    c3.apply_routes(&base_routes()).unwrap();
    b3.0.lock().unwrap().fail_addr_replace_v6 = true;
    c3.apply_routes(&base_routes()).unwrap();
    assert_eq!(c3.installed_self_v6, Some((5, old_self)));
    assert_eq!(b3.addrs_v6(), vec![(5, old_self)]);
}

#[test]
fn crash_recovery_allow_lan_5265_and_stuck_added_5266_or_5260_and_v6_v4_double_failure_tracking() {
    let probe_v4 = StaticProbe {
        kernel_v6: false,
        iface_v6: false,
    };
    let probe_dual = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    let v4_low: Ipv4Net = "0.0.0.0/1".parse().unwrap();
    let v4_high: Ipv4Net = "128.0.0.0/1".parse().unwrap();
    let [v6_low, v6_high] = ipv6_blackhole_prefixes();

    // Trace A: Crash-recovery `exit_node_allow_lan_access = true` (`5265` without `5267`):
    // strict-exit failure that sticks `5266` on fresh instance MUST keep `teardown_routes()`
    // from wiping the predecessor's `5265` + `/1` kill switch.
    let b1 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b1.0.lock().unwrap();
        for fam in [IpFamily::V4, IpFamily::V6] {
            for spec in [
                rule_fwmark_main(fam),
                rule_fwmark_default(fam),
                rule_suppress_main(fam),
                rule_lookup_table(fam),
            ] {
                FakeBackend::push_rule_from_spec(&mut st.rules, &spec);
            }
        }
        st.routes.push((
            IpFamily::V4,
            5280,
            IpPrefix::V4(v4_low),
            RouteAction::Unicast { oif: 5 },
        ));
        st.routes.push((
            IpFamily::V4,
            5280,
            IpPrefix::V4(v4_high),
            RouteAction::Unicast { oif: 5 },
        ));
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6(v6_low),
            RouteAction::Blackhole,
        ));
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6(v6_high),
            RouteAction::Blackhole,
        ));
        st.fail_rule_add = Some(Box::new(|_, s| {
            s.family == IpFamily::V4 && s.priority == 5267
        }));
        st.fail_rule_del = Some(Box::new(|_, s| {
            s.family == IpFamily::V4 && s.priority == 5266
        }));
    }
    let mut c1 = LinuxHostNetCore::new(b1.clone(), probe_dual);
    let mut strict_v4 = base_routes();
    strict_v4.exit_node_configured = true;
    strict_v4.exit_node_allow_lan_access = false;
    strict_v4.routed_v6.clear();
    assert!(c1.apply_routes(&strict_v4).is_err());
    b1.clear_ops();
    c1.teardown_routes();
    assert!(
        !b1.ops()
            .iter()
            .any(|o| matches!(o, Op::RuleDel(s) if s.priority == 5265)
                || matches!(o, Op::FlushTable(..))),
        "crash-recovery allow-LAN 5265 + /1 kill switch must not be wiped by uncommitted teardown"
    );
    assert!(!c1.rules_v4_installed);

    // Trace B: Clean-host best-effort V6 stuck rule must persist on `self` even when V4 fails later.
    let b2 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b2.0.lock().unwrap();
        st.fail_rule_add = Some(Box::new(|_, s| {
            (s.family == IpFamily::V6 && s.priority == 5260)
                || (s.family == IpFamily::V4 && s.priority == 5240)
        }));
        st.fail_rule_del = Some(Box::new(|_, s| {
            s.family == IpFamily::V6 && s.priority == 5265
        }));
    }
    let mut c2 = LinuxHostNetCore::new(b2.clone(), probe_dual);
    assert!(c2.apply_routes(&base_routes()).is_err());
    assert!(c2.rules_v6_installed);
    {
        let mut st = b2.0.lock().unwrap();
        st.fail_rule_add = None;
        st.fail_rule_del = None;
    }
    c2.teardown_routes();
    assert!(b2.rules().is_empty());

    // Trace C1: Fresh strict-exit failure leaving stuck `added_5266` cleans all rules on fallback teardown.
    let b3 = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b3.0.lock().unwrap();
        st.fail_rule_add = Some(Box::new(|_, s| {
            s.family == IpFamily::V4 && s.priority == 5267
        }));
        st.fail_rule_del = Some(Box::new(|_, s| {
            s.family == IpFamily::V4 && s.priority == 5266
        }));
    }
    let mut c3 = LinuxHostNetCore::new(b3.clone(), probe_v4);
    assert!(c3.apply_routes(&strict_v4).is_err());
    {
        let mut st = b3.0.lock().unwrap();
        st.fail_rule_add = None;
        st.fail_rule_del = None;
        st.fail_list_rules = true;
    }
    c3.teardown_routes();
    assert!(
        b3.rules().is_empty(),
        "fallback teardown must also delete stuck added 5266"
    );

    // Trace C2: Committed strict-exit -> failed allow-LAN leaving stuck `added_5260` cleans
    // `[5267, 5266, 5265, 5260, 5245, 5240]` on fallback teardown.
    let b4 = FakeBackend::with_iface("keel0", 5);
    let mut c4 = LinuxHostNetCore::new(b4.clone(), probe_v4);
    c4.apply_routes(&strict_v4).unwrap();
    b4.0.lock().unwrap().fail_rule_del = Some(Box::new(|_, s| {
        s.family == IpFamily::V4 && (s.priority == 5267 || s.priority == 5260)
    }));
    let mut non_exit = base_routes();
    non_exit.routed_v6.clear();
    assert!(c4.apply_routes(&non_exit).is_err());
    assert!(
        b4.rules()
            .iter()
            .any(|r| r.matches(&rule_suppress_main(IpFamily::V4)))
    );
    {
        let mut st = b4.0.lock().unwrap();
        st.fail_rule_del = None;
        st.fail_list_rules = true;
    }
    c4.teardown_routes();
    assert!(
        b4.rules().is_empty(),
        "fallback teardown must also delete stuck added 5260"
    );
}

#[test]
fn cleanup_crash_state_is_idempotent_on_clean_host() {
    let mut backend = FakeBackend::default();
    let probe = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    cleanup_crash_state(&mut backend, &probe, "keel0").unwrap();
    assert!(backend.ops().contains(&Op::LinkDel("keel0".to_owned())));
    assert!(backend.ops().contains(&Op::FlushTable(IpFamily::V4, 5280)));
    assert!(backend.ops().contains(&Op::FlushTable(IpFamily::V6, 5280)));
}

#[test]
fn cleanup_crash_state_removes_residual_rules_table_and_tun_preserving_custom_rules() {
    let mut backend = FakeBackend::with_iface("tailscale0", 9);
    {
        let mut st = backend.0.lock().unwrap();
        // Custom OpenWrt admin rule that must NOT be removed.
        st.rules.push(FibRule {
            family: IpFamily::V4,
            priority: 5239,
            action: FR_ACT_TO_TBL,
            table: 100,
            fwmark: Some(0x65),
            fwmask: Some(u32::MAX),
            suppress_prefixlen: None,
            has_selectors: false,
        });
        for fam in [IpFamily::V4, IpFamily::V6] {
            for spec in ordered_rule_specs(fam) {
                FakeBackend::push_rule_from_spec(&mut st.rules, &spec);
            }
        }
        st.routes.push((
            IpFamily::V4,
            5280,
            IpPrefix::V4("100.64.0.2/32".parse().unwrap()),
            RouteAction::Unicast { oif: 9 },
        ));
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6("fd7a:115c:a1e0::2/128".parse().unwrap()),
            RouteAction::Unicast { oif: 9 },
        ));
    }
    let probe = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    cleanup_crash_state(&mut backend, &probe, "tailscale0").unwrap();
    assert!(backend.routes_in_table(5280).is_empty());
    assert!(
        !backend
            .0
            .lock()
            .unwrap()
            .if_indices
            .contains_key("tailscale0")
    );
    assert_eq!(backend.rules().len(), 1);
    assert_eq!(backend.rules()[0].priority, 5239);
    assert_eq!(backend.rules()[0].table, 100);
}

#[test]
fn cleanup_crash_state_rejects_non_tunnel_ifnames() {
    let mut backend = FakeBackend::default();
    let probe = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    for bad in ["", "eth0", "br-lan", "lo", "-keel0", "keel0/../../"] {
        assert!(cleanup_crash_state(&mut backend, &probe, bad).is_err());
    }
    assert!(backend.ops().is_empty());
}

#[test]
fn cleanup_crash_state_refuses_flush_and_link_del_when_critical_rule_shadowed() {
    let mut backend = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = backend.0.lock().unwrap();
        // Selector-carrying rule shadowing pref 5267 unreachable ahead of Keelscale's rule.
        st.rules.push(FibRule {
            family: IpFamily::V4,
            priority: 5267,
            action: FR_ACT_UNREACHABLE,
            table: 0,
            fwmark: None,
            fwmask: None,
            suppress_prefixlen: None,
            has_selectors: true,
        });
        FakeBackend::push_rule_from_spec(&mut st.rules, &rule_post_table_unreachable(IpFamily::V4));
        st.routes.push((
            IpFamily::V4,
            5280,
            IpPrefix::V4("100.64.0.2/32".parse().unwrap()),
            RouteAction::Unicast { oif: 5 },
        ));
    }
    let probe = StaticProbe {
        kernel_v6: false,
        iface_v6: false,
    };
    assert!(cleanup_crash_state(&mut backend, &probe, "keel0").is_err());
    assert_eq!(backend.routes_in_table(5280).len(), 1);
    assert!(backend.0.lock().unwrap().if_indices.contains_key("keel0"));
    assert!(!backend.ops().iter().any(|op| matches!(op, Op::LinkDel(_))));
}

#[test]
fn cleanup_crash_state_preflights_5265_before_deleting_5267_or_5266() {
    let mut backend = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = backend.0.lock().unwrap();
        let [s5267, s5266, s5265, ..] = ordered_rule_specs(IpFamily::V4);
        // Exit kill-switch 5267 + post-table LAN fallback 5266 installed alongside a selector-carrying rule
        // that shadows pref 5265 lookup 5280 ahead of Keelscale's own 5265 rule.
        FakeBackend::push_rule_from_spec(&mut st.rules, &s5267);
        FakeBackend::push_rule_from_spec(&mut st.rules, &s5266);
        st.rules.push(FibRule {
            family: IpFamily::V4,
            priority: 5265,
            action: FR_ACT_TO_TBL,
            table: 5280,
            fwmark: None,
            fwmask: None,
            suppress_prefixlen: None,
            has_selectors: true,
        });
        FakeBackend::push_rule_from_spec(&mut st.rules, &s5265);
        st.routes.push((
            IpFamily::V4,
            5280,
            IpPrefix::V4("100.64.0.2/32".parse().unwrap()),
            RouteAction::Unicast { oif: 5 },
        ));
    }
    let probe = StaticProbe {
        kernel_v6: false,
        iface_v6: false,
    };
    assert!(cleanup_crash_state(&mut backend, &probe, "keel0").is_err());
    assert!(
        !backend
            .ops()
            .iter()
            .any(|op| matches!(op, Op::RuleDel(..) | Op::FlushTable(..) | Op::LinkDel(_)))
    );
}

#[test]
fn cleanup_crash_state_propagates_rule_del_and_flush_errors() {
    let probe = StaticProbe {
        kernel_v6: false,
        iface_v6: false,
    };

    // 1. Bypass rule delete failure (without 5267/5265 installed) must propagate Err and skip flush/link_del.
    let mut backend_rule_err = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = backend_rule_err.0.lock().unwrap();
        FakeBackend::push_rule_from_spec(&mut st.rules, &rule_suppress_main(IpFamily::V4));
        st.fail_rule_del = Some(Box::new(|_, spec| spec.priority == 5260));
    }
    assert!(cleanup_crash_state(&mut backend_rule_err, &probe, "keel0").is_err());
    assert!(
        !backend_rule_err
            .ops()
            .iter()
            .any(|op| matches!(op, Op::FlushTable(..) | Op::LinkDel(_)))
    );

    // 2. route_flush_table error must propagate Err and skip link_del.
    let mut backend_flush_err = FakeBackend::with_iface("keel0", 5);
    backend_flush_err.0.lock().unwrap().fail_flush_table = Some(IpFamily::V4);
    assert!(cleanup_crash_state(&mut backend_flush_err, &probe, "keel0").is_err());
    assert!(
        backend_flush_err
            .ops()
            .iter()
            .any(|op| matches!(op, Op::FlushTable(IpFamily::V4, 5280)))
    );
    assert!(
        !backend_flush_err
            .ops()
            .iter()
            .any(|op| matches!(op, Op::LinkDel(_)))
    );
}

#[test]
fn external_tun_v4_v6_addr_link_down_and_route_flush_self_heal_on_apply() {
    let backend = FakeBackend::with_iface("tailscale0", 7);
    let probe = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    let mut core = LinuxHostNetCore::new(backend.clone(), probe);
    let mut r = base_routes();
    r.if_name = "tailscale0".to_owned();
    r.routed = vec![
        "100.64.0.2/32".parse().unwrap(),
        "192.168.20.0/24".parse().unwrap(),
    ];

    core.apply_routes(&r).unwrap();
    assert!(core.table_initialized);
    let self_v4: Ipv4Net = "100.64.0.1/32".parse().unwrap();
    let self_v6: Ipv6Net = "fd7a:115c:a1e0::1/128".parse().unwrap();
    assert_eq!(backend.addrs_v4(), vec![(7, self_v4)]);
    assert_eq!(backend.addrs_v6(), vec![(7, self_v6)]);

    // Simulate an external network manager regression (+ link down + V6 flush): external daemon
    // strips `100.64.0.1/32` off `tailscale0`, causing Linux `fib_inetaddr_event(NETDEV_DOWN)`
    // to purge all IPv4 `oif: 7` routes from `table 5280` while `core.table_initialized` is true.
    {
        let mut st = backend.0.lock().unwrap();
        st.links_down.push(7);
        st.addrs_v4.clear();
        st.addrs_v6.clear();
        st.routes.clear();
    }
    backend.clear_ops();

    // Re-applying identical `HostRoutes` brings `tailscale0` UP first, restores `100.64.0.1/32`
    // BEFORE installing `table 5280` routes, and restores all V4/V6 routes + `fd7a::1/128`.
    core.apply_routes(&r).unwrap();
    assert_eq!(backend.addrs_v4(), vec![(7, self_v4)]);
    assert_eq!(backend.addrs_v6(), vec![(7, self_v6)]);
    let routes = backend.routes_in_table(5280);
    assert!(routes.contains(&(
        IpPrefix::V4("100.64.0.2/32".parse().unwrap()),
        RouteAction::Unicast { oif: 7 }
    )));
    assert!(routes.contains(&(
        IpPrefix::V4("192.168.20.0/24".parse().unwrap()),
        RouteAction::Unicast { oif: 7 }
    )));
    assert!(routes.contains(&(
        IpPrefix::V6("fd7a:115c:a1e0::2/128".parse().unwrap()),
        RouteAction::Unicast { oif: 7 }
    )));

    let ops = backend.ops();
    let link_up_pos = ops
        .iter()
        .position(|o| matches!(o, Op::LinkSetUp(7)))
        .unwrap();
    let addr_v4_pos = ops
        .iter()
        .position(|o| matches!(o, Op::AddrReplaceV4(7, n) if *n == self_v4))
        .unwrap();
    let route_v4_pos = ops
        .iter()
        .position(|o| matches!(o, Op::RouteReplace(5280, IpPrefix::V4(_), _)))
        .unwrap();
    assert!(link_up_pos < addr_v4_pos && addr_v4_pos < route_v4_pos);

    // Steady-state re-apply when kernel state is intact performs zero address/route/rule writes.
    backend.clear_ops();
    core.apply_routes(&r).unwrap();
    assert!(!backend.ops().iter().any(|o| matches!(
        o,
        Op::AddrReplaceV4(_, _)
            | Op::AddrDelV4(_, _)
            | Op::AddrReplaceV6(_, _)
            | Op::AddrDelV6(_, _)
            | Op::RouteReplace(_, _, _)
            | Op::RouteDel(_, _, _)
            | Op::RuleAdd(_)
            | Op::RuleDel(_)
            | Op::PruneStale(_, _)
    )));
}

#[test]
fn self_v4_rotation_rollback_pending_del_and_foreign_route_prune() {
    let backend = FakeBackend::with_iface("keel0", 7);
    let probe = StaticProbe {
        kernel_v6: false,
        iface_v6: false,
    };
    let mut core = LinuxHostNetCore::new(backend.clone(), probe);
    let old_v4: Ipv4Net = "100.64.0.1/32".parse().unwrap();
    let new_v4: Ipv4Net = "100.64.0.9/32".parse().unwrap();
    let peer_v4: Ipv4Net = "100.64.0.2/32".parse().unwrap();

    core.apply_routes(&base_routes()).unwrap();
    assert_eq!(backend.addrs_v4(), vec![(7, old_v4)]);

    // 1. Mid-rotation route failure rolls back `new_v4` while `old_v4` remains on `oif: 7`,
    //    so `fib_inetaddr_event(NETDEV_DOWN)` never purges `peer_v4` from `table 5280`.
    let mut rotated = base_routes();
    rotated.self_v4 = new_v4;
    rotated.routed.push("100.64.0.3/32".parse().unwrap());
    backend.0.lock().unwrap().fail_route_replace = Some(Box::new(|_, p, _| {
        *p == IpPrefix::V4("100.64.0.3/32".parse().unwrap())
    }));
    assert!(core.apply_routes(&rotated).is_err());
    assert_eq!(backend.addrs_v4(), vec![(7, old_v4)]);
    assert!(
        backend
            .routes_in_table(5280)
            .contains(&(IpPrefix::V4(peer_v4), RouteAction::Unicast { oif: 7 }))
    );

    // 2. Successful rotation adds `new_v4` BEFORE deleting `old_v4`; if `addr_del_v4` fails,
    //    `old_v4` is tracked in `pending_del_addrs_v4` and cleaned on retry without losing routes.
    {
        let mut st = backend.0.lock().unwrap();
        st.fail_route_replace = None;
        st.fail_addr_del_v4 = true;
    }
    assert!(core.apply_routes(&rotated).is_err());
    assert_eq!(core.installed_self_v4, Some((7, new_v4)));
    assert_eq!(core.pending_del_addrs_v4, vec![(7, old_v4)]);

    backend.0.lock().unwrap().fail_addr_del_v4 = false;
    core.apply_routes(&rotated).unwrap();
    assert_eq!(backend.addrs_v4(), vec![(7, new_v4)]);
    assert!(core.pending_del_addrs_v4.is_empty());
    assert!(
        backend
            .routes_in_table(5280)
            .contains(&(IpPrefix::V4(peer_v4), RouteAction::Unicast { oif: 7 }))
    );

    // 3. Injecting a foreign route (`100.64.0.0/10`) into `table 5280` after `table_initialized`
    //    is automatically pruned on the next apply.
    let rogue: Ipv4Net = "100.64.0.0/10".parse().unwrap();
    backend.0.lock().unwrap().routes.push((
        IpFamily::V4,
        5280,
        IpPrefix::V4(rogue),
        RouteAction::Unicast { oif: 7 },
    ));
    core.apply_routes(&rotated).unwrap();
    assert!(
        !backend
            .routes_in_table(5280)
            .iter()
            .any(|(p, _)| *p == IpPrefix::V4(rogue))
    );

    // 4. Clean teardown removes `self_v4` after detaching rules and flushing `table 5280`.
    core.teardown_routes();
    assert!(backend.addrs_v4().is_empty());
}

#[test]
fn apply_dns_warn_flag_latches_once_and_resets_when_resolvectl_appears() {
    let mut dns_if = None;
    let mut warned = false;
    let dns = HostDns {
        if_name: "tailscale0".to_owned(),
        nameservers: vec![Ipv4Addr::new(100, 100, 100, 100)],
        match_domains: vec!["tailnet.example.net".to_owned()],
        ..Default::default()
    };

    apply_dns_with_warn_flag(&mut dns_if, &mut warned, &dns, |_| Ok(false)).unwrap();
    assert!(warned);
    assert_eq!(dns_if, None);

    apply_dns_with_warn_flag(&mut dns_if, &mut warned, &dns, |_| Ok(false)).unwrap();
    assert!(warned);

    apply_dns_with_warn_flag(&mut dns_if, &mut warned, &dns, |_| Ok(true)).unwrap();
    assert!(!warned);
    assert_eq!(dns_if.as_deref(), Some("tailscale0"));
}

#[test]
fn r1_audit_regressions_self_v4_rollback_unspecified_and_colliding_prune() {
    let mut backend = FakeBackend::with_iface("tailscale0", 7);
    let probe = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    let mut core = LinuxHostNetCore::new(backend.clone(), probe);
    let old_v4: Ipv4Net = "100.64.0.1/32".parse().unwrap();
    let new_v4: Ipv4Net = "100.64.0.9/32".parse().unwrap();
    let peer_v4: Ipv4Net = "100.64.0.2/32".parse().unwrap();
    let v4_low: Ipv4Net = "0.0.0.0/1".parse().unwrap();
    let v4_high: Ipv4Net = "128.0.0.0/1".parse().unwrap();
    let [v6_low, _] = ipv6_blackhole_prefixes();

    let mut exit_lan = base_routes();
    exit_lan.if_name = "tailscale0".to_owned();
    exit_lan.exit_node_configured = true;
    exit_lan.exit_node_allow_lan_access = true;
    exit_lan.routed_v6.clear();
    core.apply_routes(&exit_lan).unwrap();
    assert_eq!(backend.addrs_v4(), vec![(7, old_v4)]);

    // 1. Unspecified `self_v4` (`0.0.0.0/0`) is rejected before mutating kernel state whenever
    //    IPv4 routes or exit routing are configured.
    let mut unspec = exit_lan.clone();
    unspec.self_v4 = "0.0.0.0/0".parse().unwrap();
    assert!(core.apply_routes(&unspec).is_err());
    assert_eq!(backend.addrs_v4(), vec![(7, old_v4)]);
    assert!(
        backend
            .routes_in_table(5280)
            .contains(&(IpPrefix::V4(v4_low), RouteAction::Unicast { oif: 7 }))
    );

    // 2. External daemon strips `old_v4` (`1 -> 0` addrs, wiping `table 5280` IPv4 routes),
    //    and next `apply_routes` rotates `self_v4` to `new_v4` while failing on a peer route:
    //    `rollback_staged_self_v4` restores `old_v4` BEFORE deleting `new_v4` so restored
    //    exit `/1` routes are NOT wiped by `fib_inetaddr_event(NETDEV_DOWN)`.
    backend.addr_del_v4(7, old_v4).unwrap();
    assert!(backend.addrs_v4().is_empty());
    let mut rotated_fail = exit_lan.clone();
    rotated_fail.self_v4 = new_v4;
    rotated_fail.routed.push("100.64.0.3/32".parse().unwrap());
    backend.0.lock().unwrap().fail_route_replace = Some(Box::new(|_, p, _| {
        *p == IpPrefix::V4("100.64.0.3/32".parse().unwrap())
    }));
    assert!(core.apply_routes(&rotated_fail).is_err());
    assert_eq!(backend.addrs_v4(), vec![(7, old_v4)]);
    for must_have in [v4_low, v4_high, peer_v4] {
        assert!(
            backend
                .routes_in_table(5280)
                .contains(&(IpPrefix::V4(must_have), RouteAction::Unicast { oif: 7 }))
        );
    }
    backend.0.lock().unwrap().fail_route_replace = None;

    // 3. Colliding foreign route in `table 5280` that knocks out `blackhole ::/1` during
    //    `route_prune_stale` is immediately detected and repaired by `prune_and_repair_keep`.
    {
        let mut st = backend.0.lock().unwrap();
        st.routes.push((
            IpFamily::V6,
            5280,
            IpPrefix::V6(v6_low),
            RouteAction::Unicast { oif: 99 },
        ));
        st.prune_collateral_del = Some(IpPrefix::V6(v6_low));
    }
    core.apply_routes(&exit_lan).unwrap();
    backend.0.lock().unwrap().prune_collateral_del = None;
    assert!(
        backend
            .routes_in_table(5280)
            .contains(&(IpPrefix::V6(v6_low), RouteAction::Blackhole))
    );

    // 4. Undeletable foreign route in steady state (`table_initialized == true`, `fail_prune`)
    //    keeps `table_initialized == true` and suppresses repeated `PruneStale` calls on
    //    subsequent identical reconciles (zero 1 Hz self-trigger loop), then retries once
    //    route configuration changes.
    {
        let mut st = backend.0.lock().unwrap();
        st.routes.push((
            IpFamily::V4,
            5280,
            IpPrefix::V4("10.88.0.0/16".parse().unwrap()),
            RouteAction::Unicast { oif: 99 },
        ));
        st.fail_prune = true;
    }
    backend.clear_ops();
    core.apply_routes(&exit_lan).unwrap();
    assert!(core.table_initialized);
    assert_eq!(
        backend
            .ops()
            .iter()
            .filter(|o| matches!(o, Op::PruneStale(IpFamily::V4, 5280)))
            .count(),
        1
    );
    backend.clear_ops();
    core.apply_routes(&exit_lan).unwrap();
    assert_eq!(
        backend
            .ops()
            .iter()
            .filter(|o| matches!(o, Op::PruneStale(IpFamily::V4, 5280)))
            .count(),
        0
    );

    backend.0.lock().unwrap().fail_prune = false;
    let mut updated = exit_lan;
    updated.routed.push("100.64.0.4/32".parse().unwrap());
    core.apply_routes(&updated).unwrap();
    assert!(
        !backend
            .routes_in_table(5280)
            .iter()
            .any(|(p, _)| *p == IpPrefix::V4("10.88.0.0/16".parse().unwrap()))
    );

    // 5. External IPv6 `table 5280` flush followed by a mid-apply V4 `route_replace` error
    //    restores fail-closed `was_v6_blackholes` (`::/1`, `8000::/1`) in `rollback_new`.
    let [v6_bh0, v6_bh1] = ipv6_blackhole_prefixes();
    backend
        .0
        .lock()
        .unwrap()
        .routes
        .retain(|(f, t, _, _)| !(*f == IpFamily::V6 && *t == 5280));
    let mut fail_v4 = updated;
    fail_v4.routed.push("100.64.0.5/32".parse().unwrap());
    backend.0.lock().unwrap().fail_route_replace = Some(Box::new(|_, p, _| {
        *p == IpPrefix::V4("100.64.0.5/32".parse().unwrap())
    }));
    assert!(core.apply_routes(&fail_v4).is_err());
    for bh in [v6_bh0, v6_bh1] {
        assert!(
            backend
                .routes_in_table(5280)
                .contains(&(IpPrefix::V6(bh), RouteAction::Blackhole))
        );
    }
}

#[test]
fn lo_disabled_ipv6_skips_lo_routes_and_omits_5266_when_lan_blocked() {
    struct LoV6OffIfaceV6OnProbe;
    impl SysProbe for LoV6OffIfaceV6OnProbe {
        fn kernel_ipv6_enabled(&self) -> bool {
            true
        }
        fn iface_ipv6_enabled(&self, _if_name: &str) -> bool {
            true
        }
        fn lo_ipv6_enabled(&self) -> bool {
            false
        }
    }

    let backend = FakeBackend::with_iface("tailscale0", 7);
    {
        let mut st = backend.0.lock().unwrap();
        FakeBackend::push_rule_from_spec(&mut st.rules, &rule_lookup_table(IpFamily::V6));
        FakeBackend::push_rule_from_spec(
            &mut st.rules,
            &rule_post_table_suppress_main(IpFamily::V6),
        );
        // Simulate Linux `ip6_route_info_create` rejecting `lo`-backed `RTN_BLACKHOLE` /
        // `RTN_THROW` with `-ENODEV` while allowing unicast peer `/128`s on `tailscale0`!
        st.fail_route_replace = Some(Box::new(|_, p, a| {
            p.family() == IpFamily::V6 && matches!(a, RouteAction::Blackhole | RouteAction::Throw)
        }));
    }
    let mut core = LinuxHostNetCore::new(backend.clone(), LoV6OffIfaceV6OnProbe);

    // 1. Strict exit (`allow_lan = false`) with `lo` IPv6 disabled AND `tailscale0` IPv6 enabled:
    //    - peer `/128` unicast route IS installed in `table 5280`;
    //    - `lo`-backed `RTN_BLACKHOLE` and `RTN_THROW` are NOT attempted;
    //    - `5267 unreachable` IS installed while BOTH `5260` AND `5266` are absent so an
    //      external interface enabling IPv6 at runtime cannot leak via `main`!
    let mut strict_exit = base_routes();
    strict_exit.if_name = "tailscale0".to_owned();
    strict_exit.local_subnets_v6 = vec!["fd12:3456::/48".parse().unwrap()];
    strict_exit.exit_node_configured = true;
    strict_exit.exit_node_allow_lan_access = false;
    core.apply_routes(&strict_exit).unwrap();
    let v6_rules = backend.rules();
    assert!(
        v6_rules
            .iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V6)))
    );
    assert!(
        !v6_rules
            .iter()
            .any(|r| r.matches(&rule_suppress_main(IpFamily::V6))),
        "pref 5260 must be absent in strict exit mode"
    );
    assert!(
        !v6_rules
            .iter()
            .any(|r| r.matches(&rule_post_table_suppress_main(IpFamily::V6))),
        "pref 5266 must be absent when lo IPv6 is disabled and allow_lan=false"
    );
    assert!(backend.routes_in_table(5280).contains(&(
        IpPrefix::V6("fd7a:115c:a1e0::2/128".parse().unwrap()),
        RouteAction::Unicast { oif: 7 }
    )));

    // 2. Toggling `exit_node_allow_lan_access = true` MUST ALSO omit IPv6 `5266` when `lo` has
    //    `disable_ipv6=1` (`[H-06]`): without `/1` blackholes in `table 5280`, `5266 (lookup main
    //    suppress_prefixlength 0)` would leak non-default global IPv6 prefixes past `5267`.
    let mut allow_lan_exit = strict_exit.clone();
    allow_lan_exit.exit_node_allow_lan_access = true;
    core.apply_routes(&allow_lan_exit).unwrap();
    let v6_rules_lan = backend.rules();
    assert!(
        !v6_rules_lan
            .iter()
            .any(|r| r.matches(&rule_post_table_suppress_main(IpFamily::V6))),
        "pref 5266 must remain absent when lo IPv6 is disabled even with allow_lan=true"
    );
    assert!(
        v6_rules_lan
            .iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V6)))
    );

    // Pre-TUN exit killswitch must enforce the same invariant when `lo` IPv6 is disabled.
    let pre_backend = FakeBackend::default();
    let mut pre_core = LinuxHostNetCore::new(pre_backend.clone(), LoV6OffIfaceV6OnProbe);
    pre_core
        .install_pre_tun_exit_killswitch(&allow_lan_exit)
        .unwrap();
    assert!(
        !pre_backend
            .rules()
            .iter()
            .any(|r| r.matches(&rule_post_table_suppress_main(IpFamily::V6))),
        "pre-TUN killswitch must also omit pref 5266 when lo IPv6 is disabled"
    );
    assert!(
        pre_backend
            .rules()
            .iter()
            .any(|r| r.matches(&rule_post_table_unreachable(IpFamily::V6)))
    );

    // 3. Toggling back to `allow_lan = false` removes `5266` again while keeping `5267`.
    core.apply_routes(&strict_exit).unwrap();
    assert!(
        !backend
            .rules()
            .iter()
            .any(|r| r.matches(&rule_post_table_suppress_main(IpFamily::V6)))
    );

    // 4. Leaving exit mode (with no V6 routes) detaches all V6 RPDB rules cleanly.
    let mut non_exit = strict_exit;
    non_exit.exit_node_configured = false;
    non_exit.routed_v6.clear();
    core.apply_routes(&non_exit).unwrap();
    assert!(
        !backend.rules().iter().any(|r| r.family == IpFamily::V6),
        "IPv6 RPDB rules must be detached cleanly when leaving exit mode"
    );
}

#[test]
fn r3_rollback_preserves_restaged_blackholes_throws_and_uninit_committed_routes_and_multi_self_v4()
{
    let backend = FakeBackend::with_iface("tailscale0", 7);
    let mut core = LinuxHostNetCore::new(
        backend.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: true,
        },
    );
    let [v6_bh0, v6_bh1] = ipv6_blackhole_prefixes();

    // Commit initial exit mode with LAN throw (`192.168.10.0/24`), V6 throw (`fd12::/64`),
    // peer route (`100.64.0.2/32`), and V6 blackholes (`::/1`, `8000::/1`).
    let mut r = base_routes();
    r.if_name = "tailscale0".to_owned();
    r.self_v4 = "100.64.0.1/32".parse().unwrap();
    r.routed = vec!["100.64.0.2/32".parse().unwrap()];
    r.local_subnets = vec!["192.168.10.0/24".parse().unwrap()];
    r.local_subnets_v6 = vec!["fd12::/64".parse().unwrap()];
    r.exit_node_configured = true;
    core.apply_routes(&r).unwrap();
    assert_eq!(core.active_self_v4s(), vec![Ipv4Addr::new(100, 64, 0, 1)]);

    // Externally flush `::/1` blackhole, `192.168.10.0/24` throw, `fd12::/64` V6 throw, and
    // `100.64.0.2/32` unicast route, then fail mid-apply at V4 RPDB rule step (`rule_add`)
    // AFTER re-staging all of them into `added_bh`, `added_throws`, `added_throws_v6`, `added_this_call`.
    {
        let mut st = backend.0.lock().unwrap();
        st.routes.clear();
        st.rules.retain(|rule| rule.family != IpFamily::V4);
        st.fail_rule_add = Some(Box::new(|_, spec| {
            spec.family == IpFamily::V4 && spec.priority == 5267
        }));
    }
    let mut r_fail = r.clone();
    r_fail.routed.push("100.64.0.99/32".parse().unwrap());
    assert!(core.apply_routes(&r_fail).is_err());

    let tbl = backend.routes_in_table(5280);
    assert!(tbl.contains(&(IpPrefix::V6(v6_bh0), RouteAction::Blackhole)));
    assert!(tbl.contains(&(IpPrefix::V6(v6_bh1), RouteAction::Blackhole)));
    assert!(tbl.contains(&(
        IpPrefix::V4("192.168.10.0/24".parse().unwrap()),
        RouteAction::Throw
    )));
    assert!(tbl.contains(&(
        IpPrefix::V6("fd12::/64".parse().unwrap()),
        RouteAction::Throw
    )));
    assert!(tbl.contains(&(
        IpPrefix::V4("100.64.0.2/32".parse().unwrap()),
        RouteAction::Unicast { oif: 7 }
    )));
    assert!(!tbl.contains(&(
        IpPrefix::V4("100.64.0.99/32".parse().unwrap()),
        RouteAction::Unicast { oif: 7 }
    )));

    // Force `table_initialized == false` while `prev_oif == Some(7)` by failing mid-apply on
    // `100.64.0.99/32`, then flush `table 5280` again and fail again: committed routes must
    // STILL be preserved rather than deleted via the `!table_init` branch!
    backend.0.lock().unwrap().fail_rule_add = None;
    backend.0.lock().unwrap().fail_route_replace = Some(Box::new(|_, p, _| {
        *p == IpPrefix::V4("100.64.0.99/32".parse().unwrap())
    }));
    assert!(core.apply_routes(&r_fail).is_err());
    assert!(!core.table_initialized);

    backend.0.lock().unwrap().routes.clear();
    assert!(core.apply_routes(&r_fail).is_err());
    let tbl2 = backend.routes_in_table(5280);
    assert!(tbl2.contains(&(
        IpPrefix::V4("100.64.0.2/32".parse().unwrap()),
        RouteAction::Unicast { oif: 7 }
    )));
    assert!(tbl2.contains(&(
        IpPrefix::V4("192.168.10.0/24".parse().unwrap()),
        RouteAction::Throw
    )));
    assert!(!tbl2.contains(&(
        IpPrefix::V4("100.64.0.99/32".parse().unwrap()),
        RouteAction::Unicast { oif: 7 }
    )));

    // Multi-address `active_self_v4s`: rotate `100.64.0.1/32` -> `100.64.0.8/32` while
    // `addr_del_v4` fails post-commit; BOTH `100.64.0.8` (primary) and `100.64.0.1` must be
    // reported active until `addr_del_v4` succeeds on retry.
    backend.0.lock().unwrap().fail_route_replace = None;
    backend.0.lock().unwrap().fail_addr_del_v4 = true;
    let mut r_rot = r;
    r_rot.self_v4 = "100.64.0.8/32".parse().unwrap();
    assert!(core.apply_routes(&r_rot).is_err());
    assert_eq!(
        core.active_self_v4s(),
        vec![Ipv4Addr::new(100, 64, 0, 8), Ipv4Addr::new(100, 64, 0, 1)]
    );

    backend.0.lock().unwrap().fail_addr_del_v4 = false;
    core.apply_routes(&r_rot).unwrap();
    assert_eq!(core.active_self_v4s(), vec![Ipv4Addr::new(100, 64, 0, 8)]);
}

#[test]
fn resolvectl_domain_argv_scoped_prefixes_route_only_domains() {
    let domains = vec![
        "tailnet.example.net".to_owned(),
        "corp.example.com".to_owned(),
        "Home.Internal".to_owned(),
    ];
    let route_only = vec!["corp.example.com".to_owned(), "extra.corp".to_owned()];
    assert_eq!(
        resolvectl_domain_argv_scoped("keel0", &domains, &route_only),
        vec![
            "--no-ask-password",
            "domain",
            "keel0",
            "tailnet.example.net",
            "~corp.example.com",
            "Home.Internal",
            "~extra.corp",
        ]
    );

    // Injection in `route_only_domains` fails closed in `apply_dns_with`.
    let mut dns_if = None;
    let bad_dns = HostDns {
        if_name: "keel0".to_owned(),
        nameservers: vec![Ipv4Addr::new(100, 100, 100, 100)],
        match_domains: vec!["tailnet.example.net".to_owned()],
        route_only_domains: vec!["~.".to_owned()],
        exit_global_dns: false,
    };
    assert!(matches!(
        super::dns::apply_dns_with(&mut dns_if, &bad_dns, |_| Ok(true)),
        Err(HostNetError::Dns(_))
    ));
}

fn dns_test_tempdir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "keel_host_net_dns_{tag}_{}_{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn is_systemd_resolved_active_at_detects_symlink_or_run_files() {
    let root = dns_test_tempdir("resolved_active");
    let resolv = root.join("resolv.conf");
    let stub = root.join("stub-resolv.conf");
    let full = root.join("run-resolv.conf");

    // Plain file & missing /run/systemd/resolve/* => inactive.
    std::fs::write(&resolv, "nameserver 1.1.1.1\n").unwrap();
    assert!(!super::dns::is_systemd_resolved_active_at(
        &resolv, &stub, &full
    ));

    // Plain file with non-stub nameserver + existing /run/systemd/resolve/* => inactive (`[H-15]`).
    std::fs::write(&stub, "nameserver 127.0.0.53\n").unwrap();
    assert!(!super::dns::is_systemd_resolved_active_at(
        &resolv, &stub, &full
    ));
    // Plain file pointing at 127.0.0.53 stub + existing /run file => active.
    std::fs::write(&resolv, "nameserver 127.0.0.53\n").unwrap();
    assert!(super::dns::is_systemd_resolved_active_at(
        &resolv, &stub, &full
    ));
    // Mixed 127.0.0.53 + external nameserver must NOT be treated as systemd-resolved stub (`[H-11]`).
    std::fs::write(&resolv, "nameserver 127.0.0.53\nnameserver 192.168.1.1\n").unwrap();
    assert!(!super::dns::is_systemd_resolved_active_at(
        &resolv, &stub, &full
    ));
    // keelscaled-managed systemd-stub standby marker stays recognized (`[H-11]`).
    std::fs::write(
        &resolv,
        "# Generated by keelscaled (systemd-stub)\nnameserver 100.100.100.100\n",
    )
    .unwrap();
    assert!(super::dns::is_systemd_resolved_active_at(
        &resolv, &stub, &full
    ));
    std::fs::write(&resolv, "nameserver 1.1.1.1\n").unwrap();
    std::fs::remove_file(&stub).unwrap();

    // Symlink into systemd/resolve => active even without /run files.
    #[cfg(unix)]
    {
        let resolved_dir = root.join("systemd").join("resolve");
        std::fs::create_dir_all(&resolved_dir).unwrap();
        let target = resolved_dir.join("stub-resolv.conf");
        std::fs::write(&target, "nameserver 127.0.0.53\n").unwrap();
        std::fs::remove_file(&resolv).unwrap();
        std::os::unix::fs::symlink(&target, &resolv).unwrap();
        assert!(super::dns::is_systemd_resolved_active_at(
            &resolv, &stub, &full
        ));
    }

    drop(std::fs::remove_dir_all(&root));
}

#[test]
fn openwrt_dnsmasq_discovery_render_apply_skip_and_rollback() {
    let root = dns_test_tempdir("openwrt_dnsmasq");
    let release = root.join("openwrt_release");
    let etc_tmp = root.join("tmp_etc");
    let etc_var = root.join("var_etc");
    let fallback = root.join("fallback_dnsmasq.d");
    std::fs::create_dir_all(&etc_tmp).unwrap();
    std::fs::create_dir_all(&etc_var).unwrap();
    std::fs::create_dir_all(&fallback).unwrap();

    // Without openwrt_release file, discovery stays empty even if conf-dirs exist.
    assert!(
        super::dns::discover_openwrt_dnsmasq_conf_dirs_at(
            &release,
            &[&etc_tmp, &etc_var],
            &fallback,
            false,
        )
        .unwrap()
        .is_empty()
    );

    std::fs::write(&release, "DISTRIB_ID='OpenWrt'\n").unwrap();
    let d1 = root.join("dnsmasq.cfg01411c.d");
    let d2 = root.join("dnsmasq.guest.d");
    let d_outside = root.join("outside.d");
    std::fs::create_dir_all(&d1).unwrap();
    std::fs::create_dir_all(&d2).unwrap();
    std::fs::create_dir_all(&d_outside).unwrap();

    let conf1 = etc_tmp.join("dnsmasq.conf.cfg01411c");
    std::fs::write(
        &conf1,
        format!(
            "conf-dir={},*.conf\nconf-dir=/tmp/../etc\nconf-dir=relative/path\n",
            d1.display()
        ),
    )
    .unwrap();
    let conf2 = etc_var.join("dnsmasq.conf.guest");
    std::fs::write(
        &conf2,
        format!("conf-dir={}\nconf-dir={}\n", d1.display(), d2.display()),
    )
    .unwrap();

    #[cfg(unix)]
    {
        let sym_dir = root.join("symlink_conf.d");
        std::os::unix::fs::symlink(&d_outside, &sym_dir).unwrap();
        let sym_conf = etc_tmp.join("dnsmasq.conf.sym");
        // Include a trailing slash to verify POSIX lstat dereference cannot bypass symlink check.
        std::fs::write(&sym_conf, format!("conf-dir={}/\n", sym_dir.display())).unwrap();

        let etc_sym = root.join("etc_sym");
        std::os::unix::fs::symlink(&etc_tmp, &etc_sym).unwrap();
        let dirs_from_sym_etc = super::dns::discover_openwrt_dnsmasq_conf_dirs_at(
            &release,
            &[&etc_sym],
            &fallback,
            false,
        )
        .unwrap();
        assert_eq!(dirs_from_sym_etc, vec![fallback.clone()]);
    }

    // Bare `/tmp/` and trailing `/` must always be rejected when enforcing /tmp|/var prefix.
    assert!(!super::dns::is_safe_openwrt_conf_dir(
        std::path::Path::new("/tmp/"),
        true,
        None,
    ));
    assert!(!super::dns::is_safe_openwrt_conf_dir(
        std::path::Path::new("/tmp"),
        true,
        None,
    ));
    assert!(!super::dns::is_safe_openwrt_conf_dir(
        std::path::Path::new("/var/"),
        true,
        None,
    ));

    let dirs = super::dns::discover_openwrt_dnsmasq_conf_dirs_at(
        &release,
        &[&etc_tmp, &etc_var],
        &fallback,
        false,
    )
    .unwrap();
    assert_eq!(dirs, vec![d1.clone(), d2.clone()]);

    // enforce_tmp_var_prefix=true rejects non-/tmp /non-/var conf-dirs.
    if !root.to_string_lossy().starts_with("/tmp/") && !root.to_string_lossy().starts_with("/var/")
    {
        assert!(
            super::dns::discover_openwrt_dnsmasq_conf_dirs_at(
                &release,
                &[&etc_tmp],
                &fallback,
                true,
            )
            .unwrap()
            .is_empty()
        );
    }

    // Render split-DNS config and verify injection guard.
    let dns = HostDns {
        if_name: "tailscale0".to_owned(),
        nameservers: vec![Ipv4Addr::new(100, 100, 100, 100)],
        match_domains: vec![
            "tailnet.example.net".to_owned(),
            "corp.example.com".to_owned(),
        ],
        route_only_domains: vec!["corp.example.com".to_owned()],
        exit_global_dns: false,
    };
    let rendered = super::dns::render_dnsmasq_split_dns_conf(&dns, true).unwrap();
    assert_eq!(
        rendered,
        concat!(
            "# Generated by keelscaled (if=tailscale0) — do not edit\n",
            "server=/tailnet.example.net/100.100.100.100\n",
            "rebind-domain-ok=/tailnet.example.net/\n",
            "server=/corp.example.com/100.100.100.100\n",
            "rebind-domain-ok=/corp.example.com/\n",
            "rev-server=100.64.0.0/10,100.100.100.100\n",
        )
    );

    let bad_render_dns = HostDns {
        match_domains: vec!["tailnet.example.net\nserver=/evil.com/6.6.6.6".to_owned()],
        ..dns.clone()
    };
    assert!(super::dns::render_dnsmasq_split_dns_conf(&bad_render_dns, false).is_err());

    // Reverse zones omit `rebind-domain-ok=`, and CGNAT 100.64.0.0/10 reverse zones are
    // deduplicated (covered by `rev-server=100.64.0.0/10,<ns>` when `include_cgnat_rev == true`,
    // and suppressed when `include_cgnat_rev == false` to honor the CGNAT interface guard).
    let rev_dns = HostDns {
        if_name: "tailscale0".to_owned(),
        nameservers: vec![Ipv4Addr::new(100, 100, 100, 100)],
        match_domains: vec!["tailnet.example.net".to_owned()],
        route_only_domains: vec![
            "64.100.in-addr.arpa".to_owned(),
            "100.100.in-addr.arpa".to_owned(),
            "127.100.in-addr.arpa".to_owned(),
            "1.0.64.100.in-addr.arpa".to_owned(),
            "63.100.in-addr.arpa".to_owned(),
            "128.100.in-addr.arpa".to_owned(),
            "064.100.in-addr.arpa".to_owned(),
            "10.168.192.in-addr.arpa".to_owned(),
            "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa".to_owned(),
        ],
        exit_global_dns: false,
    };
    let rev_with_cgnat = super::dns::render_dnsmasq_split_dns_conf(&rev_dns, true).unwrap();
    assert_eq!(
        rev_with_cgnat,
        concat!(
            "# Generated by keelscaled (if=tailscale0) — do not edit\n",
            "server=/tailnet.example.net/100.100.100.100\n",
            "rebind-domain-ok=/tailnet.example.net/\n",
            "server=/63.100.in-addr.arpa/100.100.100.100\n",
            "server=/128.100.in-addr.arpa/100.100.100.100\n",
            "server=/064.100.in-addr.arpa/100.100.100.100\n",
            "server=/10.168.192.in-addr.arpa/100.100.100.100\n",
            "server=/0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa/100.100.100.100\n",
            "rev-server=100.64.0.0/10,100.100.100.100\n",
        )
    );
    let rev_without_cgnat = super::dns::render_dnsmasq_split_dns_conf(&rev_dns, false).unwrap();
    assert_eq!(
        rev_without_cgnat,
        concat!(
            "# Generated by keelscaled (if=tailscale0) — do not edit\n",
            "server=/tailnet.example.net/100.100.100.100\n",
            "rebind-domain-ok=/tailnet.example.net/\n",
            "server=/63.100.in-addr.arpa/100.100.100.100\n",
            "server=/128.100.in-addr.arpa/100.100.100.100\n",
            "server=/064.100.in-addr.arpa/100.100.100.100\n",
            "server=/10.168.192.in-addr.arpa/100.100.100.100\n",
            "server=/0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa/100.100.100.100\n",
        )
    );
    for broad in [
        "arpa",
        "in-addr.arpa",
        "ip6.arpa",
        "in-addr.arpa.",
        "100.in-addr.arpa",
        "100.in-addr.arpa.",
    ] {
        assert!(!crate::valid_dns_name(broad), "{broad} must be rejected");
        assert!(crate::is_forbidden_broad_reverse_domain(broad));
    }
    let bad_apex_dns = HostDns {
        route_only_domains: vec!["100.in-addr.arpa".to_owned()],
        ..dns.clone()
    };
    assert!(super::dns::render_dnsmasq_split_dns_conf(&bad_apex_dns, true).is_err());
    let sanitized_apex = super::dns::sanitize_systemd_resolved_dns(&bad_apex_dns, false);
    assert!(sanitized_apex.route_only_domains.is_empty());
    let bad_cgnat_rev_dns = HostDns {
        route_only_domains: vec!["64.100.in-addr.arpa\nserver=/evil.com/6.6.6.6".to_owned()],
        ..dns.clone()
    };
    assert!(super::dns::render_dnsmasq_split_dns_conf(&bad_cgnat_rev_dns, true).is_err());

    // Apply, idempotent skip on identical apply, rollback on reload error, and clean teardown.
    let mut tracked = Vec::new();
    let mut reloads = 0usize;
    super::dns::apply_openwrt_dnsmasq_at(&dirs, &mut tracked, &dns, true, || {
        reloads += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(reloads, 1);
    assert_eq!(tracked.len(), 2);
    assert_eq!(
        std::fs::read_to_string(d1.join("keelscale-tailscale0.conf")).unwrap(),
        rendered
    );
    assert_eq!(
        std::fs::read_to_string(d2.join("keelscale-tailscale0.conf")).unwrap(),
        rendered
    );

    // Repeating identical config must NOT invoke reload again.
    super::dns::apply_openwrt_dnsmasq_at(&dirs, &mut tracked, &dns, true, || {
        reloads += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(reloads, 1);

    // Failed reload on update rolls back file contents to the prior config.
    let dns_updated = HostDns {
        match_domains: vec!["new.tailnet.example.net".to_owned()],
        route_only_domains: vec![],
        ..dns.clone()
    };
    let mut fail_once_attempts = 0usize;
    let err =
        super::dns::apply_openwrt_dnsmasq_at(&dirs, &mut tracked, &dns_updated, false, || {
            fail_once_attempts += 1;
            if fail_once_attempts == 1 {
                Err(HostNetError::Dns("reload failed".to_owned()))
            } else {
                Ok(())
            }
        });
    assert!(err.is_err());
    assert_eq!(
        std::fs::read_to_string(d1.join("keelscale-tailscale0.conf")).unwrap(),
        rendered
    );

    // Teardown removes all tracked files and invokes reload once.
    let mut teardown_reloads = 0usize;
    super::dns::teardown_openwrt_dnsmasq_at(&mut tracked, || {
        teardown_reloads += 1;
        Ok(())
    });
    assert_eq!(teardown_reloads, 1);
    assert!(tracked.is_empty());
    assert!(!d1.join("keelscale-tailscale0.conf").exists());
    assert!(!d2.join("keelscale-tailscale0.conf").exists());

    // Partial stale removal failure retains unvisited tracked paths rather than dropping them.
    #[cfg(unix)]
    {
        let stale_sym = d1.join("keelscale-old0.conf");
        let stale_real = d2.join("keelscale-old0.conf");
        std::os::unix::fs::symlink(&d_outside, &stale_sym).unwrap();
        std::fs::write(&stale_real, b"old").unwrap();
        let mut stale_tracked = vec![stale_sym.clone(), stale_real.clone()];
        let err = super::dns::apply_openwrt_dnsmasq_at(
            std::slice::from_ref(&d1),
            &mut stale_tracked,
            &dns,
            false,
            || Ok(()),
        );
        assert!(err.is_err());
        assert!(stale_tracked.contains(&stale_sym));
        assert!(!stale_tracked.contains(&stale_real));
        assert!(!stale_real.exists());
    }

    drop(std::fs::remove_dir_all(&root));
}

#[test]
fn sanitize_systemd_resolved_dns_strips_cgnat_rev_when_wan_uses_cgnat() {
    let dns = HostDns {
        if_name: "keel0".to_owned(),
        nameservers: vec![Ipv4Addr::new(100, 100, 100, 100)],
        match_domains: vec![
            "tailnet.example.net".to_owned(),
            "64.100.in-addr.arpa".to_owned(),
            "127.100.in-addr.arpa.".to_owned(),
            "10.in-addr.arpa".to_owned(),
        ],
        route_only_domains: vec![
            "100.100.in-addr.arpa".to_owned(),
            "corp.internal".to_owned(),
        ],
        exit_global_dns: false,
    };
    let kept = super::dns::sanitize_systemd_resolved_dns(&dns, false);
    assert_eq!(kept.match_domains.len(), 4);
    assert_eq!(kept.route_only_domains.len(), 2);

    let stripped = super::dns::sanitize_systemd_resolved_dns(&dns, true);
    assert_eq!(
        stripped.match_domains,
        vec![
            "tailnet.example.net".to_owned(),
            "10.in-addr.arpa".to_owned()
        ]
    );
    assert_eq!(
        stripped.route_only_domains,
        vec!["corp.internal".to_owned()]
    );
}

#[test]
fn seed_stale_openwrt_dnsmasq_files_removes_orphaned_conf_on_disabled_start() {
    let root = dns_test_tempdir("stale_dnsmasq_cleanup");
    let d1 = root.join("conf.d");
    std::fs::create_dir_all(&d1).unwrap();
    let stale = d1.join("keelscale-keel0.conf");
    std::fs::write(&stale, b"server=/old.ts.net/100.100.100.100\n").unwrap();

    let mut tracked = Vec::new();
    super::dns::seed_stale_openwrt_dnsmasq_files(std::slice::from_ref(&d1), &mut tracked, "keel0");
    assert_eq!(tracked, vec![stale.clone()]);

    let disabled = HostDns {
        if_name: "keel0".to_owned(),
        ..Default::default()
    };
    let mut reloads = 0usize;
    super::dns::apply_openwrt_dnsmasq_at(
        std::slice::from_ref(&d1),
        &mut tracked,
        &disabled,
        false,
        || {
            reloads += 1;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(reloads, 1);
    assert!(tracked.is_empty());
    assert!(!stale.exists());
    drop(std::fs::remove_dir_all(&root));
}

#[cfg(unix)]
#[test]
fn run_command_with_timeout_kills_stalled_child_promptly() {
    let mut cmd = std::process::Command::new("/bin/sh");
    cmd.args(["-c", "sleep 2"]);
    let started = std::time::Instant::now();
    let err = super::dns::run_command_with_timeout(
        &mut cmd,
        "sleep-test",
        std::time::Duration::from_millis(60),
    )
    .unwrap_err();
    assert!(matches!(err, HostNetError::Dns(msg) if msg.contains("timed out")));
    assert!(started.elapsed() < std::time::Duration::from_millis(800));
}

#[test]
fn attached_public_lan_creates_throw_routes_without_rule_5260_when_allow_lan_enabled() {
    struct PublicLanProbe;
    impl SysProbe for PublicLanProbe {
        fn kernel_ipv6_enabled(&self) -> bool {
            false
        }
        fn iface_ipv6_enabled(&self, _if_name: &str) -> bool {
            false
        }
        fn attached_lan_v4(&self, _exclude_if_name: &str) -> Vec<Ipv4Net> {
            vec!["198.51.100.0/24".parse().unwrap()]
        }
    }

    let backend = FakeBackend::with_iface("keel0", 5);
    let mut core = LinuxHostNetCore::new(backend.clone(), PublicLanProbe);
    let mut exit_allow_lan = base_routes();
    exit_allow_lan.exit_node_configured = true;
    exit_allow_lan.exit_node_allow_lan_access = true;
    exit_allow_lan.routed_v6.clear();
    core.apply_routes(&exit_allow_lan).unwrap();

    assert!(
        !backend
            .rules()
            .iter()
            .any(|r| r.matches(&rule_suppress_main(IpFamily::V4))),
        "rule 5260 must remain absent in exit allow-LAN mode (TunnelVision defense)"
    );
    assert!(backend.routes_in_table(5280).contains(&(
        IpPrefix::V4("198.51.100.0/24".parse().unwrap()),
        RouteAction::Throw
    )));
}

#[test]
fn exit_global_dns_programs_default_route_tilde_dot_and_dnsmasq_no_resolv() {
    let mut cmds = Vec::new();
    let mut dns_if = None;
    let global_dns = HostDns {
        if_name: "keel0".to_owned(),
        nameservers: vec![Ipv4Addr::new(100, 100, 100, 100)],
        match_domains: vec!["tailnet.example.net".to_owned()],
        route_only_domains: Vec::new(),
        exit_global_dns: true,
    };
    super::dns::apply_dns_with(&mut dns_if, &global_dns, |argv| {
        cmds.push(argv.to_vec());
        Ok(true)
    })
    .unwrap();
    assert_eq!(
        cmds,
        vec![
            vec!["--no-ask-password", "default-route", "keel0", "true"],
            vec![
                "--no-ask-password",
                "domain",
                "keel0",
                "tailnet.example.net",
                "~.",
            ],
            vec!["--no-ask-password", "dns", "keel0", "100.100.100.100"],
        ]
    );

    let rendered = super::dns::render_dnsmasq_split_dns_conf(&global_dns, false).unwrap();
    assert!(rendered.contains("no-resolv\n"));
    assert!(rendered.contains("server=100.100.100.100\n"));

    let split_only = HostDns {
        exit_global_dns: false,
        ..global_dns
    };
    let rendered_split = super::dns::render_dnsmasq_split_dns_conf(&split_only, false).unwrap();
    assert!(!rendered_split.contains("no-resolv\n"));
}

#[test]
fn d_h04_pre_tun_exit_killswitch_installs_before_iface_exists_and_upgrades_on_apply() {
    // 1. Before `keel0` exists (`FakeBackend::default()` has NO `keel0` entry, so `if_index` would
    //    return `Err`), `install_pre_tun_exit_killswitch` with `self_v4 = 0.0.0.0/0` must install
    //    `table 5280` `/1` blackholes (V4 + V6), LAN `throw` carve-outs, and RPDB rules `5240..5267`.
    let backend = FakeBackend::default();
    let probe = StaticProbe {
        kernel_v6: true,
        iface_v6: true,
    };
    let mut core = LinuxHostNetCore::new(backend.clone(), probe);
    let pre_routes = HostRoutes {
        if_name: "keel0".to_owned(),
        exit_node_configured: true,
        exit_node_allow_lan_access: true,
        local_subnets: vec!["198.51.100.0/24".parse().unwrap()],
        ..Default::default()
    };
    core.install_pre_tun_exit_killswitch(&pre_routes)
        .expect("pre-TUN kill-switch must succeed before TUN interface exists");

    assert!(
        !backend.ops().iter().any(|op| matches!(op, Op::IfIndex(_))),
        "pre-TUN kill-switch must not query if_nametoindex before TUN creation"
    );
    let pre_table = backend.routes_in_table(5280);
    assert!(pre_table.contains(&(IpPrefix::V4(crate::IPV4_LOW_HALF), RouteAction::Blackhole)));
    assert!(pre_table.contains(&(IpPrefix::V4(crate::IPV4_HIGH_HALF), RouteAction::Blackhole)));
    assert!(pre_table.contains(&(
        IpPrefix::V4("192.168.0.0/16".parse().unwrap()),
        RouteAction::Throw
    )));
    assert!(pre_table.contains(&(
        IpPrefix::V4("198.51.100.0/24".parse().unwrap()),
        RouteAction::Throw
    )));
    let [v6_low, v6_high] = ipv6_blackhole_prefixes();
    assert!(pre_table.contains(&(IpPrefix::V6(v6_low), RouteAction::Blackhole)));
    assert!(pre_table.contains(&(IpPrefix::V6(v6_high), RouteAction::Blackhole)));
    for fam in [IpFamily::V4, IpFamily::V6] {
        assert!(
            backend
                .rules()
                .iter()
                .any(|r| r.matches(&rule_lookup_table(fam)))
        );
        assert!(
            backend
                .rules()
                .iter()
                .any(|r| r.matches(&rule_post_table_unreachable(fam)))
        );
        assert!(
            !backend
                .rules()
                .iter()
                .any(|r| r.matches(&rule_suppress_main(fam)))
        );
    }

    // 2. Now `TunActor` creates `keel0` (`if_index = 9`) on the first `StateUpdate` and calls
    //    `apply_routes` on the SAME `LinuxHostNetCore` instance: `0.0.0.0/1` and `128.0.0.0/1`
    //    must atomically upgrade from `Blackhole` to `Unicast { oif: 9 }` without rule churn.
    backend
        .0
        .lock()
        .unwrap()
        .if_indices
        .insert("keel0".to_owned(), 9);
    backend.clear_ops();
    let live_routes = HostRoutes {
        if_name: "keel0".to_owned(),
        self_v4: "100.64.0.2/32".parse().unwrap(),
        routed: vec![
            "100.64.0.0/10".parse().unwrap(),
            "0.0.0.0/0".parse().unwrap(),
        ],
        exit_node_configured: true,
        exit_node_allow_lan_access: true,
        local_subnets: vec!["198.51.100.0/24".parse().unwrap()],
        ..Default::default()
    };
    core.apply_routes(&live_routes)
        .expect("apply_routes after pre-TUN kill-switch must upgrade cleanly");

    let post_table = backend.routes_in_table(5280);
    assert!(post_table.contains(&(
        IpPrefix::V4(crate::IPV4_LOW_HALF),
        RouteAction::Unicast { oif: 9 }
    )));
    assert!(post_table.contains(&(
        IpPrefix::V4(crate::IPV4_HIGH_HALF),
        RouteAction::Unicast { oif: 9 }
    )));
    assert!(!post_table.contains(&(IpPrefix::V4(crate::IPV4_LOW_HALF), RouteAction::Blackhole)));
    assert!(!post_table.contains(&(IpPrefix::V4(crate::IPV4_HIGH_HALF), RouteAction::Blackhole)));

    // 3. Also verify direct teardown before `StateUpdate` cleans up all rules and `table 5280`
    //    routes, and partial failure on a clean host rolls back cleanly.
    let backend2 = FakeBackend::default();
    let mut core2 = LinuxHostNetCore::new(backend2.clone(), probe);
    core2
        .install_pre_tun_exit_killswitch(&pre_routes)
        .expect("pre-TUN kill-switch on second instance");
    core2.teardown_routes();
    assert!(backend2.rules().is_empty());
    assert!(backend2.routes_in_table(5280).is_empty());

    let backend3 = FakeBackend::default();
    backend3.0.lock().unwrap().fail_rule_add = Some(Box::new(|_, spec| {
        spec.family == IpFamily::V4 && spec.priority == 5267
    }));
    let mut core3 = LinuxHostNetCore::new(backend3.clone(), probe);
    assert!(core3.install_pre_tun_exit_killswitch(&pre_routes).is_err());
    core3.teardown_routes();
    assert!(backend3.rules().is_empty());
    assert!(backend3.routes_in_table(5280).is_empty());
}

#[test]
fn h07_attached_lan_filters_reject_public_v4_supernets_and_global_v6_pios() {
    fn mk_v4_iface(name: &str, ip: Ipv4Addr, prefixlen: u8) -> if_addrs::Interface {
        if_addrs::Interface {
            name: name.to_owned(),
            addr: if_addrs::IfAddr::V4(if_addrs::Ifv4Addr {
                ip,
                netmask: Ipv4Net::new(ip, prefixlen).unwrap().netmask(),
                prefixlen,
                broadcast: None,
            }),
            index: Some(2),
            oper_status: if_addrs::IfOperStatus::Up,
            is_p2p: false,
            #[cfg(windows)]
            adapter_name: String::new(),
        }
    }
    fn mk_v6_iface(name: &str, ip: Ipv6Addr, prefixlen: u8) -> if_addrs::Interface {
        if_addrs::Interface {
            name: name.to_owned(),
            addr: if_addrs::IfAddr::V6(if_addrs::Ifv6Addr {
                ip,
                netmask: Ipv6Net::new(ip, prefixlen).unwrap().netmask(),
                prefixlen,
                broadcast: None,
            }),
            index: Some(2),
            oper_status: if_addrs::IfOperStatus::Up,
            is_p2p: false,
            #[cfg(windows)]
            adapter_name: String::new(),
        }
    }

    let v4_ifaces = vec![
        mk_v4_iface("eth0", Ipv4Addr::new(8, 8, 8, 8), 8),
        mk_v4_iface("eth0", Ipv4Addr::new(198, 51, 0, 5), 16),
        mk_v4_iface("eth0", Ipv4Addr::new(198, 51, 100, 5), 23),
        mk_v4_iface("eth0", Ipv4Addr::new(198, 51, 100, 5), 24),
        mk_v4_iface("eth0", Ipv4Addr::new(10, 42, 0, 7), 16),
        mk_v4_iface("eth0", Ipv4Addr::new(169, 254, 10, 2), 16),
    ];
    let got_v4 = super::attached_lan_v4_from_ifaces(&v4_ifaces, "keel0");
    assert_eq!(
        got_v4,
        vec![
            "10.42.0.0/16".parse().unwrap(),
            "169.254.0.0/16".parse().unwrap(),
        ]
    );

    let v6_ifaces = vec![
        mk_v6_iface("eth0", "2001:db8:abcd::5".parse().unwrap(), 64),
        mk_v6_iface("eth0", "2606:4700::1".parse().unwrap(), 32),
        mk_v6_iface("eth0", "fe80::1234".parse().unwrap(), 64),
        mk_v6_iface("eth0", "fd12:3456:789a::7".parse().unwrap(), 64),
        mk_v6_iface("eth0", "fd7a:115c:a1e0::9".parse().unwrap(), 64),
    ];
    let got_v6 = super::attached_lan_v6_from_ifaces(&v6_ifaces, "keel0");
    assert_eq!(
        got_v6,
        vec![
            "fe80::/64".parse().unwrap(),
            "fd12:3456:789a::/64".parse().unwrap(),
        ]
    );
}

#[test]
fn h12_has_active_exit_killswitch_fails_closed_on_list_rules_error_and_skips_disabled_v6() {
    let b = FakeBackend::with_iface("keel0", 5);
    let mut core = LinuxHostNetCore::new(
        b.clone(),
        StaticProbe {
            kernel_v6: false,
            iface_v6: false,
        },
    );
    assert!(!core.has_active_exit_killswitch());

    b.0.lock().unwrap().fail_list_rules = true;
    assert!(
        core.has_active_exit_killswitch(),
        "has_active_exit_killswitch must fail closed (true) on Netlink list_rules error"
    );
}

#[test]
fn post_b654850_has_active_exit_killswitch_ignores_non_exit_subnets_and_detects_slash1_unicast() {
    let b = FakeBackend::with_iface("keel0", 5);
    let mut core = LinuxHostNetCore::new(
        b.clone(),
        StaticProbe {
            kernel_v6: false,
            iface_v6: false,
        },
    );
    // Non-exit subnet route session sets `rules_v4_installed` but must NOT report an exit kill-switch.
    let subnet_routes = HostRoutes {
        if_name: "keel0".to_owned(),
        self_v4: "100.64.0.10/32".parse().unwrap(),
        routed: vec!["10.20.0.0/24".parse().unwrap()],
        ..Default::default()
    };
    core.apply_routes(&subnet_routes).unwrap();
    assert!(core.rules_v4_installed);
    assert!(!core.has_active_exit_killswitch());
    core.teardown_routes();
    assert!(!core.has_active_exit_killswitch());

    // Simulate a surviving `/1` unicast route under `5265` with `exit_killswitch_armed == false`.
    let b2 = FakeBackend::with_iface("keel0", 5);
    let mut core2 = LinuxHostNetCore::new(
        b2.clone(),
        StaticProbe {
            kernel_v6: false,
            iface_v6: false,
        },
    );
    {
        let mut bk = b2.clone();
        let [_, _, s5265, _, _, _] = ordered_rule_specs(IpFamily::V4);
        bk.rule_add(&s5265).unwrap();
        bk.route_replace(
            KEEL_ROUTE_TABLE_ID,
            IpPrefix::V4(crate::IPV4_LOW_HALF),
            RouteAction::Unicast { oif: 5 },
        )
        .unwrap();
    }
    assert!(core2.has_active_exit_killswitch());
}

#[test]
fn post_93fc38e_linux_fresh_handle_adopts_and_tears_down_killswitch() {
    let b = FakeBackend::with_iface("keel0", 5);
    {
        let mut bk = b.clone();
        let [_, _, s5265, _, _, _] = ordered_rule_specs(IpFamily::V4);
        bk.rule_add(&s5265).unwrap();
        bk.route_replace(
            KEEL_ROUTE_TABLE_ID,
            IpPrefix::V4(crate::IPV4_LOW_HALF),
            RouteAction::Blackhole,
        )
        .unwrap();
    }
    let mut core = LinuxHostNetCore::new(
        b.clone(),
        StaticProbe {
            kernel_v6: false,
            iface_v6: false,
        },
    );
    assert!(core.has_active_exit_killswitch());
    assert!(core.exit_killswitch_armed);
    assert!(core.rules_v4_installed);
    assert!(!core.table_initialized);
    core.teardown_routes();
    assert!(!core.has_active_exit_killswitch());
}

#[test]
fn post_e7ead44_linux_has_active_exit_killswitch_v6_unsupported_and_list_rules_err() {
    let b = FakeBackend::with_iface("keel0", 5);
    {
        let mut st = b.0.lock().unwrap();
        st.v6_rules_unsupported = true;
    }
    let mut core = LinuxHostNetCore::new(
        b.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: false,
        },
    );
    assert!(!core.has_active_exit_killswitch());
    assert!(core.v6_rules_unsupported);

    // Survive `list_rules` error on V4 after adopting state.
    let b2 = FakeBackend::with_iface("keel0", 5);
    b2.0.lock().unwrap().fail_list_rules = true;
    let mut core2 = LinuxHostNetCore::new(
        b2,
        StaticProbe {
            kernel_v6: false,
            iface_v6: false,
        },
    );
    assert!(core2.has_active_exit_killswitch());
    assert!(!core2.table_initialized);
    assert!(core2.exit_killswitch_armed);
    assert!(core2.rules_v4_installed);
}

#[test]
fn reconcile_500_routes_preserves_exact_netlink_order_and_rollback() {
    let backend = FakeBackend::with_iface("keel0", 7);
    let mut core = LinuxHostNetCore::new(
        backend.clone(),
        StaticProbe {
            kernel_v6: true,
            iface_v6: true,
        },
    );

    let make_v4 = |idx: u16| -> Ipv4Net {
        let hi = (idx >> 8) as u8;
        let lo = (idx & 0xff) as u8;
        Ipv4Net::new(Ipv4Addr::new(100, 65 + hi, lo, 1), 32).unwrap()
    };
    let make_v6 = |idx: u16| -> Ipv6Net {
        Ipv6Net::new(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 1, idx), 128).unwrap()
    };

    let initial_v4: Vec<Ipv4Net> = (0..500u16).map(make_v4).collect();
    let initial_v6: Vec<Ipv6Net> = (0..100u16).map(make_v6).collect();
    let r1 = HostRoutes {
        if_name: "keel0".to_owned(),
        self_v4: "100.64.0.1/32".parse().unwrap(),
        self_v6: Some("fd7a:115c:a1e0::1/128".parse().unwrap()),
        routed: initial_v4.clone(),
        routed_v6: initial_v6.clone(),
        local_subnets: vec![],
        local_subnets_v6: vec![],
        exit_node_configured: false,
        exit_node_allow_lan_access: false,
    };
    core.apply_routes(&r1).unwrap();

    // Update: keep 250..500, add 500..750, drop 0..250 -> verify deterministic FIFO add & del order.
    backend.clear_ops();
    let next_v4: Vec<Ipv4Net> = (250..750u16).map(make_v4).collect();
    let next_v6: Vec<Ipv6Net> = (50..150u16).map(make_v6).collect();
    let r2 = HostRoutes {
        routed: next_v4.clone(),
        routed_v6: next_v6.clone(),
        ..r1.clone()
    };
    core.apply_routes(&r2).unwrap();

    let ops = backend.ops();
    let added_v4: Vec<Ipv4Net> = ops
        .iter()
        .filter_map(|op| match op {
            Op::RouteReplace(5280, IpPrefix::V4(net), RouteAction::Unicast { oif: 7 }) => {
                Some(*net)
            }
            _ => None,
        })
        .collect();
    let expected_added_v4: Vec<Ipv4Net> = (500..750u16).map(make_v4).collect();
    assert_eq!(added_v4, expected_added_v4, "added IPv4 routes must preserve exact FIFO order");

    let deleted_v4: Vec<Ipv4Net> = ops
        .iter()
        .filter_map(|op| match op {
            Op::RouteDel(5280, IpPrefix::V4(net), RouteAction::Unicast { oif: 7 }) => Some(*net),
            _ => None,
        })
        .collect();
    let expected_deleted_v4: Vec<Ipv4Net> = (0..250u16).map(make_v4).collect();
    assert_eq!(deleted_v4, expected_deleted_v4, "deleted IPv4 routes must preserve exact FIFO order");

    // Mid-apply failure at route #820 rolls back staged routes 750..820 and preserves 250..750 intact.
    let fail_target = make_v4(820);
    backend.0.lock().unwrap().fail_route_replace =
        Some(Box::new(move |_, p, _| *p == IpPrefix::V4(fail_target)));
    let r3 = HostRoutes {
        routed: (250..900u16).map(make_v4).collect(),
        ..r2.clone()
    };
    assert!(core.apply_routes(&r3).is_err());
    backend.0.lock().unwrap().fail_route_replace = None;

    let live = backend.routes_in_table(5280);
    for idx in 250..750u16 {
        assert!(live.contains(&(IpPrefix::V4(make_v4(idx)), RouteAction::Unicast { oif: 7 })));
    }
    for idx in 750..821u16 {
        assert!(!live.contains(&(IpPrefix::V4(make_v4(idx)), RouteAction::Unicast { oif: 7 })));
    }
}
