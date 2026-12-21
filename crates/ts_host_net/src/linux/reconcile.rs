#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use super::*;
use super::{
    PolicyRuleDelta, StagedEntry, TeardownFallback, TeardownRuleOutcome, dumped_route_to_v4_entry,
    dumped_route_to_v6_entry, ordered_rule_specs,
};
use crate::{HostRoutes, expand_routes, expand_routes_v6, valid_if_name};

impl<B: NetlinkBackend, P: SysProbe> LinuxHostNetCore<B, P> {
    pub(crate) fn apply_routes(&mut self, routes: &HostRoutes) -> Result<(), HostNetError> {
        if !valid_if_name(&routes.if_name) {
            return Err(HostNetError::Route(format!(
                "invalid interface name: {:?}",
                routes.if_name
            )));
        }
        if !routes.self_v4.addr().is_unspecified() && routes.self_v4.prefix_len() != 32 {
            return Err(HostNetError::Route(format!(
                "invalid self IPv4 host prefix (must be /32): {}",
                routes.self_v4
            )));
        }
        if routes.self_v4.addr().is_unspecified()
            && (!routes.routed.is_empty() || routes.exit_node_configured)
        {
            return Err(HostNetError::Route(
                "self IPv4 host prefix cannot be unspecified (0.0.0.0/0) when IPv4 routes are configured"
                    .to_owned(),
            ));
        }
        let desired_self_v4 =
            (!routes.self_v4.addr().is_unspecified()).then_some(routes.self_v4.trunc());
        // Resolve interface index via `if_nametoindex` BEFORE mutating any kernel FIB state.
        let if_index = self.backend.if_index(&routes.if_name)?;

        if !self.if_name.is_empty() && self.if_name != routes.if_name {
            tracing::debug!(
                prev = %self.if_name,
                next = %routes.if_name,
                "apply_routes interface name changed"
            );
        }

        let mut desired = expand_routes(&routes.routed);
        let has_exit_v4 =
            routes.exit_node_configured || desired.iter().any(|n| n.prefix_len() <= 1);
        if has_exit_v4 {
            if !desired.contains(&crate::IPV4_LOW_HALF) {
                desired.push(crate::IPV4_LOW_HALF);
            }
            if !desired.contains(&crate::IPV4_HIGH_HALF) {
                desired.push(crate::IPV4_HIGH_HALF);
            }
        }

        let kernel_has_ipv6 = self.probe.kernel_ipv6_enabled();
        let lo_has_ipv6 = kernel_has_ipv6 && self.probe.lo_ipv6_enabled();
        let iface_has_ipv6 = kernel_has_ipv6 && self.probe.iface_ipv6_enabled(&routes.if_name);
        let any_exit_v6 = routes.routed_v6.iter().any(|n| n.prefix_len() <= 1);
        let mut desired_v6 = if iface_has_ipv6 {
            expand_routes_v6(&routes.routed_v6)
        } else {
            Vec::new()
        };
        let [v6_low, v6_high] = ipv6_blackhole_prefixes();
        let full_exit_v6 =
            iface_has_ipv6 && desired_v6.contains(&v6_low) && desired_v6.contains(&v6_high);
        if !full_exit_v6 {
            desired_v6.retain(|n| n.prefix_len() > 1);
        }
        let effective_exit_v6 = full_exit_v6;
        let need_v6_blackhole =
            (has_exit_v4 || any_exit_v6) && !effective_exit_v6 && kernel_has_ipv6 && lo_has_ipv6;
        let need_v6_rpdb_guard =
            (has_exit_v4 || any_exit_v6) && !effective_exit_v6 && kernel_has_ipv6 && !lo_has_ipv6;
        let need_v6_exit_rules = effective_exit_v6 || need_v6_blackhole || need_v6_rpdb_guard;
        let require_v6_exit = need_v6_exit_rules;
        let want_v4_suppress =
            should_suppress_main_non_default(has_exit_v4, routes.exit_node_allow_lan_access);
        let (want_v6_suppress, want_v6_post_table_5266) = if need_v6_rpdb_guard {
            // When `lo` has `disable_ipv6=1`, IPv6 `RTN_BLACKHOLE`/`RTN_THROW` routes in `table
            // 5280` are rejected by `ip6_route_info_create` (`-ENODEV`), leaving `table 5280`
            // without `/1` blackholes. Installing `5266 (lookup main suppress_prefixlength 0)`
            // would leak every non-default (`/1..=/128`, including global `/64` SLAAC PIOs and
            // rogue RA prefixes) past `5267 unreachable`, so `5266` MUST remain disabled (`false`)
            // regardless of `exit_node_allow_lan_access`.
            (false, false)
        } else {
            let sup = should_suppress_main_non_default(
                effective_exit_v6 || need_v6_blackhole,
                routes.exit_node_allow_lan_access,
            );
            (sup, !sup)
        };

        // Preflight RPDB capability and selector-rule conflicts BEFORE querying or mutating
        // `table 5280` routes: on kernels built with `CONFIG_IP_MULTIPLE_TABLES=n` or
        // `CONFIG_IPV6_MULTIPLE_TABLES=n`, `fib_new_table(5280)` / `fib6_new_table(5280)`
        // silently aliases onto `RT_TABLE_MAIN` (`254`), so we must never write routes into
        // `table 5280` for an unsupported family.
        let existing_v4 = match self.backend.list_rules(IpFamily::V4)? {
            RuleDump::Supported(rules) => {
                if self.rules_v4_installed {
                    self.v4_teardown_fallback = Some(Self::compute_teardown_fallback_from_live(
                        IpFamily::V4,
                        &rules,
                    ));
                }
                Self::preflight_ensure_policy_rules(&rules, IpFamily::V4, want_v4_suppress, true)
                    .map_err(|(e, _)| e)?;
                rules
            }
            RuleDump::Unsupported => {
                return Err(HostNetError::Route(
                    "kernel lacks IPv4 policy routing (CONFIG_IP_MULTIPLE_TABLES); refusing to write table 5280 into main"
                        .to_owned(),
                ));
            }
        };

        enum V6RulePlan {
            Disabled,
            Unsupported,
            DeferDetach { confirmed_no_5267: bool },
            Noop,
            Snapshot(Vec<FibRule>),
        }
        let v6_plan = if !kernel_has_ipv6 {
            V6RulePlan::Disabled
        } else if self.v6_rules_unsupported {
            if require_v6_exit {
                return Err(HostNetError::Route(
                    "kernel lacks IPv6 policy routing (CONFIG_IPV6_MULTIPLE_TABLES); refusing exit mode without IPv6 isolation"
                        .to_owned(),
                ));
            }
            desired_v6.clear();
            V6RulePlan::Unsupported
        } else if !desired_v6.is_empty() || need_v6_exit_rules {
            match self.backend.list_rules(IpFamily::V6)? {
                RuleDump::Unsupported => {
                    self.v6_rules_unsupported = true;
                    if require_v6_exit {
                        return Err(HostNetError::Route(
                            "kernel lacks IPv6 policy routing (CONFIG_IPV6_MULTIPLE_TABLES); refusing exit mode without IPv6 isolation"
                                .to_owned(),
                        ));
                    }
                    tracing::debug!(
                        "kernel lacks IPv6 policy routing (CONFIG_IPV6_MULTIPLE_TABLES); skipping IPv6 table 5280 routes"
                    );
                    desired_v6.clear();
                    V6RulePlan::Unsupported
                }
                RuleDump::Supported(rules) => {
                    if self.rules_v6_installed {
                        self.v6_teardown_fallback = Some(
                            Self::compute_teardown_fallback_from_live(IpFamily::V6, &rules),
                        );
                    }
                    match Self::preflight_ensure_policy_rules(
                        &rules,
                        IpFamily::V6,
                        want_v6_suppress,
                        want_v6_post_table_5266,
                    ) {
                        Ok(()) => V6RulePlan::Snapshot(rules),
                        Err((e, had_5267)) if require_v6_exit || had_5267 => {
                            return Err(e);
                        }
                        Err((e, _)) => {
                            tracing::debug!(
                                error = %e,
                                "ignoring IPv6 policy rule setup conflict; skipping IPv6 routes"
                            );
                            desired_v6.clear();
                            if self.rules_v6_installed || !self.v6_orphans_cleaned {
                                match Self::preflight_detach_policy_rules(&rules, IpFamily::V6) {
                                    Ok(()) => V6RulePlan::Snapshot(rules),
                                    Err((de, unreachable_risk)) if unreachable_risk => {
                                        return Err(de);
                                    }
                                    Err((de, _)) => {
                                        tracing::warn!(
                                            error = %de,
                                            "IPv6 policy rule detach deferred; will retry on next apply"
                                        );
                                        V6RulePlan::DeferDetach {
                                            confirmed_no_5267: true,
                                        }
                                    }
                                }
                            } else {
                                V6RulePlan::Noop
                            }
                        }
                    }
                }
            }
        } else if self.rules_v6_installed || !self.v6_orphans_cleaned {
            match self.backend.list_rules(IpFamily::V6) {
                Ok(RuleDump::Unsupported) => {
                    self.v6_rules_unsupported = true;
                    tracing::debug!(
                        "kernel lacks IPv6 policy routing (CONFIG_IPV6_MULTIPLE_TABLES); skipping IPv6 orphan detach"
                    );
                    V6RulePlan::Unsupported
                }
                Ok(RuleDump::Supported(rules)) => {
                    if self.rules_v6_installed {
                        self.v6_teardown_fallback = Some(
                            Self::compute_teardown_fallback_from_live(IpFamily::V6, &rules),
                        );
                    }
                    match Self::preflight_detach_policy_rules(&rules, IpFamily::V6) {
                        Ok(()) => V6RulePlan::Snapshot(rules),
                        Err((e, unreachable_risk)) if unreachable_risk => {
                            return Err(e);
                        }
                        Err((e, _)) => {
                            tracing::warn!(
                                error = %e,
                                "IPv6 policy rule detach deferred; will retry on next apply"
                            );
                            V6RulePlan::DeferDetach {
                                confirmed_no_5267: true,
                            }
                        }
                    }
                }
                Err(e)
                    if self.rules_v6_suppress_main == Some(false)
                        || !self.installed_v6_blackholes.is_empty()
                        || !self.pending_del_v6_blackholes.is_empty()
                        || self.installed_routes_v6.iter().any(|n| n.prefix_len() <= 1)
                        || self
                            .pending_del_routes_v6
                            .iter()
                            .any(|(_, n)| n.prefix_len() <= 1) =>
                {
                    return Err(e);
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "IPv6 policy rule detach deferred; will retry on next apply"
                    );
                    V6RulePlan::DeferDetach {
                        confirmed_no_5267: false,
                    }
                }
            }
        } else {
            V6RulePlan::Noop
        };

        let v4_had_pre_crash_rules = existing_v4.iter().any(|r| {
            r.matches(&rule_post_table_unreachable(IpFamily::V4))
                || r.matches(&rule_lookup_table(IpFamily::V4))
        });
        let v6_had_pre_crash_rules = match &v6_plan {
            V6RulePlan::Disabled | V6RulePlan::Unsupported | V6RulePlan::Noop => false,
            V6RulePlan::DeferDetach { confirmed_no_5267 } => {
                !confirmed_no_5267 || (!self.apply_committed && !self.rules_v6_installed)
            }
            V6RulePlan::Snapshot(rules) => rules.iter().any(|r| {
                r.matches(&rule_post_table_unreachable(IpFamily::V6))
                    || r.matches(&rule_lookup_table(IpFamily::V6))
            }),
        };

        let desired_throws = self.compute_desired_throws_v4(routes, has_exit_v4, &desired);
        let desired_throws_v6 = self.compute_desired_throws_v6(
            routes,
            kernel_has_ipv6
                && lo_has_ipv6
                && !self.v6_rules_unsupported
                && (effective_exit_v6 || need_v6_blackhole),
            &desired_v6,
        );

        let table_init = self.table_initialized;
        // Always inspect live `table 5280` routes and interface IPv4 addresses BEFORE mutating so
        // externally flushed addresses or routes (e.g. `fib_inetaddr_event(NETDEV_DOWN)` when an
        // external daemon strips `tailscale0`'s `/32`, or `ip route flush table 5280`) are
        // detected and self-healed on every apply rather than trusted from an in-memory cache.
        let raw_v4_routes = self
            .backend
            .list_table_routes(IpFamily::V4, KEEL_ROUTE_TABLE_ID)?;
        let pre_v4_routes: Vec<(Ipv4Net, RouteAction)> = raw_v4_routes
            .iter()
            .filter_map(dumped_route_to_v4_entry)
            .collect();
        let query_v6_table = kernel_has_ipv6
            && !self.v6_rules_unsupported
            && (!table_init
                || !desired_v6.is_empty()
                || !desired_throws_v6.is_empty()
                || need_v6_blackhole
                || need_v6_rpdb_guard
                || self.rules_v6_installed
                || !self.installed_routes_v6.is_empty()
                || !self.installed_throws_v6.is_empty()
                || !self.installed_v6_blackholes.is_empty()
                || !self.pending_del_routes_v6.is_empty()
                || !self.pending_del_throws_v6.is_empty()
                || !self.pending_del_v6_blackholes.is_empty());
        let raw_v6_routes = if query_v6_table {
            Some(
                self.backend
                    .list_table_routes(IpFamily::V6, KEEL_ROUTE_TABLE_ID)?,
            )
        } else {
            None
        };
        let pre_v6_routes: Vec<(Ipv6Net, RouteAction)> = raw_v6_routes
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .filter_map(dumped_route_to_v6_entry)
            .collect();
        let live_v4_addrs = if desired_self_v4.is_some() {
            self.backend.list_if_addrs_v4(if_index)?
        } else {
            Vec::new()
        };
        if let Some((fb_idx, fb_net)) = self.sole_fallback_self_v4
            && (fb_idx != if_index
                || (desired_self_v4.is_some()
                    && (!live_v4_addrs.contains(&fb_net)
                        || live_v4_addrs.iter().any(|a| *a != fb_net))))
        {
            self.sole_fallback_self_v4 = None;
        }

        // Ensure the TUN interface is `IFF_UP` and carries `self_v4` (`/32`) BEFORE installing
        // `table 5280` unicast routes: `fib_check_nh` rejects routes with `-ENETDOWN` on a downed
        // link, and `inet_select_addr` needs the local `/32` on `if_index` so unbound local sockets
        // never pick a LAN/WAN source IP. When rotating `self_v4` on the same `if_index`, adding
        // the new `/32` here before deleting the old `/32` post-commit keeps `in_dev->ifa_list`
        // non-empty so Linux `fib_inetaddr_event(NETDEV_DOWN)` never purges `table 5280` routes.
        self.backend.link_set_up(if_index)?;
        let preserve_pre_crash_v4_addr = (!self.apply_committed && v4_had_pre_crash_rules)
            || (self.if_index.is_none()
                && pre_v4_routes
                    .iter()
                    .any(|(_, a)| *a == RouteAction::Unicast { oif: if_index }));
        let has_surviving_routes_on_if = preserve_pre_crash_v4_addr
            || (self.if_index == Some(if_index) && !self.installed_routes.is_empty())
            || self
                .pending_del_routes
                .iter()
                .any(|(oif, _)| *oif == if_index)
            || (!table_init
                && pre_v4_routes
                    .iter()
                    .any(|(_, a)| *a == RouteAction::Unicast { oif: if_index }));
        let mut staged_new_self_v4: Option<Ipv4Net> = None;
        if let Some(net) = desired_self_v4 {
            let was_tracked = self.installed_self_v4 == Some((if_index, net));
            if !live_v4_addrs.contains(&net) {
                if was_tracked {
                    tracing::info!(
                        if_name = %routes.if_name,
                        if_index,
                        %net,
                        "restoring missing TUN IPv4 address"
                    );
                }
                if let Err(e) = self.backend.addr_replace_v4(if_index, net) {
                    if !was_tracked && !preserve_pre_crash_v4_addr {
                        self.rollback_staged_self_v4(
                            if_index,
                            Some(net),
                            &live_v4_addrs,
                            has_surviving_routes_on_if,
                        );
                    }
                    return Err(e);
                }
                if !was_tracked && !preserve_pre_crash_v4_addr {
                    staged_new_self_v4 = Some(net);
                }
            }
        }

        let same_if_index = self.if_index == Some(if_index);
        let prev_oif = self.if_index;
        let mut restored_v4_routes = 0usize;
        let mut kept: Vec<Ipv4Net> = if same_if_index {
            self.installed_routes
                .iter()
                .copied()
                .filter(|n| {
                    if !desired.contains(n) {
                        return false;
                    }
                    let present =
                        pre_v4_routes.contains(&(*n, RouteAction::Unicast { oif: if_index }));
                    if !present && table_init {
                        restored_v4_routes += 1;
                    }
                    present
                })
                .collect()
        } else {
            Vec::new()
        };
        if restored_v4_routes > 0 {
            tracing::info!(
                if_name = %routes.if_name,
                restored_v4_routes,
                "restoring missing table 5280 IPv4 routes"
            );
        }

        let installed_v4_snapshot = self.installed_routes.clone();
        let installed_v6_snapshot = self.installed_routes_v6.clone();
        let pending_v4_snapshot = self.pending_del_routes.clone();
        let pending_v6_snapshot = self.pending_del_routes_v6.clone();
        let pending_throws_v4_snapshot = self.pending_del_throws.clone();
        let pending_throws_v6_snapshot = self.pending_del_throws_v6.clone();
        let pending_bh_v6_snapshot = self.pending_del_v6_blackholes.clone();
        let throws_v4_snapshot = self.installed_throws.clone();
        let throws_v6_snapshot = self.installed_throws_v6.clone();
        let was_v6_blackholes = self.installed_v6_blackholes.clone();
        let v6_table_restorable = raw_v6_routes.is_some() && lo_has_ipv6;

        // Add new IPv4 routes (and local-subnet `throw` exceptions) into `table 5280` BEFORE
        // changing policy rules, deleting old routes, or pruning stale crash-leftover routes so
        // any failure leaves prior routes, crash-recovery blackholes, and `pref 5260` intact.
        let mut added_this_call: Vec<StagedEntry<Ipv4Net>> = Vec::new();
        for net in &desired {
            if kept.contains(net) {
                continue;
            }
            if let Err(e) = self.backend.route_replace(
                KEEL_ROUTE_TABLE_ID,
                IpPrefix::V4(*net),
                RouteAction::Unicast { oif: if_index },
            ) {
                added_this_call.push(StagedEntry {
                    net: *net,
                    replaced_ok: false,
                });
                self.table_initialized = false;
                let (v4_ok, v6_ok) = Self::rollback_new(
                    &mut self.backend,
                    table_init,
                    v6_table_restorable,
                    &throws_v4_snapshot,
                    &installed_v4_snapshot,
                    &pre_v4_routes,
                    &throws_v6_snapshot,
                    &installed_v6_snapshot,
                    &pre_v6_routes,
                    &was_v6_blackholes,
                    prev_oif,
                    if_index,
                    &added_this_call,
                    &[],
                    &[],
                    &[],
                    &[],
                );
                self.rollback_staged_self_v4(
                    if_index,
                    staged_new_self_v4,
                    &live_v4_addrs,
                    has_surviving_routes_on_if,
                );
                self.mark_dirty_from_rollback(
                    v4_ok,
                    v6_ok,
                    v4_had_pre_crash_rules,
                    v6_had_pre_crash_rules,
                );
                return Err(e);
            }
            added_this_call.push(StagedEntry {
                net: *net,
                replaced_ok: true,
            });
        }

        let mut added_throws: Vec<StagedEntry<Ipv4Net>> = Vec::new();
        for net in &desired_throws {
            if self.installed_throws.contains(net)
                && pre_v4_routes.contains(&(*net, RouteAction::Throw))
            {
                continue;
            }
            if let Err(e) = self.backend.route_replace(
                KEEL_ROUTE_TABLE_ID,
                IpPrefix::V4(*net),
                RouteAction::Throw,
            ) {
                added_throws.push(StagedEntry {
                    net: *net,
                    replaced_ok: false,
                });
                self.table_initialized = false;
                let (v4_ok, v6_ok) = Self::rollback_new(
                    &mut self.backend,
                    table_init,
                    v6_table_restorable,
                    &throws_v4_snapshot,
                    &installed_v4_snapshot,
                    &pre_v4_routes,
                    &throws_v6_snapshot,
                    &installed_v6_snapshot,
                    &pre_v6_routes,
                    &was_v6_blackholes,
                    prev_oif,
                    if_index,
                    &added_this_call,
                    &added_throws,
                    &[],
                    &[],
                    &[],
                );
                self.rollback_staged_self_v4(
                    if_index,
                    staged_new_self_v4,
                    &live_v4_addrs,
                    has_surviving_routes_on_if,
                );
                self.mark_dirty_from_rollback(
                    v4_ok,
                    v6_ok,
                    v4_had_pre_crash_rules,
                    v6_had_pre_crash_rules,
                );
                return Err(e);
            }
            added_throws.push(StagedEntry {
                net: *net,
                replaced_ok: true,
            });
        }

        // When an IPv4 exit node is active without an effective IPv6 exit default route and
        // kernel IPv6 is enabled, install fail-closed blackhole `/1` routes in `table 5280`
        // so IPv6 internet traffic never leaks via the underlay default gateway.
        let mut added_bh: Vec<StagedEntry<Ipv6Net>> = Vec::new();
        if need_v6_blackhole {
            for prefix in [v6_low, v6_high] {
                if self.installed_v6_blackholes.contains(&prefix)
                    && pre_v6_routes.contains(&(prefix, RouteAction::Blackhole))
                {
                    continue;
                }
                if let Err(e) = self.backend.route_replace(
                    KEEL_ROUTE_TABLE_ID,
                    IpPrefix::V6(prefix),
                    RouteAction::Blackhole,
                ) {
                    added_bh.push(StagedEntry {
                        net: prefix,
                        replaced_ok: false,
                    });
                    self.table_initialized = false;
                    let (v4_ok, v6_ok) = Self::rollback_new(
                        &mut self.backend,
                        table_init,
                        v6_table_restorable,
                        &throws_v4_snapshot,
                        &installed_v4_snapshot,
                        &pre_v4_routes,
                        &throws_v6_snapshot,
                        &installed_v6_snapshot,
                        &pre_v6_routes,
                        &was_v6_blackholes,
                        prev_oif,
                        if_index,
                        &added_this_call,
                        &added_throws,
                        &[],
                        &[],
                        &added_bh,
                    );
                    self.rollback_staged_self_v4(
                        if_index,
                        staged_new_self_v4,
                        &live_v4_addrs,
                        has_surviving_routes_on_if,
                    );
                    self.mark_dirty_from_rollback(
                        v4_ok,
                        v6_ok,
                        v4_had_pre_crash_rules,
                        v6_had_pre_crash_rules,
                    );
                    return Err(e);
                }
                added_bh.push(StagedEntry {
                    net: prefix,
                    replaced_ok: true,
                });
            }
        }

        let mut next_v6: Vec<Ipv6Net> = Vec::new();
        let mut added_v6: Vec<StagedEntry<Ipv6Net>> = Vec::new();
        for net in &desired_v6 {
            if same_if_index
                && self.installed_routes_v6.contains(net)
                && pre_v6_routes.contains(&(*net, RouteAction::Unicast { oif: if_index }))
            {
                next_v6.push(*net);
                continue;
            }
            match self.backend.route_replace(
                KEEL_ROUTE_TABLE_ID,
                IpPrefix::V6(*net),
                RouteAction::Unicast { oif: if_index },
            ) {
                Ok(()) => {
                    added_v6.push(StagedEntry {
                        net: *net,
                        replaced_ok: true,
                    });
                    next_v6.push(*net);
                }
                Err(e) if require_v6_exit && net.prefix_len() <= 1 => {
                    added_v6.push(StagedEntry {
                        net: *net,
                        replaced_ok: false,
                    });
                    self.table_initialized = false;
                    let (v4_ok, v6_ok) = Self::rollback_new(
                        &mut self.backend,
                        table_init,
                        v6_table_restorable,
                        &throws_v4_snapshot,
                        &installed_v4_snapshot,
                        &pre_v4_routes,
                        &throws_v6_snapshot,
                        &installed_v6_snapshot,
                        &pre_v6_routes,
                        &was_v6_blackholes,
                        prev_oif,
                        if_index,
                        &added_this_call,
                        &added_throws,
                        &added_v6,
                        &[],
                        &added_bh,
                    );
                    self.rollback_staged_self_v4(
                        if_index,
                        staged_new_self_v4,
                        &live_v4_addrs,
                        has_surviving_routes_on_if,
                    );
                    self.mark_dirty_from_rollback(
                        v4_ok,
                        v6_ok,
                        v4_had_pre_crash_rules,
                        v6_had_pre_crash_rules,
                    );
                    return Err(e);
                }
                Err(e) => {
                    self.table_initialized = false;
                    let undo_ok = Self::undo_v6_route(
                        &mut self.backend,
                        table_init,
                        v6_table_restorable,
                        &throws_v6_snapshot,
                        &installed_v6_snapshot,
                        &pre_v6_routes,
                        &was_v6_blackholes,
                        prev_oif,
                        if_index,
                        StagedEntry {
                            net: *net,
                            replaced_ok: false,
                        },
                    );
                    self.mark_dirty_from_rollback(
                        true,
                        undo_ok,
                        v4_had_pre_crash_rules,
                        v6_had_pre_crash_rules,
                    );
                    tracing::debug!(error = %e, %net, "ignoring IPv6 route setup failure");
                }
            }
        }

        let mut next_throws_v6: Vec<Ipv6Net> = Vec::new();
        let mut added_throws_v6: Vec<StagedEntry<Ipv6Net>> = Vec::new();
        for net in &desired_throws_v6 {
            if self.installed_throws_v6.contains(net)
                && pre_v6_routes.contains(&(*net, RouteAction::Throw))
            {
                next_throws_v6.push(*net);
                continue;
            }
            if let Err(e) = self.backend.route_replace(
                KEEL_ROUTE_TABLE_ID,
                IpPrefix::V6(*net),
                RouteAction::Throw,
            ) {
                added_throws_v6.push(StagedEntry {
                    net: *net,
                    replaced_ok: false,
                });
                self.table_initialized = false;
                let (v4_ok, v6_ok) = Self::rollback_new(
                    &mut self.backend,
                    table_init,
                    v6_table_restorable,
                    &throws_v4_snapshot,
                    &installed_v4_snapshot,
                    &pre_v4_routes,
                    &throws_v6_snapshot,
                    &installed_v6_snapshot,
                    &pre_v6_routes,
                    &was_v6_blackholes,
                    prev_oif,
                    if_index,
                    &added_this_call,
                    &added_throws,
                    &added_v6,
                    &added_throws_v6,
                    &added_bh,
                );
                self.rollback_staged_self_v4(
                    if_index,
                    staged_new_self_v4,
                    &live_v4_addrs,
                    has_surviving_routes_on_if,
                );
                self.mark_dirty_from_rollback(
                    v4_ok,
                    v6_ok,
                    v4_had_pre_crash_rules,
                    v6_had_pre_crash_rules,
                );
                return Err(e);
            }
            added_throws_v6.push(StagedEntry {
                net: *net,
                replaced_ok: true,
            });
            next_throws_v6.push(*net);
        }

        let had_rules_v6 = self.rules_v6_installed;
        let prev_v6_suppress = self.rules_v6_suppress_main;
        let mut next_rules_v6 = self.rules_v6_installed;
        let mut next_v6_suppress = self.rules_v6_suppress_main;
        let mut next_v6_fallback = self.v6_teardown_fallback.clone();
        let mut next_v6_orphans_cleaned = self.v6_orphans_cleaned;
        let mut v6_confirmed_no_5267 = false;
        let mut v6_rule_delta: Option<PolicyRuleDelta> = None;

        // Apply or detach IPv6 policy rules BEFORE committing IPv4 policy rules and BEFORE
        // deleting obsolete IPv6 `/1` routes/blackholes or pruning `table 5280`, so leaving `5267
        // unreachable` fails closed whenever removal is blocked or errors.
        match v6_plan {
            V6RulePlan::Disabled | V6RulePlan::Unsupported => {
                next_rules_v6 = false;
                next_v6_suppress = None;
                next_v6_fallback = None;
                next_v6_orphans_cleaned = true;
            }
            V6RulePlan::DeferDetach { confirmed_no_5267 } => {
                next_rules_v6 = had_rules_v6;
                next_v6_suppress = prev_v6_suppress;
                next_v6_orphans_cleaned = false;
                v6_confirmed_no_5267 = confirmed_no_5267;
            }
            V6RulePlan::Noop => {}
            V6RulePlan::Snapshot(existing_v6) => {
                if !next_v6.is_empty() || need_v6_exit_rules {
                    match Self::ensure_policy_rules_from_snapshot(
                        &mut self.backend,
                        IpFamily::V6,
                        want_v6_suppress,
                        want_v6_post_table_5266,
                        existing_v6,
                    ) {
                        Ok(delta) => {
                            next_v6_fallback =
                                Some(Self::compute_teardown_fallback_from_committed(
                                    IpFamily::V6,
                                    want_v6_suppress,
                                    want_v6_post_table_5266,
                                    &delta.pre_existing,
                                    delta.post_snapshot.as_deref(),
                                ));
                            v6_rule_delta = Some(delta);
                            next_rules_v6 = true;
                            next_v6_suppress = Some(want_v6_suppress);
                            next_v6_orphans_cleaned = true;
                        }
                        Err(rule_err) if require_v6_exit || rule_err.unreachable_risk => {
                            self.record_rule_rollback_state(IpFamily::V6, &rule_err.rollback);
                            let (v4_ok, v6_ok) = Self::rollback_new(
                                &mut self.backend,
                                table_init,
                                v6_table_restorable,
                                &throws_v4_snapshot,
                                &installed_v4_snapshot,
                                &pre_v4_routes,
                                &throws_v6_snapshot,
                                &installed_v6_snapshot,
                                &pre_v6_routes,
                                &was_v6_blackholes,
                                prev_oif,
                                if_index,
                                &added_this_call,
                                &added_throws,
                                &added_v6,
                                &added_throws_v6,
                                &added_bh,
                            );
                            if !v4_ok || !v6_ok {
                                self.table_initialized = false;
                            }
                            self.rollback_staged_self_v4(
                                if_index,
                                staged_new_self_v4,
                                &live_v4_addrs,
                                has_surviving_routes_on_if,
                            );
                            self.mark_dirty_from_rollback(
                                v4_ok,
                                v6_ok,
                                v4_had_pre_crash_rules,
                                v6_had_pre_crash_rules,
                            );
                            return Err(rule_err.err);
                        }
                        Err(rule_err) => {
                            tracing::debug!(
                                error = %rule_err.err,
                                "ignoring IPv6 policy rule setup failure; rolling back staged IPv6 routes"
                            );
                            let mut undo_v6_ok = true;
                            for done in &added_v6 {
                                undo_v6_ok &= Self::undo_v6_route(
                                    &mut self.backend,
                                    table_init,
                                    v6_table_restorable,
                                    &throws_v6_snapshot,
                                    &installed_v6_snapshot,
                                    &pre_v6_routes,
                                    &was_v6_blackholes,
                                    prev_oif,
                                    if_index,
                                    *done,
                                );
                            }
                            if !undo_v6_ok {
                                self.table_initialized = false;
                            }
                            self.mark_dirty_from_rollback(
                                true,
                                undo_v6_ok,
                                v4_had_pre_crash_rules,
                                v6_had_pre_crash_rules,
                            );
                            next_v6 = if same_if_index && had_rules_v6 {
                                installed_v6_snapshot
                                    .iter()
                                    .copied()
                                    .filter(|n| {
                                        desired_v6.contains(n)
                                            && pre_v6_routes.contains(&(
                                                *n,
                                                RouteAction::Unicast { oif: if_index },
                                            ))
                                    })
                                    .collect()
                            } else {
                                Vec::new()
                            };
                            v6_confirmed_no_5267 = true;
                            self.record_rule_rollback_state(IpFamily::V6, &rule_err.rollback);
                            next_rules_v6 = self.rules_v6_installed;
                            next_v6_suppress = self.rules_v6_suppress_main;
                            next_v6_fallback = self.v6_teardown_fallback.clone();
                        }
                    }
                } else if had_rules_v6 || (!self.v6_orphans_cleaned && kernel_has_ipv6) {
                    match Self::detach_policy_rules_from_snapshot(
                        &mut self.backend,
                        IpFamily::V6,
                        existing_v6,
                    ) {
                        Ok(delta) => {
                            let shadowed = delta.has_shadowed_remnants;
                            v6_rule_delta = Some(delta);
                            next_rules_v6 = shadowed;
                            next_v6_suppress = None;
                            next_v6_fallback =
                                shadowed.then(|| TeardownFallback::SafeSpecs(Vec::new()));
                            next_v6_orphans_cleaned = true;
                        }
                        Err(rule_err) if rule_err.unreachable_risk => {
                            self.record_rule_rollback_state(IpFamily::V6, &rule_err.rollback);
                            let (v4_ok, v6_ok) = Self::rollback_new(
                                &mut self.backend,
                                table_init,
                                v6_table_restorable,
                                &throws_v4_snapshot,
                                &installed_v4_snapshot,
                                &pre_v4_routes,
                                &throws_v6_snapshot,
                                &installed_v6_snapshot,
                                &pre_v6_routes,
                                &was_v6_blackholes,
                                prev_oif,
                                if_index,
                                &added_this_call,
                                &added_throws,
                                &added_v6,
                                &added_throws_v6,
                                &added_bh,
                            );
                            if !v4_ok || !v6_ok {
                                self.table_initialized = false;
                            }
                            self.rollback_staged_self_v4(
                                if_index,
                                staged_new_self_v4,
                                &live_v4_addrs,
                                has_surviving_routes_on_if,
                            );
                            self.mark_dirty_from_rollback(
                                v4_ok,
                                v6_ok,
                                v4_had_pre_crash_rules,
                                v6_had_pre_crash_rules,
                            );
                            return Err(rule_err.err);
                        }
                        Err(rule_err) => {
                            tracing::warn!(
                                error = %rule_err.err,
                                "IPv6 policy rule detach deferred; will retry on next apply"
                            );
                            self.record_rule_rollback_state(IpFamily::V6, &rule_err.rollback);
                            next_rules_v6 = self.rules_v6_installed;
                            next_v6_suppress = self.rules_v6_suppress_main;
                            next_v6_fallback = self.v6_teardown_fallback.clone();
                            next_v6_orphans_cleaned = false;
                            v6_confirmed_no_5267 = true;
                        }
                    }
                }
            }
        }

        let v4_delta = match Self::ensure_policy_rules_from_snapshot(
            &mut self.backend,
            IpFamily::V4,
            want_v4_suppress,
            true,
            existing_v4,
        ) {
            Ok(delta) => delta,
            Err(v4_err) => {
                self.record_rule_rollback_state(IpFamily::V4, &v4_err.rollback);
                if let Some(delta) = v6_rule_delta {
                    let v6_rb = delta.rollback_state::<B, P>(&mut self.backend, IpFamily::V6);
                    self.record_rule_rollback_state(IpFamily::V6, &v6_rb);
                }
                let (v4_ok, v6_ok) = Self::rollback_new(
                    &mut self.backend,
                    table_init,
                    v6_table_restorable,
                    &throws_v4_snapshot,
                    &installed_v4_snapshot,
                    &pre_v4_routes,
                    &throws_v6_snapshot,
                    &installed_v6_snapshot,
                    &pre_v6_routes,
                    &was_v6_blackholes,
                    prev_oif,
                    if_index,
                    &added_this_call,
                    &added_throws,
                    &added_v6,
                    &added_throws_v6,
                    &added_bh,
                );
                if !v4_ok || !v6_ok {
                    self.table_initialized = false;
                }
                self.rollback_staged_self_v4(
                    if_index,
                    staged_new_self_v4,
                    &live_v4_addrs,
                    has_surviving_routes_on_if,
                );
                self.mark_dirty_from_rollback(
                    v4_ok,
                    v6_ok,
                    v4_had_pre_crash_rules,
                    v6_had_pre_crash_rules,
                );
                return Err(v4_err.err);
            }
        };
        self.apply_committed = true;
        self.rules_v4_installed = true;
        self.exit_killswitch_armed =
            self.exit_killswitch_armed || has_exit_v4 || need_v6_exit_rules;
        self.rules_v4_suppress_main = Some(want_v4_suppress);
        self.v4_teardown_fallback = Some(Self::compute_teardown_fallback_from_committed(
            IpFamily::V4,
            want_v4_suppress,
            true,
            &v4_delta.pre_existing,
            v4_delta.post_snapshot.as_deref(),
        ));
        self.rules_v6_installed = next_rules_v6;
        self.rules_v6_suppress_main = next_v6_suppress;
        self.v6_teardown_fallback = next_v6_fallback;
        self.v6_orphans_cleaned = next_v6_orphans_cleaned;

        let mut v4_del_failed = false;
        let mut v6_del_failed = false;
        let mut post_del_err: Option<HostNetError> = None;

        // Self tailnet `/128` stays best-effort on the TUN interface, removing any previous
        // `/128` whenever `self_v6`, `if_index`, or interface IPv6 enablement changes.
        let desired_self_v6 = iface_has_ipv6.then_some(routes.self_v6).flatten();
        let next_self_v6 = desired_self_v6.map(|net| (if_index, net));
        let mut stale_self_v6_stuck = false;
        if let Some((old_idx, old_net)) = self.installed_self_v6
            && Some((old_idx, old_net)) != next_self_v6
        {
            match self.backend.addr_del_v6(old_idx, old_net) {
                Ok(()) => self.installed_self_v6 = None,
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        old_idx,
                        %old_net,
                        "failed to delete stale self IPv6 /128 address; retaining for retry"
                    );
                    stale_self_v6_stuck = true;
                }
            }
        }
        if !stale_self_v6_stuck && let Some(net) = desired_self_v6 {
            let was_already_installed = self.installed_self_v6 == Some((if_index, net));
            let live_has_self_v6 = self
                .backend
                .list_if_addrs_v6(if_index)
                .is_ok_and(|addrs| addrs.contains(&net));
            if live_has_self_v6 {
                self.installed_self_v6 = Some((if_index, net));
            } else {
                if was_already_installed {
                    tracing::info!(
                        if_name = %routes.if_name,
                        if_index,
                        %net,
                        "restoring missing TUN IPv6 address"
                    );
                }
                match self.backend.addr_replace_v6(if_index, net) {
                    Ok(()) => self.installed_self_v6 = Some((if_index, net)),
                    Err(e) => {
                        tracing::debug!(error = %e, %net, "ignoring IPv6 addr setup failure");
                        if !was_already_installed
                            && let Err(del_err) = self.backend.addr_del_v6(if_index, net)
                        {
                            tracing::warn!(
                                error = %del_err,
                                if_index,
                                %net,
                                "failed to roll back IPv6 /128 after addr replace failure; retaining for cleanup"
                            );
                            self.installed_self_v6 = Some((if_index, net));
                        }
                    }
                }
            }
        }

        // Commit new state and remove obsolete routes on the old interface index.
        let del_oif = prev_oif.unwrap_or(if_index);
        kept.extend(added_this_call.into_iter().map(|e| e.net));
        let prev_pending_v4 = std::mem::take(&mut self.pending_del_routes);
        for (old_oif, net) in prev_pending_v4 {
            if !kept.contains(&net)
                && !desired_throws.contains(&net)
                && let Err(e) = self.backend.route_del(
                    KEEL_ROUTE_TABLE_ID,
                    IpPrefix::V4(net),
                    RouteAction::Unicast { oif: old_oif },
                )
            {
                v4_del_failed = true;
                if !self.pending_del_routes.contains(&(old_oif, net)) {
                    self.pending_del_routes.push((old_oif, net));
                }
                tracing::warn!(
                    error = %e,
                    %net,
                    old_oif,
                    "failed to delete pending obsolete IPv4 route; retaining for retry"
                );
                if post_del_err.is_none() {
                    post_del_err = Some(e);
                }
            }
        }
        for net in &self.installed_routes {
            if !desired.contains(net)
                && !desired_throws.contains(net)
                && let Err(e) = self.backend.route_del(
                    KEEL_ROUTE_TABLE_ID,
                    IpPrefix::V4(*net),
                    RouteAction::Unicast { oif: del_oif },
                )
            {
                v4_del_failed = true;
                if !self.pending_del_routes.contains(&(del_oif, *net)) {
                    self.pending_del_routes.push((del_oif, *net));
                }
                tracing::warn!(
                    error = %e,
                    %net,
                    del_oif,
                    "failed to delete obsolete IPv4 route; retaining for retry"
                );
                if post_del_err.is_none() {
                    post_del_err = Some(e);
                }
            }
        }
        self.installed_routes = kept;

        let mut to_del_throws = std::mem::take(&mut self.pending_del_throws);
        for net in &self.installed_throws {
            if !to_del_throws.contains(net) {
                to_del_throws.push(*net);
            }
        }
        for net in to_del_throws {
            if !desired_throws.contains(&net)
                && !desired.contains(&net)
                && let Err(e) = self.backend.route_del(
                    KEEL_ROUTE_TABLE_ID,
                    IpPrefix::V4(net),
                    RouteAction::Throw,
                )
            {
                v4_del_failed = true;
                if !self.pending_del_throws.contains(&net) {
                    self.pending_del_throws.push(net);
                }
                tracing::warn!(
                    error = %e,
                    %net,
                    "failed to delete obsolete IPv4 throw route; retaining for retry"
                );
                if post_del_err.is_none() {
                    post_del_err = Some(e);
                }
            }
        }
        self.installed_throws = desired_throws.clone();

        // Commit `self_v4` and delete any obsolete `/32` AFTER obsolete IPv4 routes have been
        // deleted (and after `desired_self_v4` is already on `if_index`) so `in_dev->ifa_list`
        // never becomes empty while `table 5280` holds IPv4 unicast routes on that interface.
        let next_self_v4 = desired_self_v4.map(|net| (if_index, net));
        let prev_self_v4 = self.installed_self_v4;
        self.installed_self_v4 = next_self_v4;
        self.sole_fallback_self_v4 = None;
        let mut to_del_addrs_v4 = std::mem::take(&mut self.pending_del_addrs_v4);
        if let Some(prev) = prev_self_v4
            && !to_del_addrs_v4.contains(&prev)
        {
            to_del_addrs_v4.push(prev);
        }
        for (old_idx, old_net) in to_del_addrs_v4 {
            if Some((old_idx, old_net)) == next_self_v4 {
                continue;
            }
            let routes_remain_on_old = (old_idx == if_index && !self.installed_routes.is_empty())
                || self
                    .pending_del_routes
                    .iter()
                    .any(|(oif, _)| *oif == old_idx);
            if next_self_v4.map(|(idx, _)| idx) != Some(old_idx) && routes_remain_on_old {
                if !self.pending_del_addrs_v4.contains(&(old_idx, old_net)) {
                    self.pending_del_addrs_v4.push((old_idx, old_net));
                }
                continue;
            }
            if let Err(e) = self.backend.addr_del_v4(old_idx, old_net) {
                if !self.pending_del_addrs_v4.contains(&(old_idx, old_net)) {
                    self.pending_del_addrs_v4.push((old_idx, old_net));
                }
                tracing::warn!(
                    error = %e,
                    old_idx,
                    %old_net,
                    "failed to delete obsolete self IPv4 /32 address; retaining for retry"
                );
                if post_del_err.is_none() {
                    post_del_err = Some(e);
                }
            }
        }

        let next_routes_v6 = next_v6.clone();
        let prev_pending_v6 = std::mem::take(&mut self.pending_del_routes_v6);
        for (old_oif, net) in prev_pending_v6 {
            if !next_routes_v6.contains(&net)
                && !next_throws_v6.contains(&net)
                && !(need_v6_blackhole && (net == v6_low || net == v6_high))
                && let Err(e) = self.backend.route_del(
                    KEEL_ROUTE_TABLE_ID,
                    IpPrefix::V6(net),
                    RouteAction::Unicast { oif: old_oif },
                )
            {
                v6_del_failed = true;
                if !self.pending_del_routes_v6.contains(&(old_oif, net)) {
                    self.pending_del_routes_v6.push((old_oif, net));
                }
                tracing::warn!(
                    error = %e,
                    %net,
                    old_oif,
                    "failed to delete pending obsolete IPv6 route; retaining for retry"
                );
                if post_del_err.is_none() {
                    post_del_err = Some(e);
                }
            }
        }
        for net in &self.installed_routes_v6 {
            if !next_v6.contains(net)
                && !next_throws_v6.contains(net)
                && !(need_v6_blackhole && (*net == v6_low || *net == v6_high))
                && let Err(e) = self.backend.route_del(
                    KEEL_ROUTE_TABLE_ID,
                    IpPrefix::V6(*net),
                    RouteAction::Unicast { oif: del_oif },
                )
            {
                v6_del_failed = true;
                if !self.pending_del_routes_v6.contains(&(del_oif, *net)) {
                    self.pending_del_routes_v6.push((del_oif, *net));
                }
                tracing::warn!(
                    error = %e,
                    %net,
                    del_oif,
                    "failed to delete obsolete IPv6 route; retaining for retry"
                );
                if post_del_err.is_none() {
                    post_del_err = Some(e);
                }
            }
        }
        self.installed_routes_v6 = next_routes_v6;

        let mut to_del_throws_v6 = std::mem::take(&mut self.pending_del_throws_v6);
        for net in self.installed_throws_v6.drain(..) {
            if !to_del_throws_v6.contains(&net) {
                to_del_throws_v6.push(net);
            }
        }
        for net in to_del_throws_v6 {
            if !next_throws_v6.contains(&net)
                && !self.installed_routes_v6.contains(&net)
                && !(need_v6_blackhole && (net == v6_low || net == v6_high))
                && let Err(e) = self.backend.route_del(
                    KEEL_ROUTE_TABLE_ID,
                    IpPrefix::V6(net),
                    RouteAction::Throw,
                )
            {
                v6_del_failed = true;
                if !self.pending_del_throws_v6.contains(&net) {
                    self.pending_del_throws_v6.push(net);
                }
                tracing::warn!(
                    error = %e,
                    %net,
                    "failed to delete obsolete IPv6 throw route; retaining for retry"
                );
                if post_del_err.is_none() {
                    post_del_err = Some(e);
                }
            }
        }
        self.installed_throws_v6 = next_throws_v6;
        self.if_name = routes.if_name.clone();
        self.if_index = Some(if_index);

        if need_v6_blackhole {
            self.pending_del_v6_blackholes.clear();
            self.installed_v6_blackholes = vec![v6_low, v6_high];
        } else {
            let mut to_del_bh = std::mem::take(&mut self.pending_del_v6_blackholes);
            for net in self.installed_v6_blackholes.drain(..) {
                if !to_del_bh.contains(&net) {
                    to_del_bh.push(net);
                }
            }
            for net in to_del_bh {
                if !self.installed_routes_v6.contains(&net)
                    && !self.installed_throws_v6.contains(&net)
                    && let Err(e) = self.backend.route_del(
                        KEEL_ROUTE_TABLE_ID,
                        IpPrefix::V6(net),
                        RouteAction::Blackhole,
                    )
                {
                    v6_del_failed = true;
                    if !self.pending_del_v6_blackholes.contains(&net) {
                        self.pending_del_v6_blackholes.push(net);
                    }
                    tracing::warn!(
                        error = %e,
                        %net,
                        "failed to delete obsolete IPv6 blackhole route; retaining for retry"
                    );
                    if post_del_err.is_none() {
                        post_del_err = Some(e);
                    }
                }
            }
        }

        // Only after installing and committing replacement routes/blackholes (and detaching inactive
        // IPv6 exit rules) do we prune stale crash-leftover or externally injected entries from
        // `table 5280`, avoiding any transient crash-recovery leak or `5267 unreachable` blackhole
        // window.
        let mut keep_v4: Vec<(IpPrefix, RouteAction)> = self
            .installed_routes
            .iter()
            .map(|n| (IpPrefix::V4(*n), RouteAction::Unicast { oif: if_index }))
            .collect();
        for n in &self.installed_throws {
            keep_v4.push((IpPrefix::V4(*n), RouteAction::Throw));
        }
        let mut known_v4 = keep_v4.clone();
        for n in &installed_v4_snapshot {
            known_v4.push((IpPrefix::V4(*n), RouteAction::Unicast { oif: del_oif }));
        }
        for (old_oif, n) in &pending_v4_snapshot {
            known_v4.push((IpPrefix::V4(*n), RouteAction::Unicast { oif: *old_oif }));
        }
        for n in &throws_v4_snapshot {
            known_v4.push((IpPrefix::V4(*n), RouteAction::Throw));
        }
        for n in &pending_throws_v4_snapshot {
            known_v4.push((IpPrefix::V4(*n), RouteAction::Throw));
        }
        const MAX_BLOCKED_FOREIGN: usize = 64;
        let v4_cfg_changed = !same_if_index
            || self.installed_routes != installed_v4_snapshot
            || self.installed_throws != throws_v4_snapshot;
        if v4_cfg_changed {
            self.blocked_foreign_v4.clear();
            self.blocked_foreign_v4_overflow = false;
        } else {
            self.blocked_foreign_v4
                .retain(|b| raw_v4_routes.contains(b));
        }
        let unblocked_foreign_v4: Vec<&DumpedRoute> = raw_v4_routes
            .iter()
            .filter(|r| !dumped_route_matches_keep(r, &known_v4))
            .collect();
        if unblocked_foreign_v4.len() <= MAX_BLOCKED_FOREIGN {
            self.blocked_foreign_v4_overflow = false;
        }
        let foreign_v4 = !self.blocked_foreign_v4_overflow
            && unblocked_foreign_v4
                .iter()
                .any(|r| !self.blocked_foreign_v4.contains(r));

        let mut keep_v6: Vec<(IpPrefix, RouteAction)> = self
            .installed_routes_v6
            .iter()
            .map(|n| (IpPrefix::V6(*n), RouteAction::Unicast { oif: if_index }))
            .collect();
        for n in &self.installed_throws_v6 {
            keep_v6.push((IpPrefix::V6(*n), RouteAction::Throw));
        }
        for net in &self.installed_v6_blackholes {
            keep_v6.push((IpPrefix::V6(*net), RouteAction::Blackhole));
        }
        let v6_cfg_changed = !same_if_index
            || self.installed_routes_v6 != installed_v6_snapshot
            || self.installed_throws_v6 != throws_v6_snapshot
            || self.installed_v6_blackholes != was_v6_blackholes;
        if v6_cfg_changed {
            self.blocked_foreign_v6.clear();
            self.blocked_foreign_v6_overflow = false;
        } else if let Some(raw_v6) = raw_v6_routes.as_deref() {
            self.blocked_foreign_v6.retain(|b| raw_v6.contains(b));
        }
        let foreign_v6 = raw_v6_routes.as_deref().is_some_and(|raw_v6| {
            let mut known_v6 = keep_v6.clone();
            for n in &installed_v6_snapshot {
                known_v6.push((IpPrefix::V6(*n), RouteAction::Unicast { oif: del_oif }));
            }
            for (old_oif, n) in &pending_v6_snapshot {
                known_v6.push((IpPrefix::V6(*n), RouteAction::Unicast { oif: *old_oif }));
            }
            for n in &throws_v6_snapshot {
                known_v6.push((IpPrefix::V6(*n), RouteAction::Throw));
            }
            for n in &pending_throws_v6_snapshot {
                known_v6.push((IpPrefix::V6(*n), RouteAction::Throw));
            }
            for net in &was_v6_blackholes {
                known_v6.push((IpPrefix::V6(*net), RouteAction::Blackhole));
            }
            for net in &pending_bh_v6_snapshot {
                known_v6.push((IpPrefix::V6(*net), RouteAction::Blackhole));
            }
            let unblocked_v6: Vec<&DumpedRoute> = raw_v6
                .iter()
                .filter(|r| !dumped_route_matches_keep(r, &known_v6))
                .collect();
            if unblocked_v6.len() <= MAX_BLOCKED_FOREIGN {
                self.blocked_foreign_v6_overflow = false;
            }
            !self.blocked_foreign_v6_overflow
                && unblocked_v6
                    .iter()
                    .any(|r| !self.blocked_foreign_v6.contains(r))
        });

        let mut repair_err: Option<HostNetError> = None;
        if v4_del_failed || v6_del_failed {
            self.table_initialized = false;
        } else if !self.table_initialized {
            let v4_ok = match Self::prune_and_repair_keep(
                &mut self.backend,
                IpFamily::V4,
                &keep_v4,
                Some(&raw_v4_routes),
            ) {
                Ok(ok) => ok,
                Err(e) => {
                    repair_err = Some(e);
                    false
                }
            };

            let v6_ok = if !keep_v6.is_empty() {
                match Self::prune_and_repair_keep(
                    &mut self.backend,
                    IpFamily::V6,
                    &keep_v6,
                    raw_v6_routes.as_deref(),
                ) {
                    Ok(ok) => ok,
                    Err(e) => {
                        if repair_err.is_none() {
                            repair_err = Some(e);
                        }
                        false
                    }
                }
            } else if kernel_has_ipv6 && !self.v6_rules_unsupported {
                if self.v6_orphans_cleaned {
                    Self::route_prune_best_effort(&mut self.backend, IpFamily::V6, &[])
                } else if v6_confirmed_no_5267 {
                    // `5267 unreachable` was confirmed absent in the live RPDB dump, so pruning
                    // crash-leftover V6 `table 5280` routes/blackholes behind a stuck `5265`
                    // restores fallthrough to `main`; keep `table_initialized = false` until
                    // orphan rules finish detaching.
                    let _pruned =
                        Self::route_prune_best_effort(&mut self.backend, IpFamily::V6, &[]);
                    false
                } else {
                    // Never prune V6 `table 5280` routes while orphaned V6 rules were not
                    // confirmed detached (`5267 unreachable` could still be active).
                    false
                }
            } else {
                true
            };
            if v4_ok && v6_ok {
                self.table_initialized = true;
                self.v4_table_dirty = false;
                self.v6_table_dirty = false;
            }
        } else {
            if foreign_v4 {
                match Self::prune_and_repair_keep(
                    &mut self.backend,
                    IpFamily::V4,
                    &keep_v4,
                    Some(&raw_v4_routes),
                ) {
                    Ok(true) => {
                        self.blocked_foreign_v4.clear();
                        self.blocked_foreign_v4_overflow = false;
                    }
                    Ok(false) => {
                        let surviving: Vec<DumpedRoute> = self
                            .backend
                            .list_table_routes(IpFamily::V4, KEEL_ROUTE_TABLE_ID)
                            .unwrap_or_else(|_| raw_v4_routes.clone())
                            .into_iter()
                            .filter(|r| !dumped_route_matches_keep(r, &keep_v4))
                            .collect();
                        if surviving.len() > MAX_BLOCKED_FOREIGN {
                            self.blocked_foreign_v4_overflow = true;
                            self.blocked_foreign_v4 =
                                surviving.into_iter().take(MAX_BLOCKED_FOREIGN).collect();
                        } else {
                            self.blocked_foreign_v4 = surviving;
                        }
                    }
                    Err(e) => {
                        self.table_initialized = false;
                        repair_err = Some(e);
                    }
                }
            }
            if foreign_v6 && (!keep_v6.is_empty() || self.v6_orphans_cleaned) {
                match Self::prune_and_repair_keep(
                    &mut self.backend,
                    IpFamily::V6,
                    &keep_v6,
                    raw_v6_routes.as_deref(),
                ) {
                    Ok(true) => {
                        self.blocked_foreign_v6.clear();
                        self.blocked_foreign_v6_overflow = false;
                    }
                    Ok(false) => {
                        let surviving: Vec<DumpedRoute> = self
                            .backend
                            .list_table_routes(IpFamily::V6, KEEL_ROUTE_TABLE_ID)
                            .ok()
                            .or(raw_v6_routes)
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|r| !dumped_route_matches_keep(r, &keep_v6))
                            .collect();
                        if surviving.len() > MAX_BLOCKED_FOREIGN {
                            self.blocked_foreign_v6_overflow = true;
                            self.blocked_foreign_v6 =
                                surviving.into_iter().take(MAX_BLOCKED_FOREIGN).collect();
                        } else {
                            self.blocked_foreign_v6 = surviving;
                        }
                    }
                    Err(e) => {
                        self.table_initialized = false;
                        if repair_err.is_none() {
                            repair_err = Some(e);
                        }
                    }
                }
            }
        }
        if let Some(e) = repair_err {
            return Err(e);
        }
        if let Some(e) = post_del_err {
            return Err(e);
        }
        self.exit_killswitch_armed = has_exit_v4 || need_v6_exit_rules;
        Ok(())
    }

    pub(crate) fn teardown_routes(&mut self) {
        let del_oif = self.if_index;
        let v4_active = self.rules_v4_installed
            || !self.installed_routes.is_empty()
            || !self.pending_del_routes.is_empty()
            || !self.installed_throws.is_empty()
            || !self.pending_del_throws.is_empty()
            || self.installed_self_v4.is_some()
            || !self.pending_del_addrs_v4.is_empty()
            || self.table_initialized
            || self.apply_committed;
        let v6_table_active = !self.v6_rules_unsupported
            && (self.rules_v6_installed
                || !self.installed_v6_blackholes.is_empty()
                || !self.pending_del_v6_blackholes.is_empty()
                || !self.installed_routes_v6.is_empty()
                || !self.pending_del_routes_v6.is_empty()
                || !self.installed_throws_v6.is_empty()
                || !self.pending_del_throws_v6.is_empty()
                || ((self.table_initialized || self.apply_committed)
                    && self.probe.kernel_ipv6_enabled()));

        // Detach policy rules BEFORE deleting routes/flushing `table 5280` so traffic returns
        // to `main` cleanly (`5267 unreachable` and `5265 lookup 5280` must be removable before
        // stripping bypass rules or flushing `table 5280`).
        let v4_outcome = if v4_active {
            let fallback = self
                .rules_v4_installed
                .then_some(self.v4_teardown_fallback.as_ref())
                .flatten();
            Self::delete_policy_rules(&mut self.backend, IpFamily::V4, fallback)
        } else {
            TeardownRuleOutcome::Clean
        };
        let v4_stuck = matches!(
            v4_outcome,
            TeardownRuleOutcome::Stuck | TeardownRuleOutcome::UnknownNoFallback
        );
        if !v4_stuck {
            self.rules_v4_installed = false;
            self.rules_v4_suppress_main = None;
            self.v4_teardown_fallback = None;
            for net in self.pending_del_throws.drain(..) {
                Self::route_del_ignore(&mut self.backend, IpPrefix::V4(net), RouteAction::Throw);
            }
            for net in self.installed_throws.drain(..) {
                Self::route_del_ignore(&mut self.backend, IpPrefix::V4(net), RouteAction::Throw);
            }
            for (oif, net) in self.pending_del_routes.drain(..) {
                Self::route_del_ignore(
                    &mut self.backend,
                    IpPrefix::V4(net),
                    RouteAction::Unicast { oif },
                );
            }
            for net in self.installed_routes.drain(..) {
                if let Some(oif) = del_oif {
                    Self::route_del_ignore(
                        &mut self.backend,
                        IpPrefix::V4(net),
                        RouteAction::Unicast { oif },
                    );
                }
            }
            if v4_active || self.v4_table_dirty {
                Self::route_flush_ignore(&mut self.backend, IpFamily::V4);
                self.v4_table_dirty = false;
            }
            let prev_pending_addrs = std::mem::take(&mut self.pending_del_addrs_v4);
            for (addr_oif, addr_net) in prev_pending_addrs {
                if let Err(e) = self.backend.addr_del_v4(addr_oif, addr_net) {
                    tracing::warn!(
                        error = %e,
                        addr_oif,
                        %addr_net,
                        "failed to delete pending self IPv4 /32 address during teardown; retaining for retry"
                    );
                    if !self.pending_del_addrs_v4.contains(&(addr_oif, addr_net)) {
                        self.pending_del_addrs_v4.push((addr_oif, addr_net));
                    }
                }
            }
            if let Some(fb) = self.sole_fallback_self_v4
                && !self.pending_del_addrs_v4.contains(&fb)
            {
                self.sole_fallback_self_v4 = None;
            }
            if let Some((addr_oif, addr_net)) = self.installed_self_v4 {
                match self.backend.addr_del_v4(addr_oif, addr_net) {
                    Ok(()) => self.installed_self_v4 = None,
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            addr_oif,
                            %addr_net,
                            "failed to delete self IPv4 /32 address during teardown; retaining for retry"
                        );
                    }
                }
            }
        }

        let v6_outcome = if v6_table_active {
            let fallback = self
                .rules_v6_installed
                .then_some(self.v6_teardown_fallback.as_ref())
                .flatten();
            Self::delete_policy_rules(&mut self.backend, IpFamily::V6, fallback)
        } else {
            TeardownRuleOutcome::Clean
        };
        let v6_stuck = match v6_outcome {
            TeardownRuleOutcome::Stuck => true,
            TeardownRuleOutcome::UnknownNoFallback => !self.v6_orphans_cleaned,
            TeardownRuleOutcome::Clean => false,
        };
        if !v6_stuck {
            self.rules_v6_installed = false;
            self.rules_v6_suppress_main = None;
            self.v6_teardown_fallback = None;
            for net in self.pending_del_throws_v6.drain(..) {
                Self::route_del_ignore(&mut self.backend, IpPrefix::V6(net), RouteAction::Throw);
            }
            for net in self.installed_throws_v6.drain(..) {
                Self::route_del_ignore(&mut self.backend, IpPrefix::V6(net), RouteAction::Throw);
            }
            for (oif, net) in self.pending_del_routes_v6.drain(..) {
                Self::route_del_ignore(
                    &mut self.backend,
                    IpPrefix::V6(net),
                    RouteAction::Unicast { oif },
                );
            }
            for net in self.installed_routes_v6.drain(..) {
                if let Some(oif) = del_oif {
                    Self::route_del_ignore(
                        &mut self.backend,
                        IpPrefix::V6(net),
                        RouteAction::Unicast { oif },
                    );
                }
            }
            for net in self.pending_del_v6_blackholes.drain(..) {
                Self::route_del_ignore(
                    &mut self.backend,
                    IpPrefix::V6(net),
                    RouteAction::Blackhole,
                );
            }
            for net in self.installed_v6_blackholes.drain(..) {
                Self::route_del_ignore(
                    &mut self.backend,
                    IpPrefix::V6(net),
                    RouteAction::Blackhole,
                );
            }
            if v6_table_active
                || (self.v6_table_dirty
                    && !self.v6_rules_unsupported
                    && self.probe.kernel_ipv6_enabled())
            {
                Self::route_flush_ignore(&mut self.backend, IpFamily::V6);
                self.v6_table_dirty = false;
            }
            if let Some((addr_oif, addr_net)) = self.installed_self_v6 {
                match self.backend.addr_del_v6(addr_oif, addr_net) {
                    Ok(()) => self.installed_self_v6 = None,
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            addr_oif,
                            %addr_net,
                            "failed to delete self IPv6 /128 address during teardown; retaining for retry"
                        );
                    }
                }
            }
        }

        self.table_initialized = false;
        self.blocked_foreign_v4.clear();
        self.blocked_foreign_v4_overflow = false;
        self.blocked_foreign_v6.clear();
        self.blocked_foreign_v6_overflow = false;
        self.if_name.clear();
        if !v4_stuck && !v6_stuck {
            self.exit_killswitch_armed = false;
        }
        if !v4_stuck
            && !v6_stuck
            && self.installed_self_v4.is_none()
            && self.pending_del_addrs_v4.is_empty()
            && self.installed_self_v6.is_none()
        {
            self.v6_orphans_cleaned = false;
            self.apply_committed = false;
            self.if_index = None;
        }
    }

    fn compute_desired_throws_v4(
        &self,
        routes: &HostRoutes,
        active: bool,
        excluded: &[Ipv4Net],
    ) -> Vec<Ipv4Net> {
        const LAN_ALLOW_V4: [Ipv4Net; 4] = [
            Ipv4Net::new_assert(Ipv4Addr::new(10, 0, 0, 0), 8),
            Ipv4Net::new_assert(Ipv4Addr::new(172, 16, 0, 0), 12),
            Ipv4Net::new_assert(Ipv4Addr::new(192, 168, 0, 0), 16),
            Ipv4Net::new_assert(Ipv4Addr::new(169, 254, 0, 0), 16),
        ];
        if !active {
            return Vec::new();
        }
        let mut out = Vec::new();
        let attached_v4 = if routes.exit_node_allow_lan_access {
            self.probe.attached_lan_v4(&routes.if_name)
        } else {
            Vec::new()
        };
        let lan_v4_iter = routes.local_subnets.iter().copied().chain(
            routes
                .exit_node_allow_lan_access
                .then(|| {
                    LAN_ALLOW_V4
                        .iter()
                        .copied()
                        .chain(attached_v4.iter().copied())
                })
                .into_iter()
                .flatten(),
        );
        for raw in lan_v4_iter {
            let net = raw.trunc();
            if net.prefix_len() > 1 && !excluded.contains(&net) && !out.contains(&net) {
                out.push(net);
            }
        }
        out
    }

    fn compute_desired_throws_v6(
        &self,
        routes: &HostRoutes,
        active: bool,
        excluded: &[Ipv6Net],
    ) -> Vec<Ipv6Net> {
        const LAN_ALLOW_V6: [Ipv6Net; 1] = [Ipv6Net::new_assert(
            core::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
            10,
        )];
        if !active {
            return Vec::new();
        }
        let mut out = Vec::new();
        let attached_v6 = if routes.exit_node_allow_lan_access {
            self.probe.attached_lan_v6(&routes.if_name)
        } else {
            Vec::new()
        };
        let lan_v6_iter = routes.local_subnets_v6.iter().copied().chain(
            routes
                .exit_node_allow_lan_access
                .then(|| {
                    LAN_ALLOW_V6
                        .iter()
                        .copied()
                        .chain(attached_v6.iter().copied())
                })
                .into_iter()
                .flatten(),
        );
        for raw in lan_v6_iter {
            let net = raw.trunc();
            if net.prefix_len() > 1 && !excluded.contains(&net) && !out.contains(&net) {
                out.push(net);
            }
        }
        out
    }

    fn rollback_pre_tun_staged<T: Copy + Eq>(
        backend: &mut B,
        pre_routes: &[(T, RouteAction)],
        staged: &[(T, RouteAction)],
        to_prefix: fn(T) -> IpPrefix,
    ) -> bool {
        let mut all_ok = true;
        for &(net, staged_action) in staged.iter().rev() {
            if let Some((_, prior_action)) = pre_routes.iter().find(|(p, _)| *p == net) {
                if *prior_action != staged_action
                    && backend
                        .route_replace(KEEL_ROUTE_TABLE_ID, to_prefix(net), *prior_action)
                        .is_err()
                {
                    all_ok = false;
                }
            } else if backend
                .route_del(KEEL_ROUTE_TABLE_ID, to_prefix(net), staged_action)
                .is_err()
            {
                all_ok = false;
            }
        }
        all_ok
    }

    /// Install a fail-closed Linux exit-node kill-switch (`table 5280` `/1` blackholes, LAN
    /// `RTN_THROW` carve-outs, and RPDB rules `5240..5267`) BEFORE the TUN interface exists or
    /// `self_v4` has been learned from control.
    ///
    /// Leaves `self.table_initialized == false` and `self.if_index == None` so the subsequent
    /// [`Self::apply_routes`] call on the first `StateUpdate` atomically upgrades `0.0.0.0/1` and
    /// `128.0.0.0/1` from `RouteAction::Blackhole` to `RouteAction::Unicast { oif }` (or prunes
    /// them if exit mode was cleared) without any transient leak gap.
    pub(crate) fn install_pre_tun_exit_killswitch(
        &mut self,
        routes: &HostRoutes,
    ) -> Result<(), HostNetError> {
        if !routes.exit_node_configured {
            return Ok(());
        }
        if !valid_if_name(&routes.if_name) {
            return Err(HostNetError::Route(format!(
                "invalid interface name: {:?}",
                routes.if_name
            )));
        }

        let want_v4_suppress =
            should_suppress_main_non_default(true, routes.exit_node_allow_lan_access);
        let kernel_has_ipv6 = self.probe.kernel_ipv6_enabled();
        let lo_has_ipv6 = kernel_has_ipv6 && self.probe.lo_ipv6_enabled();
        let need_v6_blackhole = kernel_has_ipv6 && lo_has_ipv6;
        let need_v6_rpdb_guard = kernel_has_ipv6 && !lo_has_ipv6;
        let (want_v6_suppress, want_v6_post_table_5266) = if need_v6_rpdb_guard {
            (false, false)
        } else {
            let sup = should_suppress_main_non_default(true, routes.exit_node_allow_lan_access);
            (sup, !sup)
        };

        let existing_v4 = match self.backend.list_rules(IpFamily::V4)? {
            RuleDump::Supported(rules) => {
                Self::preflight_ensure_policy_rules(&rules, IpFamily::V4, want_v4_suppress, true)
                    .map_err(|(e, _)| e)?;
                rules
            }
            RuleDump::Unsupported => {
                return Err(HostNetError::Route(
                    "kernel lacks IPv4 policy routing (CONFIG_IP_MULTIPLE_TABLES); refusing to write table 5280 into main"
                        .to_owned(),
                ));
            }
        };

        let existing_v6 = if !kernel_has_ipv6 {
            None
        } else if self.v6_rules_unsupported {
            return Err(HostNetError::Route(
                "kernel lacks IPv6 policy routing (CONFIG_IPV6_MULTIPLE_TABLES); refusing exit mode without IPv6 isolation"
                    .to_owned(),
            ));
        } else {
            match self.backend.list_rules(IpFamily::V6)? {
                RuleDump::Unsupported => {
                    self.v6_rules_unsupported = true;
                    return Err(HostNetError::Route(
                        "kernel lacks IPv6 policy routing (CONFIG_IPV6_MULTIPLE_TABLES); refusing exit mode without IPv6 isolation"
                            .to_owned(),
                    ));
                }
                RuleDump::Supported(rules) => {
                    Self::preflight_ensure_policy_rules(
                        &rules,
                        IpFamily::V6,
                        want_v6_suppress,
                        want_v6_post_table_5266,
                    )
                    .map_err(|(e, _)| e)?;
                    Some(rules)
                }
            }
        };

        let v4_had_pre_crash_rules = existing_v4.iter().any(|r| {
            r.matches(&rule_post_table_unreachable(IpFamily::V4))
                || r.matches(&rule_lookup_table(IpFamily::V4))
        });
        let v6_had_pre_crash_rules = existing_v6.as_ref().is_some_and(|rules| {
            rules.iter().any(|r| {
                r.matches(&rule_post_table_unreachable(IpFamily::V6))
                    || r.matches(&rule_lookup_table(IpFamily::V6))
            })
        });

        let v4_halves = [crate::IPV4_LOW_HALF, crate::IPV4_HIGH_HALF];
        let [v6_low, v6_high] = ipv6_blackhole_prefixes();
        let desired_throws = self.compute_desired_throws_v4(routes, true, &v4_halves);
        let desired_throws_v6 =
            self.compute_desired_throws_v6(routes, need_v6_blackhole, &[v6_low, v6_high]);

        let pre_v4_routes: Vec<(Ipv4Net, RouteAction)> = self
            .backend
            .list_table_routes(IpFamily::V4, KEEL_ROUTE_TABLE_ID)?
            .iter()
            .filter_map(dumped_route_to_v4_entry)
            .collect();
        let pre_v6_routes: Vec<(Ipv6Net, RouteAction)> =
            if need_v6_blackhole || need_v6_rpdb_guard || self.rules_v6_installed {
                self.backend
                    .list_table_routes(IpFamily::V6, KEEL_ROUTE_TABLE_ID)?
                    .iter()
                    .filter_map(dumped_route_to_v6_entry)
                    .collect()
            } else {
                Vec::new()
            };

        let mut staged_v4: Vec<(Ipv4Net, RouteAction)> = Vec::new();
        for prefix in v4_halves {
            if !pre_v4_routes.contains(&(prefix, RouteAction::Blackhole))
                && let Err(e) = self.backend.route_replace(
                    KEEL_ROUTE_TABLE_ID,
                    IpPrefix::V4(prefix),
                    RouteAction::Blackhole,
                )
            {
                staged_v4.push((prefix, RouteAction::Blackhole));
                let v4_ok = Self::rollback_pre_tun_staged(
                    &mut self.backend,
                    &pre_v4_routes,
                    &staged_v4,
                    IpPrefix::V4,
                );
                self.mark_dirty_from_rollback(
                    v4_ok,
                    true,
                    v4_had_pre_crash_rules,
                    v6_had_pre_crash_rules,
                );
                return Err(e);
            }
            staged_v4.push((prefix, RouteAction::Blackhole));
        }
        for &net in &desired_throws {
            if !pre_v4_routes.contains(&(net, RouteAction::Throw))
                && let Err(e) = self.backend.route_replace(
                    KEEL_ROUTE_TABLE_ID,
                    IpPrefix::V4(net),
                    RouteAction::Throw,
                )
            {
                staged_v4.push((net, RouteAction::Throw));
                let v4_ok = Self::rollback_pre_tun_staged(
                    &mut self.backend,
                    &pre_v4_routes,
                    &staged_v4,
                    IpPrefix::V4,
                );
                self.mark_dirty_from_rollback(
                    v4_ok,
                    true,
                    v4_had_pre_crash_rules,
                    v6_had_pre_crash_rules,
                );
                return Err(e);
            }
            staged_v4.push((net, RouteAction::Throw));
        }

        let mut staged_v6: Vec<(Ipv6Net, RouteAction)> = Vec::new();
        if need_v6_blackhole {
            for prefix in [v6_low, v6_high] {
                if !pre_v6_routes.contains(&(prefix, RouteAction::Blackhole))
                    && let Err(e) = self.backend.route_replace(
                        KEEL_ROUTE_TABLE_ID,
                        IpPrefix::V6(prefix),
                        RouteAction::Blackhole,
                    )
                {
                    staged_v6.push((prefix, RouteAction::Blackhole));
                    let v6_ok = Self::rollback_pre_tun_staged(
                        &mut self.backend,
                        &pre_v6_routes,
                        &staged_v6,
                        IpPrefix::V6,
                    );
                    let v4_ok = Self::rollback_pre_tun_staged(
                        &mut self.backend,
                        &pre_v4_routes,
                        &staged_v4,
                        IpPrefix::V4,
                    );
                    self.mark_dirty_from_rollback(
                        v4_ok,
                        v6_ok,
                        v4_had_pre_crash_rules,
                        v6_had_pre_crash_rules,
                    );
                    return Err(e);
                }
                staged_v6.push((prefix, RouteAction::Blackhole));
            }
            for &net in &desired_throws_v6 {
                if !pre_v6_routes.contains(&(net, RouteAction::Throw))
                    && let Err(e) = self.backend.route_replace(
                        KEEL_ROUTE_TABLE_ID,
                        IpPrefix::V6(net),
                        RouteAction::Throw,
                    )
                {
                    staged_v6.push((net, RouteAction::Throw));
                    let v6_ok = Self::rollback_pre_tun_staged(
                        &mut self.backend,
                        &pre_v6_routes,
                        &staged_v6,
                        IpPrefix::V6,
                    );
                    let v4_ok = Self::rollback_pre_tun_staged(
                        &mut self.backend,
                        &pre_v4_routes,
                        &staged_v4,
                        IpPrefix::V4,
                    );
                    self.mark_dirty_from_rollback(
                        v4_ok,
                        v6_ok,
                        v4_had_pre_crash_rules,
                        v6_had_pre_crash_rules,
                    );
                    return Err(e);
                }
                staged_v6.push((net, RouteAction::Throw));
            }
        }

        let mut v6_rule_delta: Option<PolicyRuleDelta> = None;
        let mut next_v6_fallback = None;
        if let Some(rules_v6) = existing_v6 {
            match Self::ensure_policy_rules_from_snapshot(
                &mut self.backend,
                IpFamily::V6,
                want_v6_suppress,
                want_v6_post_table_5266,
                rules_v6,
            ) {
                Ok(delta) => {
                    next_v6_fallback = Some(Self::compute_teardown_fallback_from_committed(
                        IpFamily::V6,
                        want_v6_suppress,
                        want_v6_post_table_5266,
                        &delta.pre_existing,
                        delta.post_snapshot.as_deref(),
                    ));
                    v6_rule_delta = Some(delta);
                }
                Err(rule_err) => {
                    self.record_rule_rollback_state(IpFamily::V6, &rule_err.rollback);
                    let v6_ok = Self::rollback_pre_tun_staged(
                        &mut self.backend,
                        &pre_v6_routes,
                        &staged_v6,
                        IpPrefix::V6,
                    );
                    let v4_ok = Self::rollback_pre_tun_staged(
                        &mut self.backend,
                        &pre_v4_routes,
                        &staged_v4,
                        IpPrefix::V4,
                    );
                    self.mark_dirty_from_rollback(
                        v4_ok,
                        v6_ok,
                        v4_had_pre_crash_rules,
                        v6_had_pre_crash_rules,
                    );
                    return Err(rule_err.err);
                }
            }
        }

        let v4_delta = match Self::ensure_policy_rules_from_snapshot(
            &mut self.backend,
            IpFamily::V4,
            want_v4_suppress,
            true,
            existing_v4,
        ) {
            Ok(delta) => delta,
            Err(v4_err) => {
                self.record_rule_rollback_state(IpFamily::V4, &v4_err.rollback);
                if let Some(delta) = v6_rule_delta {
                    let v6_rb = delta.rollback_state::<B, P>(&mut self.backend, IpFamily::V6);
                    self.record_rule_rollback_state(IpFamily::V6, &v6_rb);
                }
                let v6_ok = Self::rollback_pre_tun_staged(
                    &mut self.backend,
                    &pre_v6_routes,
                    &staged_v6,
                    IpPrefix::V6,
                );
                let v4_ok = Self::rollback_pre_tun_staged(
                    &mut self.backend,
                    &pre_v4_routes,
                    &staged_v4,
                    IpPrefix::V4,
                );
                self.mark_dirty_from_rollback(
                    v4_ok,
                    v6_ok,
                    v4_had_pre_crash_rules,
                    v6_had_pre_crash_rules,
                );
                return Err(v4_err.err);
            }
        };

        let mut keep_v4: Vec<(IpPrefix, RouteAction)> = v4_halves
            .into_iter()
            .map(|p| (IpPrefix::V4(p), RouteAction::Blackhole))
            .collect();
        for &net in &desired_throws {
            keep_v4.push((IpPrefix::V4(net), RouteAction::Throw));
        }

        self.apply_committed = true;
        self.v4_table_dirty = true;
        self.rules_v4_installed = true;
        self.exit_killswitch_armed = true;
        self.rules_v4_suppress_main = Some(want_v4_suppress);
        self.v4_teardown_fallback = Some(Self::compute_teardown_fallback_from_committed(
            IpFamily::V4,
            want_v4_suppress,
            true,
            &v4_delta.pre_existing,
            v4_delta.post_snapshot.as_deref(),
        ));
        self.installed_routes.clear();
        self.installed_throws = desired_throws;
        if v6_rule_delta.is_some() {
            self.rules_v6_installed = true;
            self.rules_v6_suppress_main = Some(want_v6_suppress);
            self.v6_teardown_fallback = next_v6_fallback;
            self.v6_orphans_cleaned = true;
        }
        if need_v6_blackhole {
            self.v6_table_dirty = true;
            self.installed_routes_v6.clear();
            self.installed_v6_blackholes = vec![v6_low, v6_high];
            self.installed_throws_v6 = desired_throws_v6.clone();
        } else if need_v6_rpdb_guard || self.rules_v6_installed {
            self.v6_table_dirty = true;
            self.installed_routes_v6.clear();
            self.installed_v6_blackholes.clear();
            self.installed_throws_v6.clear();
        }
        self.if_name = routes.if_name.clone();

        // Fail closed if pruning obsolete unicast or `RTN_THROW` routes from `table 5280` fails
        // (`[M-06]`), after committing ownership tracking above so a subsequent teardown/retry
        // cleans up everything we installed.
        self.backend
            .route_prune_stale(IpFamily::V4, KEEL_ROUTE_TABLE_ID, &keep_v4)?;
        if need_v6_blackhole {
            let mut keep_v6: Vec<(IpPrefix, RouteAction)> = [v6_low, v6_high]
                .into_iter()
                .map(|p| (IpPrefix::V6(p), RouteAction::Blackhole))
                .collect();
            for &net in &desired_throws_v6 {
                keep_v6.push((IpPrefix::V6(net), RouteAction::Throw));
            }
            self.backend
                .route_prune_stale(IpFamily::V6, KEEL_ROUTE_TABLE_ID, &keep_v6)?;
        } else if need_v6_rpdb_guard || self.rules_v6_installed {
            self.backend
                .route_prune_stale(IpFamily::V6, KEEL_ROUTE_TABLE_ID, &[])?;
        }
        Ok(())
    }

    pub(crate) fn has_active_exit_killswitch(&mut self) -> bool {
        let mut active = self.exit_killswitch_armed;
        for family in [IpFamily::V4, IpFamily::V6] {
            if family == IpFamily::V6
                && (self.v6_rules_unsupported || !self.probe.kernel_ipv6_enabled())
            {
                continue;
            }
            let rules = match self.backend.list_rules(family) {
                Ok(RuleDump::Supported(rules)) => rules,
                Ok(RuleDump::Unsupported) => {
                    if family == IpFamily::V6 {
                        self.v6_rules_unsupported = true;
                    }
                    continue;
                }
                Err(_) => {
                    active = true;
                    self.table_initialized = true;
                    self.exit_killswitch_armed = true;
                    match family {
                        IpFamily::V4 => self.rules_v4_installed = true,
                        IpFamily::V6 => self.rules_v6_installed = true,
                    }
                    continue;
                }
            };
            let [s5267, _, s5265, _, _, _] = ordered_rule_specs(family);
            let family_active = if rules.iter().any(|r| r.matches(&s5267)) {
                true
            } else if rules.iter().any(|r| r.matches(&s5265)) {
                match self.backend.list_table_routes(family, KEEL_ROUTE_TABLE_ID) {
                    Ok(routes) => routes.iter().any(|r| {
                        r.dst_len == 1
                            && matches!(
                                dumped_route_action(r),
                                Some(RouteAction::Blackhole | RouteAction::Unicast { .. })
                            )
                    }),
                    Err(_) => true,
                }
            } else {
                false
            };
            if family_active {
                active = true;
                self.table_initialized = true;
                self.exit_killswitch_armed = true;
                match family {
                    IpFamily::V4 => self.rules_v4_installed = true,
                    IpFamily::V6 => self.rules_v6_installed = true,
                }
            }
        }
        active
    }
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn cleanup_family_crash_state<B: NetlinkBackend>(
    backend: &mut B,
    family: IpFamily,
) -> Result<(), HostNetError> {
    let RuleDump::Supported(rules) = backend.list_rules(family)? else {
        return Ok(());
    };
    let [s5267, s5266, s5265, s5260, s5245, s5240] = ordered_rule_specs(family);

    let (n5267, blocked_5267) = safe_deletable_rule_count(&rules, &s5267);
    if blocked_5267 {
        return Err(HostNetError::Route(format!(
            "conflicting selector rule shadows pref {} unreachable during cleanup-net",
            s5267.priority
        )));
    }
    let (n5265, blocked_5265) = safe_deletable_rule_count(&rules, &s5265);
    if blocked_5265 {
        return Err(HostNetError::Route(format!(
            "conflicting selector rule shadows pref {} lookup 5280 during cleanup-net",
            s5265.priority
        )));
    }
    for _ in 0..n5267 {
        backend.rule_del(&s5267)?;
    }

    let (n5266, blocked_5266) = safe_deletable_rule_count(&rules, &s5266);
    if blocked_5266 {
        tracing::warn!(
            priority = s5266.priority,
            ?family,
            "conflicting selector rule shadows pref 5266 during cleanup-net; skipping unsafe delete"
        );
    } else {
        for _ in 0..n5266 {
            backend.rule_del(&s5266)?;
        }
    }

    for _ in 0..n5265 {
        backend.rule_del(&s5265)?;
    }

    for spec in [
        s5260,
        s5245,
        s5240,
        legacy_rule_suppress_main(family),
        legacy_rule_lookup_table(family),
    ] {
        let (n, blocked) = safe_deletable_rule_count(&rules, &spec);
        if blocked {
            tracing::warn!(
                priority = spec.priority,
                ?family,
                "conflicting selector rule shadows keelscale rule during cleanup-net; skipping unsafe delete"
            );
        } else {
            for _ in 0..n {
                backend.rule_del(&spec)?;
            }
        }
    }

    backend.route_flush_table(family, KEEL_ROUTE_TABLE_ID)
}

/// Idempotent crash-recovery cleanup using pure-Rust RTNETLINK (`list_rules`, `rule_del`,
/// `route_flush_table`, `link_del`), never invoking external `ip(8)`.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn cleanup_crash_state<B: NetlinkBackend, P: SysProbe>(
    backend: &mut B,
    probe: &P,
    if_name: &str,
) -> Result<(), HostNetError> {
    if !crate::valid_tun_cleanup_name(if_name) {
        return Err(HostNetError::Route(format!(
            "refusing cleanup-net on unsupported interface name {if_name:?} (must be 1..=15 ASCII [A-Za-z0-9._-] starting with 'keel' or 'tailscale')"
        )));
    }
    cleanup_family_crash_state(backend, IpFamily::V4)?;
    if probe.kernel_ipv6_enabled() {
        cleanup_family_crash_state(backend, IpFamily::V6)?;
    }
    backend.link_del(if_name)
}
