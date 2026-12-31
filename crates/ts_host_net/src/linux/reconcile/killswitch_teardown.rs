#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use super::super::*;
use super::super::{
    PolicyRuleDelta, TeardownRuleOutcome, dumped_route_action, dumped_route_to_v4_entry,
    dumped_route_to_v6_entry, ordered_rule_specs,
};
use crate::{HostRoutes, valid_if_name};

impl<B: NetlinkBackend, P: SysProbe> LinuxHostNetCore<B, P> {
    pub(crate) fn teardown_routes(&mut self) {
        let del_oif = self.if_index;
        let v4_active = self.rules_v4_installed
            || self.exit_killswitch_armed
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
                || self.exit_killswitch_armed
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

    pub(super) fn compute_desired_throws_v4(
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

    pub(super) fn compute_desired_throws_v6(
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
