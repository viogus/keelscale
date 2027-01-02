use std::os::unix::fs::MetadataExt as _;

use super::*;

fn temp_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "keel_state_test_{name}_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn atomic_save_enforces_0600_and_roundtrips() {
    let dir = temp_dir("perm_0600");
    let state_dir = dir.join("lib");
    let created = load_or_init_state(&state_dir).unwrap();
    let dir_mode = fs::metadata(&state_dir).unwrap().mode() & 0o777;
    let file_mode = fs::metadata(state_file_path(&state_dir)).unwrap().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(file_mode, 0o600);

    let reloaded = load_or_init_state(&state_dir).unwrap();
    assert_eq!(
        created.keys.machine_key.public_key(),
        reloaded.keys.machine_key.public_key()
    );
    assert_eq!(
        created.keys.node_key.public_key(),
        reloaded.keys.node_key.public_key()
    );

    drop(fs::remove_dir_all(&dir));
}

#[test]
fn migrate_from_go_tailscaled_state_preserves_keys_and_prefs_without_modifying_source() {
    let dir = temp_dir("go_migrate");
    let go_path = dir.join("tailscaled.state");
    let keel_dst = dir.join("keelscale").join("state.json");

    let mk = MachinePrivateKey::random();
    let nk = NodePrivateKey::random();
    let old_nk = NodePrivateKey::random();

    let profile_json = serde_json::json!({
        "ControlURL": "https://hs.example.com",
        "RouteAll": true,
        "CorpDNS": false,
        "NoSNAT": true,
        "ShieldsUp": true,
        "Hostname": "router-home",
        "AdvertiseTags": ["tag:home"],
        "AdvertiseRoutes": ["192.168.10.0/24", "0.0.0.0/0"],
        "ExitNodeIP": "",
        "ExitNodeID": "node-99",
        "ExitNodeAllowLANAccess": true,
        "Config": {
            "PrivateNodeKey": nk.to_string(),
            "OldPrivateNodeKey": old_nk.to_string(),
        }
    });

    let b64 = base64::engine::general_purpose::STANDARD;
    let mut go_map = BTreeMap::new();
    go_map.insert(
        "_machinekey".to_string(),
        b64.encode(mk.to_string().as_bytes()),
    );
    go_map.insert("_current-profile".to_string(), b64.encode(b"abcd"));
    go_map.insert(
        "profile-abcd".to_string(),
        b64.encode(serde_json::to_vec(&profile_json).unwrap()),
    );
    let original_go = serde_json::to_string_pretty(&go_map).unwrap();
    fs::write(&go_path, &original_go).unwrap();

    let summary = migrate_from_tailscaled_state(&go_path, &keel_dst, false).unwrap();
    assert_eq!(summary.profile_key, "profile-abcd");
    assert_eq!(summary.machine_public_key, mk.public_key().to_string());
    assert_eq!(summary.node_public_key, nk.public_key().to_string());
    assert!(!summary.has_old_node_key);
    assert_eq!(summary.control_url, "https://hs.example.com");
    assert_eq!(summary.hostname.as_deref(), Some("router-home"));
    assert_eq!(summary.advertise_tags, vec!["tag:home"]);
    assert_eq!(
        summary.advertise_routes,
        vec!["192.168.10.0/24".parse().unwrap()]
    );
    assert!(summary.advertise_exit_node);
    assert!(summary.accept_routes);
    assert!(!summary.accept_dns);
    assert!(!summary.snat_subnet_routes);
    assert!(summary.shields_up);
    assert!(
        summary.exit_node.is_none(),
        "exit node is omitted when node advertises exit"
    );
    assert!(summary.exit_node_allow_lan_access);

    // Also test empty ExitNodeIP ("") falling back to ExitNodeID when not advertising exit.
    let non_exit_json = serde_json::json!({
        "ControlURL": "https://hs.example.com",
        "ExitNodeIP": "",
        "ExitNodeID": "n123",
        "ExitNodeAllowLANAccess": true,
        "Config": { "PrivateNodeKey": nk.to_string() }
    });
    let non_exit_prefs: GoPrefs = serde_json::from_value(non_exit_json).unwrap();
    fn non_empty(opt: Option<&str>) -> Option<&str> {
        opt.map(str::trim).filter(|s| !s.is_empty())
    }
    assert_eq!(
        non_empty(non_exit_prefs.exit_node_ip.as_deref())
            .or_else(|| non_empty(non_exit_prefs.exit_node_id.as_deref())),
        Some("n123")
    );

    // Source Go state remains completely untouched.
    assert_eq!(fs::read_to_string(&go_path).unwrap(), original_go);

    // Destination permissions are strictly 0600 and overwrite is refused without --force.
    let dst_mode = fs::metadata(&keel_dst).unwrap().mode() & 0o777;
    assert_eq!(dst_mode, 0o600);
    assert!(migrate_from_tailscaled_state(&go_path, &keel_dst, false).is_err());

    let loaded = load_state_file(&keel_dst).unwrap();
    assert_eq!(loaded.keys.machine_key.public_key(), mk.public_key());
    assert_eq!(loaded.keys.node_key.public_key(), nk.public_key());
    assert!(loaded.keys.old_node_key.is_none());
    assert!(loaded.prefs.shields_up);
    assert!(loaded.prefs.has_logged_in);
    assert!(loaded.prefs.want_running);

    let override_dst = dir.join("keelscale").join("state_override.json");
    let summary2 = migrate_from_tailscaled_state_with_hostname(
        &go_path,
        &override_dst,
        false,
        Some("custom-host"),
    )
    .unwrap();
    assert_eq!(summary2.hostname.as_deref(), Some("custom-host"));
    assert_eq!(
        load_state_file(&override_dst)
            .unwrap()
            .prefs
            .hostname
            .as_deref(),
        Some("custom-host")
    );

    let mut empty_ctrl_json = profile_json;
    empty_ctrl_json["ControlURL"] = serde_json::json!("");
    let mut empty_ctrl_map = go_map;
    empty_ctrl_map.insert(
        "profile-abcd".to_string(),
        b64.encode(serde_json::to_vec(&empty_ctrl_json).unwrap()),
    );
    let empty_ctrl_go_path = dir.join("tailscaled_empty_ctrl.state");
    let empty_ctrl_dst = dir.join("keelscale").join("state_empty_ctrl.json");
    fs::write(
        &empty_ctrl_go_path,
        serde_json::to_string_pretty(&empty_ctrl_map).unwrap(),
    )
    .unwrap();
    let empty_ctrl_summary =
        migrate_from_tailscaled_state(&empty_ctrl_go_path, &empty_ctrl_dst, false).unwrap();
    assert_eq!(
        empty_ctrl_summary.control_url,
        "https://controlplane.tailscale.com"
    );
    assert_eq!(empty_ctrl_summary.control_url, DEFAULT_CONTROL_URL);

    drop(fs::remove_dir_all(&dir));
}

#[test]
fn state_save_and_load_refuse_symlinks() {
    let dir = temp_dir("symlink_reject");
    let real_file = dir.join("decoy.json");
    fs::write(&real_file, b"{}").unwrap();
    let sym_state = dir.join("state.json");
    std::os::unix::fs::symlink(&real_file, &sym_state).unwrap();

    assert!(load_state_file(&sym_state).is_err());
    assert!(save_state_atomic(&sym_state, &KeelState::default()).is_err());

    drop(fs::remove_dir_all(&dir));
}

#[test]
fn migrate_preserves_want_running_false_and_rejects_symlink_src() {
    let dir = temp_dir("migrate_want_running");
    let b64 = base64::engine::general_purpose::STANDARD;
    let mk = MachinePrivateKey::random();
    let nk = NodePrivateKey::random();

    let profile_json = serde_json::json!({
        "ControlURL": "https://hs.example.com",
        "WantRunning": false,
        "Config": { "PrivateNodeKey": nk.to_string() }
    });
    let mut go_map = BTreeMap::new();
    go_map.insert("_machinekey".to_string(), b64.encode(mk.to_string()));
    go_map.insert("_current-profile".to_string(), b64.encode("p1"));
    go_map.insert(
        "p1".to_string(),
        b64.encode(serde_json::to_vec(&profile_json).unwrap()),
    );

    let go_path = dir.join("tailscaled.state");
    fs::write(&go_path, serde_json::to_vec(&go_map).unwrap()).unwrap();
    let dst = dir.join("keelscale").join("state.json");
    migrate_from_tailscaled_state(&go_path, &dst, false).unwrap();
    let loaded = load_state_file(&dst).unwrap();
    assert!(!loaded.prefs.want_running);

    let sym_go = dir.join("sym.state");
    std::os::unix::fs::symlink(&go_path, &sym_go).unwrap();
    let sym_dst = dir.join("keelscale").join("state_sym.json");
    let err = migrate_from_tailscaled_state(&sym_go, &sym_dst, false).unwrap_err();
    assert!(err.contains("symlink"), "got: {err}");

    drop(fs::remove_dir_all(&dir));
}

#[test]
fn ensure_private_dir_rejects_shared_system_dirs_and_preserves_unowned_dir_mode() {
    for forbidden in ["/", "/etc", "/etc/", "/var/lib", "/var/lib/.", "/tmp"] {
        let err = ensure_private_dir(Path::new(forbidden)).unwrap_err();
        assert!(
            err.contains("shared system directory") || err.contains("'.' or '..' segment"),
            "{forbidden}: {err}"
        );
    }

    let dir = temp_dir("private_dir_policy");

    let custom_existing = dir.join("custom_parent");
    fs::create_dir_all(&custom_existing).unwrap();
    fs::set_permissions(&custom_existing, fs::Permissions::from_mode(0o755)).unwrap();
    ensure_private_dir(&custom_existing).unwrap();
    assert_eq!(
        fs::metadata(&custom_existing).unwrap().mode() & 0o777,
        0o755,
        "existing custom-named directory mode must not be clobbered"
    );

    let newly_created = dir.join("new_sub");
    ensure_private_dir(&newly_created).unwrap();
    assert_eq!(
        fs::metadata(&newly_created).unwrap().mode() & 0o777,
        0o700,
        "newly created directory must get mode 0700"
    );

    let keel_existing = dir.join("keelscale");
    fs::create_dir_all(&keel_existing).unwrap();
    fs::set_permissions(&keel_existing, fs::Permissions::from_mode(0o755)).unwrap();
    ensure_private_dir(&keel_existing).unwrap();
    assert_eq!(
        fs::metadata(&keel_existing).unwrap().mode() & 0o777,
        0o700,
        "existing directory named keelscale must be tightened to 0700"
    );

    drop(fs::remove_dir_all(&dir));
}

#[test]
fn l06_strip_trailing_slashes_normalizes_paths_preserving_root() {
    assert_eq!(strip_trailing_slashes(Path::new("/")), Path::new("/"));
    assert_eq!(strip_trailing_slashes(Path::new("///")), Path::new("/"));
    assert_eq!(
        strip_trailing_slashes(Path::new("/var/lib/keelscale///")),
        Path::new("/var/lib/keelscale")
    );
}

#[test]
fn m07_validate_no_dot_components_rejects_dot_and_dotdot() {
    assert!(validate_no_dot_components(Path::new("/var/lib/keelscale"), "state").is_ok());
    assert!(validate_no_dot_components(Path::new("/var/lib/keelscale/."), "state").is_err());
    assert!(validate_no_dot_components(Path::new("/var/lib/../etc"), "state").is_err());
    assert!(validate_no_dot_components(Path::new(""), "state").is_err());
}

#[test]
fn m17_check_no_symlink_ancestors_rejects_symlink_component() {
    let dir = temp_dir("state_m17_sym");
    let real = dir.join("real");
    fs::create_dir_all(&real).unwrap();
    let sym = dir.join("sym");
    std::os::unix::fs::symlink(&real, &sym).unwrap();
    let nested = sym.join("keelscale");
    assert!(check_no_symlink_ancestors(&nested).is_err());
    assert!(check_no_symlink_ancestors(&real.join("keelscale")).is_ok());
    let rel_sym = dir.join("rel_sym");
    std::os::unix::fs::symlink("real", &rel_sym).unwrap();
    assert!(check_no_symlink_ancestors(&rel_sym.join("keelscale")).is_err());
    assert!(check_no_symlink_ancestors(Path::new("relative/../keelscale")).is_err());
    if let Ok(t) = fs::read_link("/var/run")
        && (t == Path::new("/run") || t == Path::new("../run"))
    {
        assert!(check_no_symlink_ancestors(Path::new("/var/run/keelscale")).is_ok());
    }
    // `[H-12]`: World-writable non-sticky ancestor must be rejected.
    let writable_anc = dir.join("world_writable");
    fs::create_dir_all(&writable_anc).unwrap();
    fs::set_permissions(&writable_anc, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(check_no_symlink_ancestors(&writable_anc.join("keelscale")).is_err());
    assert!(create_dirs_private_stepwise(&writable_anc.join("keelscale")).is_err());
    drop(fs::remove_dir_all(&dir));
}

#[test]
fn post_b9dc61e_open_verified_dir_fd_policies_and_symlink_ancestors() {
    let dir = temp_dir("state_post_b9dc61e_fd");
    let custom_0755 = dir.join("custom_state");
    fs::create_dir_all(&custom_0755).unwrap();
    fs::set_permissions(&custom_0755, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(open_verified_private_dir_fd(&custom_0755, false, false).is_ok());

    let upg_0775 = dir.join("upg_sock");
    fs::create_dir_all(&upg_0775).unwrap();
    fs::set_permissions(&upg_0775, fs::Permissions::from_mode(0o775)).unwrap();
    let upg_meta = fs::metadata(&upg_0775).unwrap();
    // SAFETY: `geteuid`/`getegid` take no pointers and are always safe to call.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let is_single_user_upg = upg_meta.uid() == euid
        && upg_meta.gid() == egid
        && euid == egid
        && is_single_user_group(euid, egid);
    assert_eq!(
        open_verified_private_dir_fd(&upg_0775, false, true).is_ok(),
        is_single_user_upg,
        "0o775 directory is allowed only for a true single-user UPG (uid == euid == gid == egid)"
    );
    assert!(open_verified_private_dir_fd(&upg_0775, false, false).is_err());

    let world_0777 = dir.join("world_bad");
    fs::create_dir_all(&world_0777).unwrap();
    fs::set_permissions(&world_0777, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(open_verified_private_dir_fd(&world_0777, false, true).is_err());

    let sym = dir.join("sym_anc");
    std::os::unix::fs::symlink(&custom_0755, &sym).unwrap();
    assert!(open_verified_private_dir_fd(&sym, false, true).is_err());
    assert!(open_verified_private_dir_fd(Path::new("relative/dir"), false, false).is_err());
    assert!(
        try_lock_existing_state_dir(Path::new("nonexistent-rel-keel-state-dir"))
            .unwrap()
            .is_none()
    );
    assert!(save_state_atomic(Path::new(""), &KeelState::default()).is_err());
    assert!(save_state_atomic(Path::new("."), &KeelState::default()).is_err());
    assert!(
        absolutize_checked_path(Path::new("rel.json"), "state")
            .unwrap()
            .is_absolute()
    );
    drop(fs::remove_dir_all(&dir));
}

#[test]
fn post_644bda6_pinned_dir_fd_write_atomic_enforces_replace_and_rejects_symlink() {
    let dir = temp_dir("post_644bda6_dirfd");
    let dir_fd = open_verified_private_dir_fd(&dir, false, false).unwrap();
    let name = std::ffi::OsStr::new("state.json");

    write_atomic_in_dir_fd(&dir_fd, name, b"one\n", 0o600, false).unwrap();
    let target = dir.join("state.json");
    assert_eq!(fs::read(&target).unwrap(), b"one\n");
    assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o600);

    let err = write_atomic_in_dir_fd(&dir_fd, name, b"two\n", 0o600, false).unwrap_err();
    assert!(err.contains("already exists"), "got: {err}");
    assert_eq!(fs::read(&target).unwrap(), b"one\n");

    write_atomic_in_dir_fd(&dir_fd, name, b"two\n", 0o600, true).unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"two\n");

    let real = dir.join("real.json");
    fs::write(&real, b"real\n").unwrap();
    std::os::unix::fs::symlink(&real, dir.join("link.json")).unwrap();
    let err = write_atomic_in_dir_fd(
        &dir_fd,
        std::ffi::OsStr::new("link.json"),
        b"attacker\n",
        0o600,
        true,
    )
    .unwrap_err();
    assert!(err.contains("symlinked output file"), "got: {err}");
    assert_eq!(fs::read(&real).unwrap(), b"real\n");

    drop(dir_fd);
    drop(fs::remove_dir_all(&dir));
}

#[test]
fn post_644bda6_migrate_rejects_hardlinked_or_writable_source_and_no_force_overwrite() {
    let dir = temp_dir("post_644bda6_migrate");
    let b64 = base64::engine::general_purpose::STANDARD;
    let mk = MachinePrivateKey::random();
    let nk = NodePrivateKey::random();
    let profile_json = serde_json::json!({
        "ControlURL": "https://hs.example.com",
        "Config": { "PrivateNodeKey": nk.to_string() }
    });
    let mut go_map = BTreeMap::new();
    go_map.insert("_machinekey".to_string(), b64.encode(mk.to_string()));
    go_map.insert("_current-profile".to_string(), b64.encode(b"p1"));
    go_map.insert(
        "p1".to_string(),
        b64.encode(serde_json::to_vec(&profile_json).unwrap()),
    );
    let go_path = dir.join("tailscaled.state");
    fs::write(&go_path, serde_json::to_vec(&go_map).unwrap()).unwrap();
    fs::set_permissions(&go_path, fs::Permissions::from_mode(0o600)).unwrap();

    let hard = dir.join("hardlinked.state");
    fs::hard_link(&go_path, &hard).unwrap();
    let dst = dir.join("keelscale").join("state.json");
    let err = migrate_from_tailscaled_state(&hard, &dst, false).unwrap_err();
    assert!(err.contains("hardlinks"), "got: {err}");
    drop(fs::remove_file(&hard));

    fs::set_permissions(&go_path, fs::Permissions::from_mode(0o666)).unwrap();
    let err = migrate_from_tailscaled_state(&go_path, &dst, false).unwrap_err();
    assert!(err.contains("group- or world-writable"), "got: {err}");
    fs::set_permissions(&go_path, fs::Permissions::from_mode(0o600)).unwrap();

    migrate_from_tailscaled_state(&go_path, &dst, false).unwrap();
    let before = fs::read(&dst).unwrap();
    let err = save_state_atomic_with_replace(&dst, &KeelState::default(), false).unwrap_err();
    assert!(err.contains("already exists"), "got: {err}");
    assert_eq!(fs::read(&dst).unwrap(), before);
    let err = migrate_from_tailscaled_state(&go_path, &dst, false).unwrap_err();
    assert!(err.contains("already exists"), "got: {err}");
    assert_eq!(fs::read(&dst).unwrap(), before);

    #[cfg(unix)]
    {
        let forbidden_dst = dir.join("keelscale_forbidden").join("state.json");
        let err = migrate_from_tailscaled_state(
            Path::new("/private/var/lib/tailscaled.state"),
            &forbidden_dst,
            false,
        )
        .unwrap_err();
        assert!(err.contains("shared system directory"), "got: {err}");
    }

    drop(fs::remove_dir_all(&dir));
}

#[test]
fn post_644bda6_load_state_file_rejects_group_writable_and_hardlinked() {
    let dir = temp_dir("post_644bda6_load_state");
    let state_dir = dir.join("lib");
    load_or_init_state(&state_dir).unwrap();
    let f = state_file_path(&state_dir);

    fs::set_permissions(&f, fs::Permissions::from_mode(0o660)).unwrap();
    let err = load_state_file(&f).unwrap_err();
    assert!(err.contains("group/world"), "got: {err}");
    fs::set_permissions(&f, fs::Permissions::from_mode(0o664)).unwrap();
    let err = load_state_file(&f).unwrap_err();
    assert!(
        err.contains("group/world write") || err.contains("setuid"),
        "got: {err}"
    );
    fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_state_file(&f).is_ok());
    assert_eq!(
        fs::metadata(&f).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_state_file(&f).is_ok());

    let hard = dir.join("hard.json");
    fs::hard_link(&f, &hard).unwrap();
    let err = load_state_file(&f).unwrap_err();
    assert!(err.contains("hardlinks"), "got: {err}");
    let err = load_state_file(&hard).unwrap_err();
    assert!(err.contains("hardlinks"), "got: {err}");
    drop(fs::remove_file(&hard));

    drop(fs::remove_dir_all(&dir));
}

#[test]
fn post_644bda6_open_verified_dir_rejects_forbidden_shared_dirs_even_without_create() {
    // `create_if_missing == false` must still fail-closed on forbidden shared dirs so an
    // attacker-supplied existing `/etc`-class directory can never be opened for keys/state.
    assert!(open_verified_private_dir_fd(Path::new("/etc"), false, false).is_err());
    assert!(open_verified_private_dir_fd(Path::new("/var/lib/keelscale"), false, false).is_err());
    assert!(open_verified_private_dir_fd(Path::new("/tmp/keelscale-test"), false, false).is_err());
    assert!(open_verified_private_dir_fd(Path::new("/etc"), true, true).is_err());
}

#[test]
fn persisted_prefs_normalizes_sub_minimum_port_hop_interval_to_off() {
    // The runtime only arms periodic hopping for `>= 30 s`; a hand-edited `1..=29` would otherwise
    // surface in `StatusPayload` as an active interval the runtime ignores.
    for secs in [1u64, 15, 29] {
        let prefs: PersistedPrefs =
            serde_json::from_str(&format!(r#"{{"port_hop_interval_secs":{secs}}}"#)).unwrap();
        assert_eq!(
            prefs.port_hop_interval_secs, 0,
            "port_hop_interval_secs={secs}"
        );
    }
    for secs in [0u64, 30, 300] {
        let prefs: PersistedPrefs =
            serde_json::from_str(&format!(r#"{{"port_hop_interval_secs":{secs}}}"#)).unwrap();
        assert_eq!(prefs.port_hop_interval_secs, secs);
    }
}

#[test]
fn persisted_prefs_clamps_port_hop_interval_above_max() {
    assert_eq!(MAX_PORT_HOP_INTERVAL_SECS, 31_536_000);
    let prefs: PersistedPrefs =
        serde_json::from_str(r#"{"port_hop_interval_secs":99999999}"#).unwrap();
    assert_eq!(prefs.port_hop_interval_secs, MAX_PORT_HOP_INTERVAL_SECS);
}

#[test]
fn persisted_prefs_route_policy_backward_compatible_roundtrip() {
    let legacy: PersistedPrefs = serde_json::from_str("{}").unwrap();
    assert_eq!(legacy.route_policy, None);
    let raw = serde_json::to_string(&legacy).unwrap();
    assert!(
        !raw.contains("route_policy"),
        "None route_policy must be omitted from serialized state JSON"
    );

    let mut with_policy = legacy;
    with_policy.route_policy = Some("/etc/keelscale/route.jsonc".to_string());
    let encoded = serde_json::to_string(&with_policy).unwrap();
    let decoded: PersistedPrefs = serde_json::from_str(&encoded).unwrap();
    assert_eq!(
        decoded.route_policy.as_deref(),
        Some("/etc/keelscale/route.jsonc")
    );
}

#[test]
fn persisted_prefs_udp_fec_defaults_auto_and_roundtrips() {
    let legacy: PersistedPrefs = serde_json::from_str("{}").unwrap();
    assert_eq!(legacy.udp_fec, None);
    let raw = serde_json::to_string(&legacy).unwrap();
    assert!(
        !raw.contains("udp_fec"),
        "default auto udp_fec must be omitted from serialized state JSON: {raw}"
    );

    // Explicit "auto" or unknown/corrupted disk values normalize cleanly to None (default auto).
    for raw_mode in ["auto", "AUTO", "bogus", ""] {
        let prefs: PersistedPrefs =
            serde_json::from_str(&format!(r#"{{"udp_fec":"{raw_mode}"}}"#)).unwrap();
        assert_eq!(prefs.udp_fec, None, "udp_fec={raw_mode}");
    }

    // Explicit non-default modes ("off", "on") normalize to lowercase canonical strings and roundtrip cleanly.
    for (raw_mode, expected) in [("off", "off"), ("OFF", "off"), ("on", "on"), ("On", "on")] {
        let prefs: PersistedPrefs =
            serde_json::from_str(&format!(r#"{{"udp_fec":"{raw_mode}"}}"#)).unwrap();
        assert_eq!(prefs.udp_fec.as_deref(), Some(expected));
        let encoded = serde_json::to_string(&prefs).unwrap();
        let decoded: PersistedPrefs = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.udp_fec.as_deref(), Some(expected));
    }
}

#[test]
fn load_state_file_rejects_future_schema_version() {
    let dir = temp_dir("future_schema_version");
    let state_dir = dir.join("keelscale");
    ensure_private_dir(&state_dir).unwrap();
    let path = state_file_path(&state_dir);

    let future = KeelState {
        version: STATE_VERSION + 1,
        ..KeelState::default()
    };
    save_state_atomic(&path, &future).unwrap();

    let err = load_state_file(&path).expect_err("future schema version must be rejected");
    assert!(
        err.contains("schema version"),
        "expected schema version diagnostic, got: {err}"
    );
    assert!(
        err.contains(&(STATE_VERSION + 1).to_string()),
        "expected future version in error, got: {err}"
    );

    drop(fs::remove_dir_all(&dir));
}
