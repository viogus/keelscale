//! Headscale-compatible declarative admin commands (`users`, `preauthkeys`, `nodes`, `policy`,
//! `status`, `health`) that edit `tailnet.hujson` safely and remain hot-reload friendly.

use std::{fs, path::Path};

use chrono::Utc;
use ipnet::IpNet;
use ring::rand::{SecureRandom as _, SystemRandom};
use serde_json::{Value, json};

use crate::{
    MAX_MANIFEST_BYTES,
    manifest::{
        MAX_SAFE_ENTITY_ID, ManifestBootstrapKey, ManifestUser, TailnetManifest, ValidatedManifest,
        strip_hujson, validate_tag,
    },
    persist::{
        PersistedControlState, default_state_path_for_noise_key, format_sha256_hex,
        load_persisted_state,
    },
    policy::{PolicyNode, compute_approved_routes, user_logins_for},
    state_helpers::sha256_auth_secret,
    sys::{ensure_safe_key_parent, write_private_file_atomic},
    tls::{FileStamp, read_regular_limited, read_stamp},
};

#[cfg(target_os = "freebsd")]
pub const DEFAULT_ADMIN_MANIFEST: &str = "/usr/local/etc/keelscale/tailnet.hujson";
#[cfg(not(target_os = "freebsd"))]
pub const DEFAULT_ADMIN_MANIFEST: &str = "/etc/keelscale/tailnet.hujson";
#[cfg(target_os = "freebsd")]
pub const DEFAULT_ADMIN_NOISE_KEY: &str = "/var/db/keelscale/control-noise.key";
#[cfg(not(target_os = "freebsd"))]
pub const DEFAULT_ADMIN_NOISE_KEY: &str = "/var/lib/keelscale/control-noise.key";

struct ManifestLock {
    _file: fs::File,
}

impl Drop for ManifestLock {
    fn drop(&mut self) {
        if self._file.unlock().is_err() {
            // Closing the descriptor also releases the lock.
        }
    }
}

fn lock_manifest(path: &Path) -> Result<ManifestLock, String> {
    let abs = ensure_safe_key_parent(path, true)?;
    let mut name = abs
        .file_name()
        .ok_or_else(|| format!("manifest path has no file name: {}", abs.display()))?
        .to_os_string();
    name.push(".lock");
    let lock_path = abs.with_file_name(name);
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(&lock_path)
        .map_err(|e| format!("open manifest lock {}: {e}", lock_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod manifest lock {}: {e}", lock_path.display()))?;
    }
    file.lock()
        .map_err(|e| format!("lock manifest {}: {e}", lock_path.display()))?;
    Ok(ManifestLock { _file: file })
}

fn parse_manifest_with_users(text: &str) -> Result<TailnetManifest, String> {
    let mut validated = TailnetManifest::parse_and_validate(text)?;
    validated.raw.users = std::mem::take(&mut validated.users);
    Ok(validated.raw)
}

fn load_manifest_raw_stamped(path: &Path) -> Result<(TailnetManifest, FileStamp), String> {
    let stamp = read_stamp(path, "tailnet manifest").map_err(|e| e.to_string())?;
    let bytes = read_regular_limited(path, stamp, MAX_MANIFEST_BYTES, "tailnet manifest")
        .map_err(|e| e.to_string())?;
    let text = std::str::from_utf8(&bytes).map_err(|e| {
        format!(
            "tailnet manifest {} is not valid UTF-8: {e}",
            path.display()
        )
    })?;
    Ok((parse_manifest_with_users(text)?, stamp))
}

fn load_manifest_raw(path: &Path) -> Result<TailnetManifest, String> {
    load_manifest_raw_stamped(path).map(|(manifest, _)| manifest)
}

fn load_manifest_validated_stamped(path: &Path) -> Result<(ValidatedManifest, FileStamp), String> {
    let stamp = read_stamp(path, "tailnet manifest").map_err(|e| e.to_string())?;
    let bytes = read_regular_limited(path, stamp, MAX_MANIFEST_BYTES, "tailnet manifest")
        .map_err(|e| e.to_string())?;
    let text = std::str::from_utf8(&bytes).map_err(|e| {
        format!(
            "tailnet manifest {} is not valid UTF-8: {e}",
            path.display()
        )
    })?;
    let mut validated = TailnetManifest::parse_and_validate(text)?;
    validated.raw.users = std::mem::take(&mut validated.users);
    Ok((validated, stamp))
}

fn save_manifest(path: &Path, manifest: &TailnetManifest) -> Result<(), String> {
    let rendered = serde_json::to_string_pretty(manifest)
        .map_err(|e| format!("serialize tailnet manifest: {e}"))?
        + "\n";
    TailnetManifest::parse_and_validate(&rendered)
        .map_err(|e| format!("refusing to write invalid manifest: {e}"))?;
    let abs = ensure_safe_key_parent(path, true)?;
    if let Ok(meta) = fs::symlink_metadata(&abs)
        && meta.file_type().is_symlink()
    {
        return Err(format!("refusing symbolic link manifest {}", abs.display()));
    }
    if abs.exists() {
        let old = fs::read(&abs)
            .map_err(|e| format!("read existing manifest {} for backup: {e}", abs.display()))?;
        if old != rendered.as_bytes() {
            let mut name = abs
                .file_name()
                .ok_or_else(|| format!("manifest path has no file name: {}", abs.display()))?
                .to_os_string();
            name.push(".bak");
            let backup = abs.with_file_name(name);
            if let Ok(meta) = fs::symlink_metadata(&backup)
                && meta.file_type().is_symlink()
            {
                return Err(format!(
                    "refusing symbolic link manifest backup {}",
                    backup.display()
                ));
            }
            write_private_file_atomic(&backup, &old, true)?;
        }
    }
    write_private_file_atomic(&abs, rendered.as_bytes(), true)
}

fn save_manifest_checked(
    path: &Path,
    manifest: &TailnetManifest,
    stamp: FileStamp,
) -> Result<(), String> {
    let current = read_stamp(path, "tailnet manifest").map_err(|e| e.to_string())?;
    if current != stamp {
        return Err(format!(
            "tailnet manifest {} changed concurrently; retry the command",
            path.display()
        ));
    }
    save_manifest(path, manifest)
}

fn lookup_user(manifest: &TailnetManifest, spec: &str) -> Result<i64, String> {
    let raw = spec.trim();
    if raw.is_empty() {
        return Err("user must be non-empty".to_string());
    }
    if let Ok(id) = raw.parse::<i64>()
        && manifest.users.iter().any(|u| u.id == id)
    {
        return Ok(id);
    }
    let exact: Vec<&ManifestUser> = manifest
        .users
        .iter()
        .filter(|u| u.login_name.eq_ignore_ascii_case(raw))
        .collect();
    if exact.len() == 1 {
        return Ok(exact[0].id);
    }
    let lhs: Vec<&ManifestUser> = manifest
        .users
        .iter()
        .filter(|u| {
            u.login_name
                .split('@')
                .next()
                .is_some_and(|part| part.eq_ignore_ascii_case(raw))
        })
        .collect();
    match lhs.as_slice() {
        [u] => Ok(u.id),
        [] => Err(format!("unknown user '{spec}' in manifest")),
        _ => Err(format!("ambiguous user '{spec}' in manifest")),
    }
}

fn next_user_id(manifest: &TailnetManifest) -> Result<i64, String> {
    let mut id = manifest
        .users
        .iter()
        .map(|u| u.id)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    if id <= 0 {
        id = 1;
    }
    while manifest.users.iter().any(|u| u.id == id) {
        id = id
            .checked_add(1)
            .filter(|&v| v <= MAX_SAFE_ENTITY_ID)
            .ok_or_else(|| "exhausted user id space".to_string())?;
    }
    if id > MAX_SAFE_ENTITY_ID {
        return Err("exhausted user id space".to_string());
    }
    Ok(id)
}

fn json_out(value: &Value, as_json: bool, human: String) -> Result<String, String> {
    if as_json {
        serde_json::to_string_pretty(value).map_err(|e| format!("serialize output: {e}"))
    } else {
        Ok(human)
    }
}

pub fn execute_users_list(manifest_path: &Path, as_json: bool) -> Result<String, String> {
    let manifest = load_manifest_raw(manifest_path)?;
    let rows: Vec<Value> = manifest
        .users
        .iter()
        .map(|u| json!({"id": u.id, "name": u.login_name, "displayName": u.display_name}))
        .collect();
    if as_json {
        let value = json!({"users": rows});
        return json_out(&value, true, String::new());
    }
    let mut out = String::from("ID\tNAME\tDISPLAY\n");
    for u in &manifest.users {
        out.push_str(&format!(
            "{}\t{}\t{}\n",
            u.id,
            u.login_name,
            u.display_name.as_deref().unwrap_or("")
        ));
    }
    Ok(out)
}

pub fn execute_users_create(
    manifest_path: &Path,
    name: &str,
    display_name: Option<&str>,
    id: Option<i64>,
    as_json: bool,
) -> Result<String, String> {
    let _lock = lock_manifest(manifest_path)?;
    let (mut manifest, stamp) = load_manifest_raw_stamped(manifest_path)?;
    let login = name.trim();
    if login.is_empty() || login.chars().any(char::is_whitespace) {
        return Err("user name must be non-empty and contain no whitespace".to_string());
    }
    let login_lc = login.to_ascii_lowercase();
    let new_lhs = login_lc.split('@').next().unwrap_or(&login_lc);
    for u in &manifest.users {
        let existing_lc = u.login_name.trim().to_ascii_lowercase();
        let existing_lhs = existing_lc.split('@').next().unwrap_or(&existing_lc);
        if existing_lc == login_lc
            || existing_lhs == login_lc
            || existing_lhs == new_lhs
            || existing_lc == new_lhs
        {
            return Err(format!(
                "user '{login}' conflicts with existing user '{}' (duplicate or ambiguous local part)",
                u.login_name
            ));
        }
    }
    let assigned_id = match id {
        Some(id) => {
            if !(1..=MAX_SAFE_ENTITY_ID).contains(&id) || manifest.users.iter().any(|u| u.id == id)
            {
                return Err(format!("user id {id} is invalid or already exists"));
            }
            id
        }
        None => next_user_id(&manifest)?,
    };
    let user = ManifestUser {
        id: assigned_id,
        login_name: login.to_string(),
        display_name: display_name.map(str::to_string),
    };
    manifest.users.push(user.clone());
    save_manifest_checked(manifest_path, &manifest, stamp)?;
    let value = json!({"id": user.id, "name": user.login_name, "displayName": user.display_name});
    json_out(
        &value,
        as_json,
        format!("created user {} ({})\n", user.id, user.login_name),
    )
}

fn validate_tag_list(tags: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for raw in tags {
        let tag = raw.trim();
        validate_tag(tag)?;
        if !out.iter().any(|t| t == tag) {
            out.push(tag.to_string());
        }
    }
    Ok(out)
}

pub fn execute_preauthkeys_create(
    manifest_path: &Path,
    user_spec: &str,
    reusable: bool,
    ephemeral: bool,
    tags: &[String],
    expiration_secs: Option<i64>,
    as_json: bool,
) -> Result<String, String> {
    let _lock = lock_manifest(manifest_path)?;
    let (mut manifest, stamp) = load_manifest_raw_stamped(manifest_path)?;
    let user_id = lookup_user(&manifest, user_spec)?;
    let tags = validate_tag_list(tags)?;
    let now = Utc::now();
    let expiration = match expiration_secs {
        Some(secs) if secs > 0 => {
            let delta = chrono::Duration::try_seconds(secs)
                .ok_or_else(|| "expiration is out of range".to_string())?;
            Some(
                now.checked_add_signed(delta)
                    .ok_or_else(|| "expiration is out of range".to_string())?,
            )
        }
        Some(_) => return Err("expiration must be a positive number of seconds".to_string()),
        None => None,
    };
    let mut secret_bytes = zeroize::Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(secret_bytes.as_mut())
        .map_err(|_| "failed to generate preauth key entropy".to_string())?;
    let secret_hex = zeroize::Zeroizing::new(hex_encode(secret_bytes.as_ref()));
    let secret = zeroize::Zeroizing::new(format!("keel_{}", secret_hex.as_str()));
    let digest = sha256_auth_secret(&secret);
    let id = manifest.bootstrap_keys.len() as i64 + 1;
    let bk = ManifestBootstrapKey {
        name: Some(format!("cli-{id}")),
        key_sha256: format_sha256_hex(&digest),
        tags: tags.clone(),
        auto_approve_routes: Vec::new(),
        ephemeral,
        reusable,
        expiration,
        created_at: Some(now),
        user: Some(user_id.to_string()),
        allowed_node_keys: Vec::new(),
    };
    manifest.bootstrap_keys.push(bk);
    save_manifest_checked(manifest_path, &manifest, stamp)?;
    let value = json!({
        "id": id,
        "key": secret.as_str(),
        "secret": secret.as_str(),
        "user": user_id,
        "reusable": reusable,
        "ephemeral": ephemeral,
        "used": false,
        "expiration": expiration,
        "createdAt": now,
        "aclTags": tags,
        "tags": tags,
    });
    json_out(
        &value,
        as_json,
        format!(
            "{} {}\n",
            secret.as_str(),
            if reusable {
                "(reusable)"
            } else {
                "(single-use)"
            }
        ),
    )
}

pub fn execute_preauthkeys_list(
    manifest_path: &Path,
    state_file: Option<&Path>,
    noise_key: &Path,
    as_json: bool,
) -> Result<String, String> {
    let manifest = load_manifest_raw(manifest_path)?;
    let state = load_optional_state(state_file, noise_key)?;
    let consumed = state.as_ref().map(|s| &s.consumed_bootstrap_digests);
    let is_used = |k: &ManifestBootstrapKey| {
        if k.reusable {
            return false;
        }
        let hex = k
            .key_sha256
            .strip_prefix("sha256:")
            .unwrap_or(&k.key_sha256);
        consumed.is_some_and(|set| {
            set.iter().any(|d| {
                d.strip_prefix("sha256:")
                    .unwrap_or(d)
                    .eq_ignore_ascii_case(hex)
            })
        })
    };
    let rows: Vec<Value> = manifest
        .bootstrap_keys
        .iter()
        .enumerate()
        .map(|(i, k)| {
            json!({
                "id": i as i64 + 1,
                "name": k.name,
                "key_sha256": k.key_sha256,
                "user": k.user,
                "reusable": k.reusable,
                "ephemeral": k.ephemeral,
                "used": is_used(k),
                "tags": k.tags,
                "aclTags": k.tags,
                "expiration": k.expiration,
                "createdAt": k.created_at,
            })
        })
        .collect();
    if as_json {
        return json_out(&json!({"preauthKeys": rows}), true, String::new());
    }
    let mut out = String::from("ID\tDIGEST\tREUSABLE\tEPHEMERAL\tUSED\tEXPIRATION\tTAGS\n");
    for (i, k) in manifest.bootstrap_keys.iter().enumerate() {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            i + 1,
            k.key_sha256,
            k.reusable,
            k.ephemeral,
            is_used(k),
            k.expiration
                .map(|e| e.to_rfc3339())
                .unwrap_or_else(|| "never".to_string()),
            k.tags.join(",")
        ));
    }
    Ok(out)
}

fn load_optional_state(
    state_file: Option<&Path>,
    noise_key: &Path,
) -> Result<Option<PersistedControlState>, String> {
    let path = match state_file {
        Some(p) => p.to_path_buf(),
        None => default_state_path_for_noise_key(noise_key),
    };
    load_persisted_state(&path)
}

fn state_node_rows(
    manifest: &ValidatedManifest,
    state: Option<&PersistedControlState>,
) -> Vec<Value> {
    use std::{
        collections::{BTreeMap, BTreeSet, HashMap, HashSet},
        sync::Arc,
    };
    use crate::{
        state::{DEFAULT_NODE_CAP, MAX_DYNAMIC_NODES},
        state_helpers::NodeRecord,
        state_restore::restore_persisted_dynamic_nodes,
        wire::WireHostInfo,
    };

    let now = Utc::now();
    let mut manifest_arc = Arc::new(manifest.clone());
    let mut nodes: BTreeMap<i64, NodeRecord> = BTreeMap::new();
    let mut key_to_id = HashMap::new();
    let mut used_v4 = HashSet::new();
    let mut used_v6 = HashSet::new();
    let mut used_names = HashSet::new();

    for sn in &manifest_arc.nodes {
        if manifest_arc.raw.revoked_node_ids.contains(&sn.id) {
            continue;
        }
        let restored_bound_mk = sn.machine_key.or_else(|| {
            state
                .and_then(|ps| ps.static_machine_bindings.get(&sn.node_key).copied())
                .filter(|mk| ts_keys::is_contributory_x25519_public(&mk.to_bytes()))
        });
        let rec = NodeRecord {
            id: sn.id,
            is_static: true,
            allow_tofu: sn.allow_tofu,
            ephemeral: false,
            bootstrap_key_digest: None,
            name: sn.name.clone(),
            user_id: sn.user_id,
            node_key: sn.node_key,
            pinned_machine_key: sn.machine_key,
            bound_machine_key: restored_bound_mk,
            disco_key: None,
            ipv4: sn.ipv4,
            ipv6: sn.ipv6,
            tags: sn.tags.clone(),
            static_approved_routes: sn.approved_routes.clone(),
            advertised_routes: Vec::new(),
            has_reported_hostinfo: false,
            hostinfo: WireHostInfo::default(),
            endpoints: Vec::new(),
            home_derp: None,
            cap: DEFAULT_NODE_CAP,
            created: now,
            last_seen: None,
            active_stream_ids: BTreeSet::new(),
            persist_in_flight: false,
            expired: false,
            node_rev: 1,
            node_cache_gen: 1,
            derived_cache: Default::default(),
        };
        used_v4.insert(rec.ipv4);
        if let Some(v6) = rec.ipv6 {
            used_v6.insert(v6);
        }
        used_names.insert(rec.name.clone());
        key_to_id.insert(rec.node_key, rec.id);
        nodes.insert(rec.id, rec);
    }

    if let Some(ps) = state {
        restore_persisted_dynamic_nodes(
            ps,
            &manifest_arc,
            &mut nodes,
            &mut key_to_id,
            &mut used_v4,
            &mut used_v6,
            &mut used_names,
            MAX_DYNAMIC_NODES,
            DEFAULT_NODE_CAP,
        );
        let mut updated = (*manifest_arc).clone();
        if updated.raw.remap_route_approvals_by_owner(&key_to_id) {
            manifest_arc = Arc::new(updated);
        }
    }

    let mut rows = Vec::with_capacity(nodes.len());
    for rec in nodes.values() {
        let ips: Vec<String> = std::iter::once(rec.ipv4.to_string())
            .chain(rec.ipv6.map(|v| v.to_string()))
            .collect();
        if rec.is_static {
            let mut approved_routes = rec.static_approved_routes.clone();
            for r in manifest_arc.raw.route_approvals_for_owner(&rec.node_key) {
                if !approved_routes.contains(&r) {
                    approved_routes.push(r);
                }
            }
            rows.push(json!({
                "id": rec.id,
                "name": rec.name,
                "nodeKey": rec.node_key,
                "machineKey": rec.bound_machine_key,
                "ipAddresses": ips,
                "addresses": ips,
                "approvedRoutes": approved_routes,
                "tags": rec.tags,
                "user": rec.user_id,
                "static": true,
                "expired": false,
            }));
        } else {
            let mut static_approved = rec.static_approved_routes.clone();
            for r in manifest_arc.raw.route_approvals_for_owner(&rec.node_key) {
                if !static_approved.contains(&r) {
                    static_approved.push(r);
                }
            }
            let pn = PolicyNode {
                id: rec.id,
                is_static: false,
                name: rec.name.clone(),
                user_id: rec.user_id,
                user_logins: user_logins_for(&manifest_arc, rec.user_id),
                ipv4: rec.ipv4,
                ipv6: rec.ipv6,
                tags: rec.tags.clone(),
                approved_routes: static_approved.clone(),
            };
            let approved_routes: Vec<IpNet> = compute_approved_routes(
                &manifest_arc,
                &pn,
                &static_approved,
                &rec.advertised_routes,
            )
            .into_iter()
            .filter(|r| rec.advertised_routes.contains(r))
            .collect();
            rows.push(json!({
                "id": rec.id,
                "name": rec.name,
                "nodeKey": rec.node_key,
                "machineKey": rec.bound_machine_key,
                "ipAddresses": ips,
                "addresses": ips,
                "advertisedRoutes": rec.advertised_routes,
                "approvedRoutes": approved_routes,
                "tags": rec.tags,
                "user": rec.user_id,
                "static": false,
                "expired": rec.expired,
                "lastSeen": rec.last_seen,
                "created": rec.created,
            }));
        }
    }
    rows
}

pub fn execute_nodes_list(
    manifest_path: &Path,
    state_file: Option<&Path>,
    noise_key: &Path,
    as_json: bool,
) -> Result<String, String> {
    let (manifest, _stamp) = crate::load_manifest_file(manifest_path)?;
    let state = load_optional_state(state_file, noise_key)?;
    let rows = state_node_rows(&manifest, state.as_ref());
    if as_json {
        return json_out(&Value::Array(rows), true, String::new());
    }
    let mut out = String::from("ID\tNAME\tIP\tROUTES\tEXPIRED\tSTATIC\n");
    for r in &rows {
        let ips = r["ipAddresses"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        let routes = r["approvedRoutes"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|v| v.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            r["id"], r["name"], ips, routes, r["expired"], r["static"]
        ));
    }
    Ok(out)
}

pub fn execute_nodes_delete(
    manifest_path: &Path,
    ids: &[i64],
    state_file: Option<&Path>,
    noise_key: &Path,
) -> Result<String, String> {
    if ids.is_empty() {
        return Err("at least one node id is required".to_string());
    }
    if ids.iter().any(|id| !(1..=MAX_SAFE_ENTITY_ID).contains(id)) {
        return Err("node id out of range".to_string());
    }
    let _lock = lock_manifest(manifest_path)?;
    let (validated, stamp) = load_manifest_validated_stamped(manifest_path)?;
    let state = load_optional_state(state_file, noise_key)?;
    let mut manifest = validated.raw.clone();
    let static_ids: std::collections::HashMap<i64, ts_keys::NodePublicKey> =
        validated.nodes.iter().map(|n| (n.id, n.node_key)).collect();
    let resolved_id_by_key: std::collections::HashMap<ts_keys::NodePublicKey, i64> =
        validated.nodes.iter().map(|n| (n.node_key, n.id)).collect();
    let dynamic_nodes: std::collections::HashMap<i64, ts_keys::NodePublicKey> = state
        .as_ref()
        .map(|st| {
            st.dynamic_nodes
                .iter()
                .map(|n| (n.id, n.node_key))
                .collect()
        })
        .unwrap_or_default();
    let mut removed_keys = std::collections::HashSet::new();
    for &id in ids {
        if manifest.revoked_node_ids.contains(&id) {
            continue;
        }
        if let Some(node_key) = static_ids.get(&id) {
            removed_keys.insert(*node_key);
        } else if let Some(node_key) = dynamic_nodes.get(&id) {
            removed_keys.insert(*node_key);
        } else {
            return Err(format!("unknown node id {id}"));
        }
    }
    manifest
        .nodes
        .retain(|node| !removed_keys.contains(&node.node_key));
    // Materialize explicit IDs for remaining implicit static nodes before revocation so removing
    // one implicit node cannot renumber its siblings onto a revoked ID.
    for node in &mut manifest.nodes {
        if node.id.is_none() {
            node.id = resolved_id_by_key.get(&node.node_key).copied();
        }
    }
    manifest.revoked_node_ids.extend(ids.iter().copied());
    manifest
        .route_approval_owners
        .retain(|_, owner| !removed_keys.contains(owner));
    for id in ids {
        manifest.route_approvals.remove(id);
        manifest.route_approval_owners.remove(id);
    }
    let rendered = serde_json::to_string_pretty(&manifest)
        .map_err(|e| format!("serialize manifest: {e}"))?
        + "\n";
    TailnetManifest::parse_and_validate(&rendered)
        .map_err(|e| format!("refusing to write invalid manifest: {e}"))?;
    save_manifest_checked(manifest_path, &manifest, stamp)?;
    Ok(format!(
        "revoked node id(s): {}\n",
        ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",")
    ))
}

pub fn execute_nodes_approve_routes(
    manifest_path: &Path,
    node_id: i64,
    routes: &[String],
    state_file: Option<&Path>,
    noise_key: &Path,
) -> Result<String, String> {
    if !(1..=MAX_SAFE_ENTITY_ID).contains(&node_id) {
        return Err(format!("invalid node id {node_id}"));
    }
    if routes.is_empty() {
        return Err("at least one route is required".to_string());
    }
    if routes.len() > 4096 {
        return Err("too many routes".to_string());
    }
    let _lock = lock_manifest(manifest_path)?;
    let (validated, stamp) = load_manifest_validated_stamped(manifest_path)?;
    let state = load_optional_state(state_file, noise_key)?;
    if validated.raw.revoked_node_ids.contains(&node_id) {
        return Err(format!("node id {node_id} is revoked"));
    }
    let static_exists = validated.nodes.iter().any(|n| n.id == node_id);
    let dynamic_exists = state
        .as_ref()
        .is_some_and(|st| st.dynamic_nodes.iter().any(|n| n.id == node_id));
    if !static_exists && !dynamic_exists {
        return Err(format!("unknown node id {node_id}"));
    }
    let node_key = validated
        .nodes
        .iter()
        .find(|n| n.id == node_id)
        .map(|n| n.node_key)
        .or_else(|| {
            state
                .as_ref()
                .and_then(|st| st.dynamic_nodes.iter().find(|n| n.id == node_id))
                .map(|n| n.node_key)
        })
        .ok_or_else(|| format!("unknown node id {node_id}"))?;
    let mut parsed = validated
        .raw
        .route_approvals
        .get(&node_id)
        .cloned()
        .unwrap_or_default();
    for raw in routes {
        let net: IpNet = raw
            .parse()
            .map_err(|e| format!("invalid route '{raw}': {e}"))?;
        if net.prefix_len() == 0 {
            return Err(format!(
                "invalid route '{raw}': exit-node (/0) approval is not permitted"
            ));
        }
        if !parsed.contains(&net) {
            parsed.push(net);
        }
    }
    if parsed.len() > 4096 {
        return Err("too many routes".to_string());
    }
    let mut manifest = validated.raw;
    manifest.route_approvals.insert(node_id, parsed.clone());
    manifest.route_approval_owners.insert(node_id, node_key);
    save_manifest_checked(manifest_path, &manifest, stamp)?;
    Ok(format!(
        "approved routes for node {node_id}: {}\n",
        parsed
            .iter()
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
            .join(",")
    ))
}

fn parse_policy_json(text: &str) -> Result<serde_json::Map<String, Value>, String> {
    let clean = strip_hujson(text)?;
    let value: Value =
        serde_json::from_str(&clean).map_err(|e| format!("parse policy HuJSON/JSON: {e}"))?;
    value
        .as_object()
        .cloned()
        .ok_or_else(|| "policy document must be a JSON object".to_string())
}

pub fn execute_policy_set(manifest_path: &Path, policy_path: &Path) -> Result<String, String> {
    let raw_policy = fs::read_to_string(policy_path)
        .map_err(|e| format!("read policy {}: {e}", policy_path.display()))?;
    let policy = parse_policy_json(&raw_policy)?;
    let _lock = lock_manifest(manifest_path)?;
    let (manifest, stamp) = load_manifest_raw_stamped(manifest_path)?;
    let mut manifest_value =
        serde_json::to_value(&manifest).map_err(|e| format!("serialize manifest to value: {e}"))?;
    let obj = manifest_value
        .as_object_mut()
        .ok_or_else(|| "manifest is not a JSON object".to_string())?;
    for key in [
        "groups",
        "Groups",
        "tagOwners",
        "TagOwners",
        "tag_owners",
        "autoApprovers",
        "AutoApprovers",
        "auto_approvers",
        "acls",
        "ACLs",
        "grants",
        "Grants",
        "tests",
        "Tests",
        "hosts",
        "Hosts",
    ] {
        obj.remove(key);
    }
    for (key, value) in policy {
        let canonical = match key.as_str() {
            "groups" | "Groups" => "groups",
            "tagOwners" | "TagOwners" | "tag_owners" => "tag_owners",
            "autoApprovers" | "AutoApprovers" | "auto_approvers" => "auto_approvers",
            "acls" | "ACLs" => "acls",
            "grants" | "Grants" => "grants",
            "tests" | "Tests" => "tests",
            "hosts" | "Hosts" => "hosts",
            other => {
                return Err(format!(
                    "unsupported policy field '{other}' (refusing to silently drop policy constraint)"
                ));
            }
        };
        obj.insert(canonical.to_string(), value);
    }
    let updated: TailnetManifest = serde_json::from_value(manifest_value)
        .map_err(|e| format!("apply policy to manifest: {e}"))?;
    if let Some(bad_key) = updated.unsupported_fields.keys().next() {
        return Err(format!("unsupported policy field '{bad_key}'"));
    }
    for (idx, rule) in updated.acls.iter().enumerate() {
        if let Some(bad_key) = rule.unsupported_fields.keys().next() {
            return Err(format!(
                "ACL rule #{}: unsupported field '{bad_key}' (refusing to silently strip policy constraint)",
                idx + 1
            ));
        }
    }
    for (idx, grant) in updated.grants.iter().enumerate() {
        if let Some(bad_key) = grant.unsupported_fields.keys().next() {
            return Err(format!(
                "grant #{}: unsupported field '{bad_key}' (refusing to silently strip policy constraint)",
                idx + 1
            ));
        }
    }
    save_manifest_checked(manifest_path, &updated, stamp)?;
    Ok(format!("policy updated from {}\n", policy_path.display()))
}

pub fn execute_status(
    manifest_path: &Path,
    state_file: Option<&Path>,
    noise_key: &Path,
    as_json: bool,
) -> Result<String, String> {
    let (manifest, _stamp) = crate::load_manifest_file(manifest_path)?;
    let state = load_optional_state(state_file, noise_key)?;
    let static_count = manifest.nodes.len();
    let (dyn_count, expired_dynamic) = state
        .as_ref()
        .map(|st| {
            (
                st.dynamic_nodes.len(),
                st.dynamic_nodes.iter().filter(|n| n.expired).count(),
            )
        })
        .unwrap_or((0, 0));
    let value = json!({
        "domain": manifest.raw.domain,
        "manifest": manifest_path,
        "users": manifest.users.len(),
        "staticNodes": static_count,
        "dynamicNodes": dyn_count,
        "expiredDynamicNodes": expired_dynamic,
        "bootstrapKeys": manifest.bootstrap_keys.len(),
        "revokedNodeIds": manifest.raw.revoked_node_ids.len(),
        "healthy": true,
    });
    json_out(
        &value,
        as_json,
        format!(
            "domain: {}\nstatic nodes: {}\ndynamic nodes: {} (expired: {})\nusers: {}\nbootstrap keys: {}\n",
            manifest.raw.domain,
            static_count,
            dyn_count,
            expired_dynamic,
            manifest.users.len(),
            manifest.bootstrap_keys.len()
        ),
    )
}

pub fn execute_health(
    manifest_path: &Path,
    state_file: Option<&Path>,
    noise_key: &Path,
) -> Result<String, String> {
    let (manifest, _stamp) = crate::load_manifest_file(manifest_path)?;
    let state = load_optional_state(state_file, noise_key)?;
    let value = json!({
        "status": "ok",
        "domain": manifest.raw.domain,
        "manifestValid": true,
        "stateReadable": state.is_some(),
        "dynamicNodes": state.as_ref().map(|s| s.dynamic_nodes.len()).unwrap_or(0),
    });
    Ok(serde_json::to_string_pretty(&value).map_err(|e| format!("serialize health: {e}"))? + "\n")
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_manifest(tag: &str) -> (PathBuf, PathBuf) {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-tmp");
        let dir = base.join(format!(
            "admin_{tag}_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let path = dir.join("tailnet.hujson");
        let manifest = TailnetManifest::parse_and_validate(
            r#"{"domain":"test.internal","users":[{"id":1,"login_name":"alice@test.internal"}],"nodes":[],"bootstrap_keys":[]}"#,
        )
        .unwrap()
        .raw;
        save_manifest(&path, &manifest).unwrap();
        (dir, path)
    }

    #[test]
    fn users_create_and_list_json() {
        let (dir, path) = temp_manifest("users");
        let out =
            execute_users_create(&path, "bob@test.internal", Some("Bob"), None, true).unwrap();
        let value: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(value["id"], 2);
        let list = execute_users_list(&path, true).unwrap();
        let value: Value = serde_json::from_str(&list).unwrap();
        assert_eq!(value["users"].as_array().unwrap().len(), 2);
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn preauthkey_create_writes_hashed_single_use_key() {
        let (dir, path) = temp_manifest("preauth");
        let out = execute_preauthkeys_create(
            &path,
            "alice@test.internal",
            false,
            true,
            &["tag:router".to_string()],
            Some(3600),
            true,
        )
        .unwrap();
        let value: Value = serde_json::from_str(&out).unwrap();
        let secret = value["key"].as_str().unwrap();
        assert!(secret.starts_with("keel_"));
        assert_eq!(value["reusable"], false);
        assert_eq!(value["ephemeral"], true);
        let manifest = load_manifest_raw(&path).unwrap();
        assert_eq!(manifest.bootstrap_keys.len(), 1);
        let bk = &manifest.bootstrap_keys[0];
        assert!(!bk.reusable);
        assert!(bk.ephemeral);
        assert!(bk.expiration.is_some());
        assert_eq!(bk.tags, vec!["tag:router".to_string()]);
        assert_eq!(
            bk.key_sha256,
            format_sha256_hex(&sha256_auth_secret(secret))
        );
        assert!(!out.contains(&format!("sha256:{}", bk.key_sha256)));
        let list =
            execute_preauthkeys_list(&path, None, &dir.join("missing-noise.key"), true).unwrap();
        let value: Value = serde_json::from_str(&list).unwrap();
        assert_eq!(value["preauthKeys"].as_array().unwrap().len(), 1);
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn policy_set_replaces_policy_and_rejects_unknown_fields() {
        let (dir, path) = temp_manifest("policy");
        let policy = dir.join("policy.hujson");
        fs::write(
            &policy,
            r#"{
                // HuJSON comment
                "groups": {"group:ops": ["alice@test.internal"]},
                "tagOwners": {"tag:router": ["group:ops"]},
                "acls": [{"action": "accept", "src": ["group:ops"], "dst": ["*:*"]}],
            }"#,
        )
        .unwrap();
        execute_policy_set(&path, &policy).unwrap();
        let manifest = load_manifest_raw(&path).unwrap();
        assert!(manifest.groups.contains_key("group:ops"));
        assert!(manifest.tag_owners.contains_key("tag:router"));
        assert_eq!(manifest.acls.len(), 1);
        fs::write(&policy, r#"{"ssh": []}"#).unwrap();
        assert!(execute_policy_set(&path, &policy).is_err());
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn preauthkeys_list_reports_durable_used_status() {
        let (dir, path) = temp_manifest("preauth_used");
        let out = execute_preauthkeys_create(
            &path,
            "alice@test.internal",
            false,
            false,
            &[],
            Some(3600),
            true,
        )
        .unwrap();
        let value: Value = serde_json::from_str(&out).unwrap();
        let _secret = value["key"].as_str().unwrap();
        let manifest = load_manifest_raw(&path).unwrap();
        let digest = manifest.bootstrap_keys[0].key_sha256.clone();
        let mut state = crate::persist::PersistedControlState::default();
        state.consumed_bootstrap_digests.insert(digest);
        let state_path = dir.join("control-state.json");
        crate::persist::save_persisted_state(&state_path, &state).unwrap();
        let list = execute_preauthkeys_list(
            &path,
            Some(&state_path),
            &dir.join("missing-noise.key"),
            true,
        )
        .unwrap();
        let value: Value = serde_json::from_str(&list).unwrap();
        let entry = &value["preauthKeys"][0];
        assert_eq!(entry["used"], true);

        let out = execute_preauthkeys_create(
            &path,
            "alice@test.internal",
            true,
            false,
            &[],
            Some(3600),
            true,
        )
        .unwrap();
        let value: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(value["used"], false);
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn policy_set_rejects_restricting_constraints() {
        let (dir, path) = temp_manifest("policy_reject");
        let before = fs::read(&path).unwrap();
        let policy = dir.join("policy.hujson");
        fs::write(
            &policy,
            r#"{"grants":[{"src":["group:ops"],"dst":["tag:router"],"via":["tag:gw"]}]}"#,
        )
        .unwrap();
        let err = execute_policy_set(&path, &policy).unwrap_err();
        assert!(err.contains("via"), "unexpected error: {err}");
        assert_eq!(fs::read(&path).unwrap(), before);
        fs::write(
            &policy,
            r#"{"acls":[{"action":"accept","src":["*"],"dst":["*:*"],"srcPosture":["posture:dev"]}]}"#,
        )
        .unwrap();
        let err = execute_policy_set(&path, &policy).unwrap_err();
        assert!(err.contains("srcPosture"), "unexpected error: {err}");
        assert_eq!(fs::read(&path).unwrap(), before);
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn users_create_keeps_implicit_admin_id_1() {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-tmp");
        let dir = base.join(format!(
            "admin_no_users_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let path = dir.join("tailnet.hujson");
        let manifest = TailnetManifest::parse_and_validate(
            r#"{"domain":"test.internal","nodes":[],"bootstrap_keys":[]}"#,
        )
        .unwrap()
        .raw;
        save_manifest(&path, &manifest).unwrap();
        let out = execute_users_create(&path, "bob@test.internal", None, None, true).unwrap();
        let value: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(value["id"], 2);
        let list = execute_users_list(&path, true).unwrap();
        let value: Value = serde_json::from_str(&list).unwrap();
        let users = value["users"].as_array().unwrap();
        assert!(users.iter().any(|u| u["id"] == 1));
        assert!(users.iter().any(|u| u["id"] == 2));
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn preauthkey_expiration_overflow_is_rejected() {
        let (dir, path) = temp_manifest("preauth_exp");
        let err = execute_preauthkeys_create(
            &path,
            "alice@test.internal",
            false,
            false,
            &[],
            Some(i64::MAX),
            true,
        )
        .unwrap_err();
        assert!(err.contains("out of range"), "unexpected error: {err}");
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn approve_routes_and_revoke_track_in_manifest() {
        let (dir, path) = temp_manifest("routes");
        let noise_key = dir.join("control-noise.key");
        let mut manifest = load_manifest_raw(&path).unwrap();
        manifest.nodes.push(crate::manifest::ManifestNode {
            id: Some(7),
            name: "node7".to_string(),
            node_key: ts_keys::NodePublicKey::from([0x11u8; 32]),
            machine_key: None,
            allow_tofu: None,
            ipv4: "100.64.0.7".parse().unwrap(),
            ipv6: None,
            tags: Vec::new(),
            approved_routes: Vec::new(),
            user: None,
        });
        save_manifest(&path, &manifest).unwrap();
        execute_nodes_approve_routes(&path, 7, &["10.20.0.0/16".to_string()], None, &noise_key)
            .unwrap();
        let manifest = load_manifest_raw(&path).unwrap();
        assert_eq!(manifest.route_approvals.get(&7).unwrap().len(), 1);
        execute_nodes_delete(&path, &[7], None, &noise_key).unwrap();
        let manifest = load_manifest_raw(&path).unwrap();
        assert!(manifest.revoked_node_ids.contains(&7));
        assert!(!manifest.route_approvals.contains_key(&7));
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn approve_routes_rejects_exit_routes_unknown_ids_and_merges() {
        let (dir, path) = temp_manifest("routes_validate");
        let noise_key = dir.join("control-noise.key");
        let mut manifest = load_manifest_raw(&path).unwrap();
        manifest.nodes.push(crate::manifest::ManifestNode {
            id: Some(7),
            name: "node7".to_string(),
            node_key: ts_keys::NodePublicKey::from([0x11u8; 32]),
            machine_key: None,
            allow_tofu: None,
            ipv4: "100.64.0.7".parse().unwrap(),
            ipv6: None,
            tags: Vec::new(),
            approved_routes: Vec::new(),
            user: None,
        });
        save_manifest(&path, &manifest).unwrap();

        let err =
            execute_nodes_approve_routes(&path, 7, &["0.0.0.0/0".to_string()], None, &noise_key)
                .unwrap_err();
        assert!(err.contains("exit-node"), "unexpected error: {err}");
        let err = execute_nodes_approve_routes(&path, 7, &["::/0".to_string()], None, &noise_key)
            .unwrap_err();
        assert!(err.contains("exit-node"), "unexpected error: {err}");
        let err = execute_nodes_approve_routes(
            &path,
            99,
            &["10.20.0.0/16".to_string()],
            None,
            &noise_key,
        )
        .unwrap_err();
        assert!(err.contains("unknown node id"), "unexpected error: {err}");

        execute_nodes_approve_routes(&path, 7, &["10.20.0.0/16".to_string()], None, &noise_key)
            .unwrap();
        execute_nodes_approve_routes(&path, 7, &["10.30.0.0/16".to_string()], None, &noise_key)
            .unwrap();
        let manifest = load_manifest_raw(&path).unwrap();
        let routes = manifest.route_approvals.get(&7).unwrap();
        assert_eq!(routes.len(), 2);
        assert!(routes.contains(&"10.20.0.0/16".parse().unwrap()));
        assert!(routes.contains(&"10.30.0.0/16".parse().unwrap()));

        let err = execute_nodes_delete(&path, &[99], None, &noise_key).unwrap_err();
        assert!(err.contains("unknown node id"), "unexpected error: {err}");
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn delete_implicit_static_node_does_not_renumber_it() {
        let (dir, path) = temp_manifest("delete_implicit");
        let noise_key = dir.join("control-noise.key");
        let mut manifest = load_manifest_raw(&path).unwrap();
        manifest.nodes.push(crate::manifest::ManifestNode {
            id: None,
            name: "unnamed".to_string(),
            node_key: ts_keys::NodePublicKey::from([0x12u8; 32]),
            machine_key: None,
            allow_tofu: None,
            ipv4: "100.64.0.8".parse().unwrap(),
            ipv6: None,
            tags: Vec::new(),
            approved_routes: Vec::new(),
            user: None,
        });
        save_manifest(&path, &manifest).unwrap();
        let validated =
            TailnetManifest::parse_and_validate(&fs::read_to_string(&path).unwrap()).unwrap();
        let implicit_id = validated.nodes[0].id;
        assert_eq!(implicit_id, 1);
        execute_nodes_delete(&path, &[implicit_id], None, &noise_key).unwrap();
        let after =
            TailnetManifest::parse_and_validate(&fs::read_to_string(&path).unwrap()).unwrap();
        assert!(after.nodes.is_empty());
        assert!(after.raw.revoked_node_ids.contains(&implicit_id));
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn nodes_list_excludes_dynamic_nodes_revoked_by_bootstrap_key_or_pool_removal() {
        use crate::persist::{PersistedControlState, PersistedDynamicNode, save_persisted_state};

        let (dir, path) = temp_manifest("nodes_list_revoked_bk");
        let noise_key = dir.join("control-noise.key");
        let state_path = dir.join("control-state.json");

        execute_preauthkeys_create(&path, "alice@test.internal", true, false, &[], None, true)
            .unwrap();
        execute_preauthkeys_create(&path, "alice@test.internal", true, true, &[], None, true)
            .unwrap();
        let manifest = load_manifest_raw(&path).unwrap();
        let active_digest = manifest.bootstrap_keys[0].key_sha256.clone();
        let ephem_digest = manifest.bootstrap_keys[1].key_sha256.clone();
        let revoked_digest =
            "sha256:2222222222222222222222222222222222222222222222222222222222222222".to_string();

        let valid_nk = ts_keys::NodePrivateKey::random().public_key();
        let valid_mk = ts_keys::MachinePrivateKey::random().public_key();
        let revoked_nk = ts_keys::NodePrivateKey::random().public_key();
        let revoked_mk = ts_keys::MachinePrivateKey::random().public_key();
        let ephem_nk = ts_keys::NodePrivateKey::random().public_key();
        let ephem_mk = ts_keys::MachinePrivateKey::random().public_key();

        let ps = PersistedControlState {
            version: 1,
            static_machine_bindings: std::collections::BTreeMap::new(),
            consumed_bootstrap_digests: std::collections::BTreeSet::new(),
            dynamic_nodes: vec![
                PersistedDynamicNode {
                    id: 100,
                    name: "valid-dyn".to_string(),
                    node_key: valid_nk,
                    machine_key: valid_mk,
                    ipv4: "100.64.0.10".parse().unwrap(),
                    ipv6: None,
                    bootstrap_key_sha256: active_digest,
                    advertised_routes: Vec::new(),
                    home_derp: None,
                    disco_key: None,
                    cap: 130,
                    created: chrono::Utc::now(),
                    last_seen: None,
                    expired: false,
                },
                PersistedDynamicNode {
                    id: 101,
                    name: "revoked-bk-dyn".to_string(),
                    node_key: revoked_nk,
                    machine_key: revoked_mk,
                    ipv4: "100.64.0.11".parse().unwrap(),
                    ipv6: None,
                    bootstrap_key_sha256: revoked_digest,
                    advertised_routes: Vec::new(),
                    home_derp: None,
                    disco_key: None,
                    cap: 130,
                    created: chrono::Utc::now(),
                    last_seen: None,
                    expired: false,
                },
                PersistedDynamicNode {
                    id: 102,
                    name: "ephem-bk-dyn".to_string(),
                    node_key: ephem_nk,
                    machine_key: ephem_mk,
                    ipv4: "100.64.0.12".parse().unwrap(),
                    ipv6: None,
                    bootstrap_key_sha256: ephem_digest,
                    advertised_routes: Vec::new(),
                    home_derp: None,
                    disco_key: None,
                    cap: 130,
                    created: chrono::Utc::now(),
                    last_seen: None,
                    expired: false,
                },
            ],
        };
        save_persisted_state(&state_path, &ps).unwrap();

        let out = execute_nodes_list(&path, Some(&state_path), &noise_key, true).unwrap();
        let rows: Vec<serde_json::Value> = serde_json::from_str(&out).unwrap();
        let keys: Vec<&str> = rows
            .iter()
            .filter_map(|r| r.get("nodeKey").and_then(serde_json::Value::as_str))
            .collect();
        assert_eq!(keys, vec![valid_nk.to_string()]);
        drop(fs::remove_dir_all(&dir));
    }
}
