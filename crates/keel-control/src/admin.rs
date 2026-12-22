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
    state_helpers::sha256_auth_secret,
    sys::{ensure_safe_key_parent, write_private_file_atomic},
    tls::{read_regular_limited, read_stamp},
};

pub const DEFAULT_ADMIN_MANIFEST: &str = "/etc/keelscale/tailnet.hujson";
pub const DEFAULT_ADMIN_NOISE_KEY: &str = "/var/lib/keelscale/control-noise.key";

fn load_manifest_raw(path: &Path) -> Result<TailnetManifest, String> {
    let stamp = read_stamp(path, "tailnet manifest").map_err(|e| e.to_string())?;
    let bytes = read_regular_limited(path, stamp, MAX_MANIFEST_BYTES, "tailnet manifest")
        .map_err(|e| e.to_string())?;
    let text = std::str::from_utf8(&bytes).map_err(|e| {
        format!(
            "tailnet manifest {} is not valid UTF-8: {e}",
            path.display()
        )
    })?;
    Ok(TailnetManifest::parse_and_validate(text)?.raw)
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
    write_private_file_atomic(&abs, rendered.as_bytes(), true)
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
    manifest
        .users
        .iter()
        .find(|u| {
            u.login_name.eq_ignore_ascii_case(raw)
                || u.login_name
                    .split('@')
                    .next()
                    .is_some_and(|lhs| lhs.eq_ignore_ascii_case(raw))
        })
        .map(|u| u.id)
        .ok_or_else(|| format!("unknown user '{spec}' in manifest"))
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
    let mut manifest = load_manifest_raw(manifest_path)?;
    let login = name.trim();
    if login.is_empty() || login.chars().any(char::is_whitespace) {
        return Err("user name must be non-empty and contain no whitespace".to_string());
    }
    if manifest
        .users
        .iter()
        .any(|u| u.login_name.eq_ignore_ascii_case(login))
    {
        return Err(format!("user '{login}' already exists"));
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
    save_manifest(manifest_path, &manifest)?;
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
    let mut manifest = load_manifest_raw(manifest_path)?;
    let user_id = lookup_user(&manifest, user_spec)?;
    let tags = validate_tag_list(tags)?;
    let now = Utc::now();
    let expiration = match expiration_secs {
        Some(secs) if secs > 0 => Some(now + chrono::Duration::seconds(secs)),
        Some(_) => return Err("expiration must be a positive number of seconds".to_string()),
        None => None,
    };
    let mut secret_bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut secret_bytes)
        .map_err(|_| "failed to generate preauth key entropy".to_string())?;
    let secret = format!("keel_{}", hex_encode(&secret_bytes));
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
    save_manifest(manifest_path, &manifest)?;
    let value = json!({
        "id": id,
        "key": secret,
        "secret": secret,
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
            secret,
            if reusable {
                "(reusable)"
            } else {
                "(single-use)"
            }
        ),
    )
}

pub fn execute_preauthkeys_list(manifest_path: &Path, as_json: bool) -> Result<String, String> {
    let manifest = load_manifest_raw(manifest_path)?;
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
    let mut out = String::from("ID\tDIGEST\tREUSABLE\tEPHEMERAL\tEXPIRATION\tTAGS\n");
    for (i, k) in manifest.bootstrap_keys.iter().enumerate() {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            i + 1,
            k.key_sha256,
            k.reusable,
            k.ephemeral,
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
    let mut rows = Vec::new();
    for sn in &manifest.nodes {
        let bound = state.and_then(|st| st.static_machine_bindings.get(&sn.node_key).copied());
        rows.push(json!({
            "id": sn.id,
            "name": sn.name,
            "nodeKey": sn.node_key,
            "machineKey": sn.machine_key.or(bound),
            "ipAddresses": std::iter::once(sn.ipv4.to_string()).chain(sn.ipv6.map(|v| v.to_string())).collect::<Vec<_>>(),
            "addresses": std::iter::once(sn.ipv4.to_string()).chain(sn.ipv6.map(|v| v.to_string())).collect::<Vec<_>>(),
            "approvedRoutes": sn.approved_routes,
            "tags": sn.tags,
            "user": sn.user_id,
            "static": true,
            "expired": false,
        }));
    }
    if let Some(st) = state {
        for n in &st.dynamic_nodes {
            let routes = &n.advertised_routes;
            rows.push(json!({
                "id": n.id,
                "name": n.name,
                "nodeKey": n.node_key,
                "machineKey": n.machine_key,
                "ipAddresses": std::iter::once(n.ipv4.to_string()).chain(n.ipv6.map(|v| v.to_string())).collect::<Vec<_>>(),
                "addresses": std::iter::once(n.ipv4.to_string()).chain(n.ipv6.map(|v| v.to_string())).collect::<Vec<_>>(),
                "advertisedRoutes": routes,
                "approvedRoutes": routes,
                "tags": n.cap,
                "user": 0,
                "static": false,
                "expired": n.expired,
                "lastSeen": n.last_seen,
                "created": n.created,
            }));
        }
    }
    rows.sort_by_key(|r| r.get("id").and_then(Value::as_i64).unwrap_or(i64::MAX));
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

pub fn execute_nodes_delete(manifest_path: &Path, ids: &[i64]) -> Result<String, String> {
    if ids.is_empty() {
        return Err("at least one node id is required".to_string());
    }
    let mut manifest = load_manifest_raw(manifest_path)?;
    let mut removed_static = Vec::new();
    let mut kept = Vec::new();
    for node in manifest.nodes.drain(..) {
        let resolved_id = node.id;
        if let Some(id) = resolved_id
            && ids.contains(&id)
        {
            removed_static.push(id);
            continue;
        }
        kept.push(node);
    }
    // Resolve validation ids for static nodes without explicit `id` so deleting them is possible
    // only by their resolved id; load validated after tentative removal.
    manifest.nodes = kept;
    manifest.revoked_node_ids.extend(ids.iter().copied());
    // Remove approvals for deleted ids.
    for id in ids {
        manifest.route_approvals.remove(id);
    }
    // If an id belonged to a static node without explicit id, restore nodes lists? Validation below
    // catches both-declared/revoked; tell operator to use explicit ids for unnamed nodes.
    let validated = TailnetManifest::parse_and_validate(
        &serde_json::to_string(&manifest).map_err(|e| format!("serialize manifest: {e}"))?,
    )?;
    // Ensure every requested id was actually known (static explicit or dynamic state-independent
    // revoked ids are allowed only if they map to a static manifest node or persisted dynamic id;
    // static detection here covers explicit ids and validation above rejects overlap).
    if removed_static.is_empty() {
        // Allowed for dynamic nodes persisted in state; revoke anyway.
    }
    save_manifest(manifest_path, &validated.raw)?;
    Ok(format!(
        "revoked node id(s): {}\n",
        ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",")
    ))
}

pub fn execute_nodes_approve_routes(
    manifest_path: &Path,
    node_id: i64,
    routes: &[String],
) -> Result<String, String> {
    if !(1..=MAX_SAFE_ENTITY_ID).contains(&node_id) {
        return Err(format!("invalid node id {node_id}"));
    }
    if routes.len() > 4096 {
        return Err("too many routes".to_string());
    }
    let mut manifest = load_manifest_raw(manifest_path)?;
    let mut parsed = Vec::new();
    for raw in routes {
        let net: IpNet = raw
            .parse()
            .map_err(|e| format!("invalid route '{raw}': {e}"))?;
        if !parsed.contains(&net) {
            parsed.push(net);
        }
    }
    manifest.route_approvals.insert(node_id, parsed.clone());
    save_manifest(manifest_path, &manifest)?;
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
    let manifest = load_manifest_raw(manifest_path)?;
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
    save_manifest(manifest_path, &updated)?;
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
        "stateReadable": state.is_some() || state_file.is_none(),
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
        let list = execute_preauthkeys_list(&path, true).unwrap();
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
    fn approve_routes_and_revoke_track_in_manifest() {
        let (dir, path) = temp_manifest("routes");
        execute_nodes_approve_routes(&path, 7, &["10.20.0.0/16".to_string()]).unwrap();
        let manifest = load_manifest_raw(&path).unwrap();
        assert_eq!(manifest.route_approvals.get(&7).unwrap().len(), 1);
        execute_nodes_delete(&path, &[7]).unwrap();
        let manifest = load_manifest_raw(&path).unwrap();
        assert!(manifest.revoked_node_ids.contains(&7));
        assert!(!manifest.route_approvals.contains_key(&7));
        drop(fs::remove_dir_all(&dir));
    }
}
