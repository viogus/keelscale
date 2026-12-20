//! Control-plane health warnings (`MapResponse.Health` and `MapResponse.DisplayMessages`).
//!
//! Translates wire `Health` (capver 24) and incremental `DisplayMessages` patches (capver 117:
//! insert/update, `null` delete, and `"*": null` clear-all) into a bounded, deterministic list of
//! user-facing health warnings surfaced through `Status::health`.

use alloc::{borrow::ToOwned, collections::BTreeMap, format, string::String, vec::Vec};

/// Maximum number of active control health warnings (and per-list legacy `Health` entries)
/// retained by [`ControlHealthTracker`].
pub const MAX_CONTROL_HEALTH_WARNINGS: usize = 64;

/// Maximum UTF-8 byte length kept for any single health identifier, text field, or formatted
/// warning line.
pub const MAX_CONTROL_HEALTH_TEXT_BYTES: usize = 2048;

/// Bound `s` to at most [`MAX_CONTROL_HEALTH_TEXT_BYTES`] bytes along a UTF-8 char boundary.
pub fn truncate_health_str(s: &str) -> String {
    if s.len() <= MAX_CONTROL_HEALTH_TEXT_BYTES {
        return s.to_owned();
    }
    let mut end = MAX_CONTROL_HEALTH_TEXT_BYTES;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// Returns `true` for ASCII/Unicode control characters (`Cc`) and Unicode format/Bidi override
/// characters (`Cf` bidi/zero-width marks) that can forge terminal output or break single-line
/// logs.
pub fn is_terminal_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
                | '\u{061c}'
                | '\u{feff}'
        )
}

/// Collapse runs of `\r`/`\n`/`\t` and surrounding whitespace into single spaces while stripping
/// terminal-unsafe control and Bidi override characters so control strings render safely on one
/// CLI status line.
fn collapse_lines(s: &str) -> String {
    let mut collapsed = String::new();
    for segment in s.split(['\r', '\n', '\t']) {
        let sanitized: String = segment
            .chars()
            .filter(|&c| !is_terminal_unsafe_char(c))
            .collect();
        let trimmed = sanitized.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !collapsed.is_empty() {
            collapsed.push(' ');
        }
        collapsed.push_str(trimmed);
    }
    truncate_health_str(&collapsed)
}

fn is_safe_http_url(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || is_terminal_unsafe_char(c))
    {
        return false;
    }
    let rest = if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        &trimmed[8..]
    } else if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        &trimmed[7..]
    } else {
        return false;
    };
    !rest.is_empty()
}

fn severity_rank(severity: &str) -> u8 {
    let s = severity.trim();
    if s.eq_ignore_ascii_case("high") {
        0
    } else if s.eq_ignore_ascii_case("medium") {
        1
    } else if s.eq_ignore_ascii_case("low") {
        2
    } else {
        3
    }
}

/// Call-to-action attached to a [`DisplayMessage`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DisplayMessageAction {
    /// Action URL provided by control.
    pub url: String,
    /// Human-readable button/link label provided by control.
    pub label: String,
}

impl From<&ts_control_serde::DisplayMessageAction<'_>> for DisplayMessageAction {
    fn from(wire: &ts_control_serde::DisplayMessageAction<'_>) -> Self {
        Self {
            url: truncate_health_str(&wire.url),
            label: truncate_health_str(&wire.label),
        }
    }
}

/// Structured health/display message pushed by the control plane (capver 117).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DisplayMessage {
    /// Short summary title.
    pub title: String,
    /// Longer explanatory body prose.
    pub text: String,
    /// Severity string (`"high"`, `"medium"`, `"low"`, or unknown future value).
    pub severity: String,
    /// Whether this condition impacts node connectivity.
    pub impacts_connectivity: bool,
    /// Optional primary call-to-action link.
    pub primary_action: Option<DisplayMessageAction>,
}

impl From<&ts_control_serde::DisplayMessage<'_>> for DisplayMessage {
    fn from(wire: &ts_control_serde::DisplayMessage<'_>) -> Self {
        Self {
            title: truncate_health_str(&wire.title),
            text: truncate_health_str(&wire.text),
            severity: truncate_health_str(&wire.severity),
            impacts_connectivity: wire.impacts_connectivity,
            primary_action: wire.primary_action.as_ref().map(DisplayMessageAction::from),
        }
    }
}

impl DisplayMessage {
    /// Format this structured message (and optional primary action URL) into a single bounded
    /// human-readable health warning line, falling back to `id` if both `title` and `text` are
    /// blank.
    pub fn format_warning(&self, id: &str) -> String {
        let title = collapse_lines(&self.title);
        let text = collapse_lines(&self.text);

        let mut out = match (title.is_empty(), text.is_empty()) {
            (false, false) => {
                if title == text {
                    title
                } else if title.ends_with(['.', '!', '?', ':']) {
                    format!("{title} {text}")
                } else {
                    format!("{title}: {text}")
                }
            }
            (false, true) => title,
            (true, false) => text,
            (true, true) => {
                let fallback = collapse_lines(id);
                if fallback.is_empty() {
                    "Control plane reported an unspecified health warning".to_owned()
                } else {
                    fallback
                }
            }
        };

        if let Some(action) = &self.primary_action {
            let url = collapse_lines(&action.url);
            if is_safe_http_url(&url) && !out.contains(&url) {
                let label = collapse_lines(&action.label);
                if !label.is_empty() {
                    out.push_str(&format!(" ({label}: {url})"));
                } else {
                    out.push_str(&format!(" ({url})"));
                }
            }
        }

        truncate_health_str(&out)
    }
}

/// Stateful accumulator for control-pushed `Health` lists (capver 24) and incremental
/// `DisplayMessages` patches (capver 117) across a map-poll session.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ControlHealthTracker {
    session_handle: Option<String>,
    legacy_health: Vec<String>,
    display_messages: BTreeMap<String, DisplayMessage>,
}

impl ControlHealthTracker {
    /// Apply one control response's `Health` and `DisplayMessages` patch.
    ///
    /// - When `keep_alive` is `true`, no state is modified.
    /// - When `is_new_session` is `true`, any previous session's `legacy_health` and
    ///   `display_messages` are cleared before applying this frame.
    /// - `health == Some(&[])` clears prior legacy warnings, while `health == None` leaves them as-is.
    /// - A non-empty `display_messages` patch honors `("*", None)` first (clear all prior display
    ///   messages), then applies deletions (`None`) and inserts/updates (`Some`). An empty map is a
    ///   no-op.
    pub fn apply(
        &mut self,
        keep_alive: bool,
        is_new_session: bool,
        health: Option<&[String]>,
        display_messages: &BTreeMap<String, Option<DisplayMessage>>,
    ) {
        if keep_alive {
            return;
        }
        if is_new_session {
            self.legacy_health.clear();
            self.display_messages.clear();
        }

        if let Some(entries) = health {
            self.legacy_health.clear();
            for entry in entries {
                if self.legacy_health.len() >= MAX_CONTROL_HEALTH_WARNINGS {
                    break;
                }
                let normalized = collapse_lines(entry);
                if !normalized.is_empty() {
                    self.legacy_health.push(normalized);
                }
            }
        }

        if !display_messages.is_empty() {
            if display_messages.get("*").is_some_and(Option::is_none) {
                self.display_messages.clear();
            } else {
                for (id, entry) in display_messages {
                    if entry.is_none() {
                        self.display_messages.remove(&truncate_health_str(id));
                    }
                }
            }
            for (id, entry) in display_messages {
                if let Some(msg) = entry {
                    let bounded_id = truncate_health_str(id);
                    if self.display_messages.contains_key(&bounded_id)
                        || self.display_messages.len() < MAX_CONTROL_HEALTH_WARNINGS
                    {
                        self.display_messages.insert(bounded_id, msg.clone());
                    }
                }
            }
        }
    }

    /// Apply a decoded [`StateUpdate`](crate::StateUpdate) from the live control stream.
    #[cfg(feature = "async_tokio")]
    pub fn apply_state_update(&mut self, update: &crate::StateUpdate) {
        if update.keep_alive {
            return;
        }
        let valid_handle = update
            .session_handle
            .as_deref()
            .filter(|h| !h.is_empty() && h.len() <= 256 && h.bytes().all(|b| b.is_ascii_graphic()));
        let is_new_session = if update.new_map_session {
            self.session_handle = valid_handle.map(ToOwned::to_owned);
            true
        } else {
            match valid_handle {
                Some(handle) => {
                    let changed = self.session_handle.as_deref() != Some(handle);
                    if changed {
                        self.session_handle = Some(handle.to_owned());
                    }
                    changed
                }
                None => {
                    let full = matches!(update.peer_update, Some(crate::PeerUpdate::Full(_)));
                    if self.session_handle.is_some() && full {
                        self.session_handle = None;
                        true
                    } else {
                        self.session_handle.is_none() && full
                    }
                }
            }
        };
        self.apply(
            false,
            is_new_session,
            update.health.as_deref(),
            &update.display_messages,
        );
    }

    /// Render active control health warnings ordered by `(severity, id)` for `DisplayMessages`,
    /// followed by any non-duplicate legacy `Health` strings.
    pub fn warnings(&self) -> Vec<String> {
        let mut msgs: Vec<(&str, &DisplayMessage)> = self
            .display_messages
            .iter()
            .map(|(id, msg)| (id.as_str(), msg))
            .collect();
        msgs.sort_by(|(id_a, msg_a), (id_b, msg_b)| {
            severity_rank(&msg_a.severity)
                .cmp(&severity_rank(&msg_b.severity))
                .then_with(|| id_a.cmp(id_b))
        });

        let mut out = Vec::new();
        for (id, msg) in msgs {
            let line = msg.format_warning(id);
            if !out.contains(&line) {
                out.push(line);
            }
        }
        for legacy in &self.legacy_health {
            if !out.contains(legacy) {
                out.push(legacy.clone());
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(title: &str, text: &str, severity: &str) -> DisplayMessage {
        DisplayMessage {
            title: title.to_owned(),
            text: text.to_owned(),
            severity: severity.to_owned(),
            impacts_connectivity: false,
            primary_action: None,
        }
    }

    #[test]
    fn display_messages_patch_clear_delete_and_ordering() {
        let mut tracker = ControlHealthTracker::default();

        // Patch 1: insert medium + high + low messages.
        let mut p1 = BTreeMap::new();
        p1.insert(
            "z-low".to_owned(),
            Some(msg("Low note", "Minor detail", "low")),
        );
        p1.insert(
            "m-med".to_owned(),
            Some(DisplayMessage {
                primary_action: Some(DisplayMessageAction {
                    label: "Open portal".to_owned(),
                    url: "https://example.com/fix?a=1".to_owned(),
                }),
                ..msg("Key expiring.", "Reauthenticate soon", "medium")
            }),
        );
        p1.insert(
            "a-high".to_owned(),
            Some(msg(
                "Critical\nline1\r\n  line2  ",
                "Critical\nline1\nline2",
                "HIGH",
            )),
        );
        tracker.apply(false, true, None, &p1);
        assert_eq!(
            tracker.warnings(),
            vec![
                "Critical line1 line2".to_owned(),
                "Key expiring. Reauthenticate soon (Open portal: https://example.com/fix?a=1)"
                    .to_owned(),
                "Low note: Minor detail".to_owned(),
            ]
        );

        // Empty map is a no-op.
        tracker.apply(false, false, None, &BTreeMap::new());
        assert_eq!(tracker.warnings().len(), 3);

        // Patch 2: delete one id, update existing id, omit action label.
        let mut p2 = BTreeMap::new();
        p2.insert("z-low".to_owned(), None);
        p2.insert(
            "a-high".to_owned(),
            Some(DisplayMessage {
                primary_action: Some(DisplayMessageAction {
                    label: String::new(),
                    url: "https://example.com/urgent".to_owned(),
                }),
                ..msg("Updated", "Line1\nLine2", "high")
            }),
        );
        tracker.apply(false, false, None, &p2);
        assert_eq!(
            tracker.warnings(),
            vec![
                "Updated: Line1 Line2 (https://example.com/urgent)".to_owned(),
                "Key expiring. Reauthenticate soon (Open portal: https://example.com/fix?a=1)"
                    .to_owned(),
            ]
        );

        // Patch 3: `"*": None` clears prior messages before inserting new entries in the same patch.
        let mut p3 = BTreeMap::new();
        p3.insert("*".to_owned(), None);
        p3.insert("fresh".to_owned(), Some(msg("", "", "unknown")));
        tracker.apply(false, false, None, &p3);
        assert_eq!(tracker.warnings(), vec!["fresh".to_owned()]);
    }

    #[test]
    fn sparse_message_and_url_dedup_and_truncation() {
        let mut m = msg(
            "",
            "Text with https://example.com/docs already inline",
            "low",
        );
        m.primary_action = Some(DisplayMessageAction {
            label: "Docs".to_owned(),
            url: "https://example.com/docs".to_owned(),
        });
        assert_eq!(
            m.format_warning("id-ignored"),
            "Text with https://example.com/docs already inline"
        );
        assert_eq!(
            DisplayMessage::default().format_warning(" \n "),
            "Control plane reported an unspecified health warning"
        );

        let multi_utf8 = "好".repeat(MAX_CONTROL_HEALTH_TEXT_BYTES);
        let truncated = truncate_health_str(&multi_utf8);
        assert!(truncated.len() <= MAX_CONTROL_HEALTH_TEXT_BYTES);
        assert!(truncated.is_char_boundary(truncated.len()));
    }

    #[test]
    fn legacy_health_none_vs_clear_vs_keepalive_and_capacity_cap() {
        let mut tracker = ControlHealthTracker::default();

        // Populate legacy + cap check for display messages.
        let mut huge = BTreeMap::new();
        for i in 0..(MAX_CONTROL_HEALTH_WARNINGS + 10) {
            huge.insert(format!("id-{i:03}"), Some(msg("W", "T", "low")));
        }
        tracker.apply(
            false,
            false,
            Some(&["  legacy1\ncont  ".to_owned(), String::new()]),
            &huge,
        );
        assert_eq!(tracker.display_messages.len(), MAX_CONTROL_HEALTH_WARNINGS);
        assert_eq!(tracker.legacy_health, vec!["legacy1 cont".to_owned()]);

        // KeepAlive ignores Health=[] and "*": None.
        let mut clear_patch = BTreeMap::new();
        clear_patch.insert("*".to_owned(), None);
        tracker.apply(true, true, Some(&[]), &clear_patch);
        assert_eq!(tracker.display_messages.len(), MAX_CONTROL_HEALTH_WARNINGS);
        assert_eq!(tracker.legacy_health, vec!["legacy1 cont".to_owned()]);

        // None legacy leaves legacy intact; Some(&[]) clears legacy.
        tracker.apply(false, false, None, &BTreeMap::new());
        assert_eq!(tracker.legacy_health, vec!["legacy1 cont".to_owned()]);
        tracker.apply(false, false, Some(&[]), &BTreeMap::new());
        assert!(tracker.legacy_health.is_empty());
    }

    #[cfg(feature = "async_tokio")]
    #[test]
    fn state_update_session_resets_named_and_stateless() {
        let mut tracker = ControlHealthTracker::default();
        let mut patch = BTreeMap::new();
        patch.insert("w1".to_owned(), Some(msg("Title1", "Body1", "high")));

        // Named session s1 sets warning; same handle resumes and keeps it; s2 resets it.
        let mut u1 = crate::StateUpdate {
            session_handle: Some("s1".to_owned()),
            display_messages: patch.clone(),
            ..Default::default()
        };
        tracker.apply_state_update(&u1);
        assert_eq!(tracker.warnings(), vec!["Title1: Body1".to_owned()]);

        u1.display_messages.clear();
        tracker.apply_state_update(&u1);
        assert_eq!(tracker.warnings(), vec!["Title1: Body1".to_owned()]);

        let u2 = crate::StateUpdate {
            session_handle: Some("s2".to_owned()),
            health: Some(vec!["s2-legacy".to_owned()]),
            ..Default::default()
        };
        tracker.apply_state_update(&u2);
        assert_eq!(tracker.warnings(), vec!["s2-legacy".to_owned()]);

        // Stateless (Headscale) server resets on PeerUpdate::Full and keeps across Delta.
        let mut stateless = ControlHealthTracker::default();
        let full_with_warn = crate::StateUpdate {
            peer_update: Some(crate::PeerUpdate::Full(Vec::new())),
            display_messages: patch,
            ..Default::default()
        };
        stateless.apply_state_update(&full_with_warn);
        assert_eq!(stateless.warnings(), vec!["Title1: Body1".to_owned()]);

        let delta = crate::StateUpdate {
            peer_update: Some(crate::PeerUpdate::Delta {
                remove: Vec::new(),
                upsert: Vec::new(),
            }),
            ..Default::default()
        };
        stateless.apply_state_update(&delta);
        assert_eq!(stateless.warnings(), vec!["Title1: Body1".to_owned()]);

        let full_clean = crate::StateUpdate {
            peer_update: Some(crate::PeerUpdate::Full(Vec::new())),
            ..Default::default()
        };
        stateless.apply_state_update(&full_clean);
        assert!(stateless.warnings().is_empty());

        // Named session -> unnamed/stateless session transition resets warnings cleanly.
        let mut mixed = ControlHealthTracker::default();
        let named_warn = crate::StateUpdate {
            session_handle: Some("s1".to_owned()),
            health: Some(vec!["named-warn".to_owned()]),
            ..Default::default()
        };
        mixed.apply_state_update(&named_warn);
        assert_eq!(mixed.warnings(), vec!["named-warn".to_owned()]);
        let new_stateless = crate::StateUpdate {
            new_map_session: true,
            ..Default::default()
        };
        mixed.apply_state_update(&new_stateless);
        assert!(mixed.warnings().is_empty());
    }

    #[test]
    fn sanitizes_terminal_escapes_bidi_and_non_http_action_urls() {
        let mut msg = msg(
            "Title\x1b[31mRed\u{202e}spoof",
            "Body\x07bell\u{2066}iso",
            "high",
        );
        msg.primary_action = Some(DisplayMessageAction {
            label: "Click\x1b[0m".to_owned(),
            url: "javascript:alert(1)".to_owned(),
        });
        assert_eq!(msg.format_warning("id"), "Title[31mRedspoof: Bodybelliso");

        msg.primary_action = Some(DisplayMessageAction {
            label: "Open\u{202e}Fix".to_owned(),
            url: "https://example.com/fix".to_owned(),
        });
        assert_eq!(
            msg.format_warning("id"),
            "Title[31mRedspoof: Bodybelliso (OpenFix: https://example.com/fix)"
        );
    }

    #[test]
    fn m01_utf8_multibyte_warning_truncates_safely() {
        let m = msg(&"中".repeat(1000), &"😀".repeat(1000), "high");
        let w = m.format_warning("id");
        assert!(w.len() <= MAX_CONTROL_HEALTH_TEXT_BYTES);
        assert!(!w.is_empty());
    }
}
