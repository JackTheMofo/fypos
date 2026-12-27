//! Native Windows Toast Notifications using WinRT (`windows::UI::Notifications`).
//!
//! Sends lightweight alerts for:
//! - Process frozen / decoy touched
//! - Action taken (quarantined / deleted / resumed)
//! - New suspicious startup entry detected

/// Application User Model ID used when dispatching Windows Toast notifications.
const TOAST_APP_ID: &str = "FYPOS";
const DECOY_RESTORED_TOAST_BODY: &str =
    "Restored a decoy you or a program deleted. To remove it for good, disarm it in FYPOS.";

#[derive(Debug, Clone)]
pub struct Notifier {
    enabled: bool,
}

impl Notifier {
    pub fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    /// Notify that a suspicious process touched a decoy and was frozen.
    pub fn notify_process_frozen(&self, exe_name: &str, decoy_touched: &str) {
        self.send_toast(
            "FYPOS: Process Frozen",
            &format!("{exe_name} accessed decoy '{decoy_touched}' and was suspended."),
        );
    }

    /// Notify that a user or daemon action was performed on a flagged process/file.
    #[allow(dead_code)]
    pub fn notify_action_taken(&self, exe_name: &str, action: &str, details: &str) {
        self.send_toast(
            &format!("FYPOS: {action}"),
            &format!("{exe_name}: {details}"),
        );
    }

    /// Notify that a new or modified suspicious startup persistence entry was detected.
    #[allow(dead_code)]
    pub fn notify_suspicious_startup(&self, entry_name: &str, source: &str, reasons: &[String]) {
        let summary = if reasons.is_empty() {
            "flagged by startup scanner".to_string()
        } else {
            reasons.join("; ")
        };
        self.send_toast(
            "FYPOS: Suspicious Startup Entry",
            &format!("{entry_name} ({source}) — {summary}"),
        );
    }

    /// Notify that a missing armed decoy was automatically restored by the daemon.
    pub fn notify_decoy_restored(&self) {
        self.send_toast("FYPOS: Decoy Restored", DECOY_RESTORED_TOAST_BODY);
    }

    /// Notify that auto-restore paused for a decoy deleted 3 times today.
    pub fn notify_decoy_restore_paused(&self, decoy_name: &str) {
        self.send_toast(
            "FYPOS: Action Needed",
            &format!(
                "'{decoy_name}' was deleted 3 times today. Auto-restore paused — open FYPOS to keep it armed or disarm it."
            ),
        );
    }

    /// Notify that a newer FYPOS release is available on GitHub Releases.
    #[allow(dead_code)]
    pub fn notify_update_available(&self, current_version: &str, latest_tag: &str) {
        self.send_toast(
            "FYPOS: Update Available",
            &format!("Version {latest_tag} is available (installed: v{current_version})."),
        );
    }

    fn send_toast(&self, title: &str, body: &str) {
        if !self.enabled {
            return;
        }
        if let Err(err) = show_windows_toast(title, body) {
            tracing::warn!(%err, title, "failed to display Windows toast notification");
            eprintln!("[FYPOS WARN] Failed to display Windows toast notification ({title}): {err}");
        }
    }
}

/// Format a ToastGeneric XML payload with proper XML escaping.
pub fn build_toast_xml(title: &str, body: &str) -> String {
    let t = escape_xml(title);
    let b = escape_xml(body);
    format!(
        r#"<toast><visual><binding template="ToastGeneric"><text>{t}</text><text>{b}</text></binding></visual></toast>"#
    )
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Ensure `HKCU\Software\Classes\AppUserModelId\FYPOS` is registered with a PNG `IconUri`
/// (works for both installed builds and dev runs).
pub fn ensure_toast_app_id_registered() {
    static ONCE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    ONCE.get_or_init(|| {
        let icon = fypos_core::resolve_toast_icon_png();
        if let Err(err) =
            fypos_core::register_app_user_model_id(TOAST_APP_ID, "FYPOS", icon.as_deref())
        {
            tracing::warn!(%err, app_id = TOAST_APP_ID, "could not register AppUserModelId for toast notifications");
            eprintln!("[FYPOS WARN] Could not register AppUserModelId '{TOAST_APP_ID}': {err}");
        }
    });
}

#[cfg(windows)]
fn show_windows_toast(title: &str, body: &str) -> windows::core::Result<()> {
    use windows::core::HSTRING;
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};

    ensure_toast_app_id_registered();

    let xml = XmlDocument::new()?;
    xml.LoadXml(&HSTRING::from(build_toast_xml(title, body)))?;

    let toast = ToastNotification::CreateToastNotification(&xml)?;
    let notifier =
        ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(TOAST_APP_ID))?;
    notifier.Show(&toast)
}

#[cfg(not(windows))]
fn show_windows_toast(_title: &str, _body: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toast_xml_escapes_special_characters() {
        let xml = build_toast_xml(
            "FYPOS: <Frozen>",
            "evil&co.exe touched 'passwords' & \"seed\"",
        );
        assert!(xml.contains("FYPOS: &lt;Frozen&gt;"));
        assert!(
            xml.contains("evil&amp;co.exe touched &apos;passwords&apos; &amp; &quot;seed&quot;")
        );
    }

    #[test]
    fn decoy_restored_toast_matches_exact_copy() {
        let xml = build_toast_xml("FYPOS: Decoy Restored", DECOY_RESTORED_TOAST_BODY);
        assert!(xml.contains(
            "Restored a decoy you or a program deleted. To remove it for good, disarm it in FYPOS."
        ));
    }
}
