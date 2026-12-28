//! Declarative spec loaders, Windows path expansion, and decoy manager.
//!
//! Safety rules:
//! - NEVER call `NtSuspendProcess` on any process matched by [`WhitelistSpec`].
//! - NEVER overwrite or delete existing real user files in `plant_decoy` / `remove_decoy`.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::log_store::{now_utc_iso8601, sha256_file, sha256_hex};

// ---------------------------------------------------------------------------
// specs/decoys.toml schema
// ---------------------------------------------------------------------------

/// Parsed contents of `specs/decoys.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DecoySpec {
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
    #[serde(default)]
    pub naming: NamingSpec,
    #[serde(default)]
    pub pools: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub browser_secrets: BrowserSecrets,
    #[serde(default)]
    pub chromium_wallet_addons: Vec<ChromiumWalletAddon>,
    #[serde(default)]
    pub firefox_wallet_addons: Vec<FirefoxWalletAddon>,
    #[serde(default)]
    pub decoys: Vec<DecoyEntry>,
    #[serde(default)]
    pub wallet_apps: Vec<WalletApp>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NamingSpec {
    #[serde(default)]
    pub chromium_extra_profile_pattern: String,
    #[serde(default)]
    pub chromium_extra_profile_default_min: u32,
    #[serde(default)]
    pub chromium_extra_profile_default_max: u32,
    #[serde(default)]
    pub chromium_extra_profile_margin_above_created: u32,
    #[serde(default)]
    pub chromium_extra_profile_min_base: u32,
    #[serde(default)]
    pub firefox_default_profile_fallback: String,
    #[serde(default)]
    pub firefox_default_profile_pattern: String,
    #[serde(default)]
    pub inner_leveldb_prefix: String,
    #[serde(default)]
    pub inner_leveldb_ext: String,
    #[serde(default)]
    pub inner_leveldb_pool_size: u32,
    #[serde(default)]
    pub leveldb_sequence_pattern: String,
    #[serde(default)]
    pub chromium_update_snapshots_folder: String,
    #[serde(default)]
    pub chromium_update_snapshot_files: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BrowserSecrets {
    #[serde(default)]
    pub passwords_files: Vec<String>,
    #[serde(default)]
    pub chromium: Vec<String>,
    #[serde(default)]
    pub firefox: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChromiumWalletAddon {
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirefoxWalletAddon {
    pub name: String,
    pub addon_id: String,
}

/// A single `[[decoys]]` entry in `specs/decoys.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecoyEntry {
    pub id: String,
    pub category: String,
    pub kind: String,
    #[serde(default)]
    pub default: bool,
    #[serde(default)]
    pub hideable: bool,
    #[serde(default)]
    pub first_in_line: bool,
    #[serde(default)]
    pub shared_sdk: bool,
    #[serde(default)]
    pub experimental: Option<String>,
    #[serde(default)]
    pub root: Option<String>,
    #[serde(default)]
    pub user_data: Option<String>,
    #[serde(default)]
    pub inside: Option<String>,
    #[serde(default)]
    pub within: Option<String>,
    #[serde(default)]
    pub profiles: Option<String>,
    #[serde(default)]
    pub profile_dir: Option<String>,
    #[serde(default)]
    pub markers: Vec<String>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default)]
    pub owners: Vec<String>,
    #[serde(default)]
    pub signer: Option<String>,
    #[serde(default)]
    pub files: Vec<DecoyFile>,
    #[serde(default)]
    pub registry: Vec<DecoyRegistryEntry>,
}

/// A single file definition inside a decoy entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecoyFile {
    pub role: String,
    #[serde(default)]
    pub audit: bool,
    #[serde(default)]
    pub text: bool,
    pub path: String,
}

/// A single registry hint inside a decoy entry (e.g. Steam `SteamPath`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecoyRegistryEntry {
    pub key: String,
    pub value: String,
    #[serde(default)]
    pub style: String,
    pub path: String,
}

/// A desktop wallet install layout from `[[wallet_apps]]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletApp {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub site: String,
    #[serde(default)]
    pub installs: Vec<String>,
    #[serde(default)]
    pub version_glob: Option<String>,
    #[serde(default)]
    pub program: Option<String>,
    #[serde(default)]
    pub code_patterns: Vec<String>,
}

impl DecoySpec {
    /// Load and parse a decoy specification file from disk.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read decoy spec {}", path.display()))?;
        toml::from_str(&raw)
            .with_context(|| format!("failed to parse decoy spec {}", path.display()))
    }

    /// Look up a decoy entry by ID.
    pub fn get(&self, id: &str) -> Option<&DecoyEntry> {
        self.decoys.iter().find(|d| d.id == id)
    }
}

// ---------------------------------------------------------------------------
// specs/whitelist.toml schema
// ---------------------------------------------------------------------------

/// Parsed contents of `specs/whitelist.toml`.
///
/// Safety rule: NEVER call `NtSuspendProcess` on any process matched by this spec.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WhitelistSpec {
    #[serde(default)]
    pub kernel_processes: NameList,
    #[serde(default)]
    pub protected_processes: ProtectedProcesses,
    #[serde(default)]
    pub builtin_ignore: BuiltinIgnore,
    #[serde(default)]
    pub system_roles: SystemRoles,
    #[serde(default)]
    pub locations: Locations,
    #[serde(default)]
    pub known_readers: Vec<KnownReader>,
    #[serde(default)]
    pub backup_vendors: BTreeMap<String, String>,
    #[serde(default)]
    pub security_vendors: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NameList {
    #[serde(default)]
    pub names: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtectedProcesses {
    #[serde(default)]
    pub system32: Vec<String>,
    #[serde(default)]
    pub windows_dir: Vec<String>,
    #[serde(default)]
    pub defender_dirs: Vec<String>,
    #[serde(default)]
    pub defender_roots: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BuiltinIgnore {
    #[serde(default)]
    pub signer_substring: String,
    #[serde(default)]
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemRoles {
    #[serde(default)]
    pub file_managers: Vec<String>,
    #[serde(default)]
    pub preview_readers: Vec<String>,
    #[serde(default)]
    pub shell_openers: Vec<String>,
    #[serde(default)]
    pub shell_helpers: Vec<String>,
    #[serde(default)]
    pub service_hosts: Vec<String>,
    #[serde(default)]
    pub terminal_hosts: Vec<String>,
    #[serde(default)]
    pub git_terminals: Vec<String>,
    #[serde(default)]
    pub consoles: Vec<String>,
    #[serde(default)]
    pub shells: Vec<String>,
    #[serde(default)]
    pub go_betweens: Vec<String>,
    #[serde(default)]
    pub posed_system_names: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Locations {
    #[serde(default)]
    pub user_writable_windows_dirs: Vec<String>,
    #[serde(default)]
    pub system_module_roots: Vec<String>,
    #[serde(default)]
    pub shim_dirs: Vec<String>,
    #[serde(default)]
    pub git_dirs: Vec<String>,
    #[serde(default)]
    pub drop_zones: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownReader {
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub exes: Vec<String>,
    #[serde(default)]
    pub signer: String,
    #[serde(default)]
    pub user_dirs: Vec<String>,
}

impl WhitelistSpec {
    /// Load and parse a whitelist specification file from disk.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read whitelist spec {}", path.display()))?;
        toml::from_str(&raw)
            .with_context(|| format!("failed to parse whitelist spec {}", path.display()))
    }

    /// Conservative name check used before any freeze/suspend action.
    ///
    /// Full verification must also validate expected directory and code signature.
    pub fn is_protected_name(&self, process_name: &str) -> bool {
        let lower = process_name.to_ascii_lowercase();
        let matches = |list: &[String]| list.iter().any(|n| n.eq_ignore_ascii_case(&lower));

        matches(&self.kernel_processes.names)
            || matches(&self.protected_processes.system32)
            || matches(&self.protected_processes.windows_dir)
            || matches(&self.protected_processes.defender_dirs)
    }

    /// Check if a signer string belongs to a known backup or security vendor.
    pub fn is_trusted_vendor_signer(&self, signer: &str) -> bool {
        let key = signer.trim().to_ascii_lowercase();
        self.backup_vendors.contains_key(&key) || self.security_vendors.contains_key(&key)
    }
}

// ---------------------------------------------------------------------------
// Windows path variable expansion & SteamPath registry lookup
// ---------------------------------------------------------------------------

/// Environment & spec placeholder context for expanding decoy/whitelist paths.
#[derive(Debug, Clone, Default)]
pub struct PathContext {
    /// Case-insensitive environment variable map (keys stored uppercase).
    env_vars: BTreeMap<String, String>,
    /// Optional Steam install path from `HKCU\Software\Valve\Steam\SteamPath`.
    pub steam_path: Option<String>,
    /// Override for `{extra-profile}` (defaults to `"Profile 24"` or first-in-line pool pick).
    pub extra_profile: Option<String>,
    /// Override for `{decoy-browser}` user-data folder.
    pub decoy_browser: Option<String>,
}

impl PathContext {
    /// Build a context populated from the current process environment and Windows registry.
    pub fn from_system() -> Self {
        let mut env_vars = BTreeMap::new();
        for (k, v) in std::env::vars() {
            env_vars.insert(k.to_ascii_uppercase(), v);
        }
        let steam_path = lookup_steam_path();
        Self {
            env_vars,
            steam_path,
            extra_profile: None,
            decoy_browser: None,
        }
    }

    /// Build a context from explicit key-value pairs (useful for deterministic tests).
    pub fn with_env<I, K, V>(vars: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut env_vars = BTreeMap::new();
        for (k, v) in vars {
            env_vars.insert(k.into().to_ascii_uppercase(), v.into());
        }
        Self {
            env_vars,
            steam_path: None,
            extra_profile: None,
            decoy_browser: None,
        }
    }

    /// Set or override an environment variable (case-insensitive).
    pub fn set_var(&mut self, key: impl Into<String>, val: impl Into<String>) {
        self.env_vars
            .insert(key.into().to_ascii_uppercase(), val.into());
    }

    /// Get an environment variable (case-insensitive).
    pub fn get_var(&self, key: &str) -> Option<&str> {
        self.env_vars
            .get(&key.to_ascii_uppercase())
            .map(String::as_str)
    }

    /// Return all uppercase-keyed environment variables in this context.
    pub fn env_vars(&self) -> &BTreeMap<String, String> {
        &self.env_vars
    }

    /// Return only the path-related environment variables safe to send to an elevated helper.
    pub fn relevant_path_env(&self) -> BTreeMap<String, String> {
        const KEYS: &[&str] = &[
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "TEMP",
            "TMP",
            "PROGRAMDATA",
            "SYSTEMROOT",
            "PROGRAMFILES",
            "PROGRAMFILES(X86)",
            "USERNAME",
            "HOMEDRIVE",
            "HOMEPATH",
        ];
        let mut out = BTreeMap::new();
        for key in KEYS {
            if let Some(val) = self.env_vars.get(*key) {
                out.insert((*key).to_string(), val.clone());
            }
        }
        out
    }

    /// Expand `%VAR%` Windows environment variables in a path string.
    ///
    /// Unknown `%VAR%` tokens are preserved verbatim.
    pub fn expand_env(&self, input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let bytes = input.as_bytes();
        let mut i = 0;

        while i < bytes.len() {
            if bytes[i] == b'%' {
                if let Some(rel_end) = input[i + 1..].find('%') {
                    let var_name = &input[i + 1..i + 1 + rel_end];
                    if !var_name.is_empty() {
                        if let Some(val) = self.get_var(var_name) {
                            out.push_str(val);
                            i += rel_end + 2;
                            continue;
                        }
                    }
                    out.push('%');
                    out.push_str(var_name);
                    out.push('%');
                    i += rel_end + 2;
                    continue;
                }
            }
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }

        out
    }

    /// Expand both spec `{placeholders}` and `%ENV_VAR%` references.
    pub fn expand_spec_path(
        &self,
        template: &str,
        spec: &DecoySpec,
        entry: Option<&DecoyEntry>,
    ) -> String {
        let mut s = template.to_string();

        // First expand entry-scoped placeholders that may themselves contain base placeholders.
        if let Some(entry) = entry {
            if let Some(root) = &entry.root {
                s = s.replace("{root}", root);
            }
            if let Some(user_data) = &entry.user_data {
                s = s.replace("{user-data}", user_data);
            }
            if let Some(inside) = &entry.inside {
                s = s.replace("{inside}", inside);
            }
            if let Some(within) = &entry.within {
                s = s.replace("{within}", within);
            }
        }

        if let Some(decoy_browser) = &self.decoy_browser {
            s = s.replace("{decoy-browser}", decoy_browser);
        } else if let Some(entry) = entry {
            if let Some(req_id) = entry.requires.first() {
                if let Some(host) = spec.get(req_id) {
                    if let Some(ud) = host.user_data.as_deref().or(host.root.as_deref()) {
                        s = s.replace("{decoy-browser}", ud);
                    }
                }
            }
        }

        // Expand `{extra-profile}` using caller override or deterministic default.
        if s.contains("{extra-profile}") {
            let profile = if let Some(custom) = &self.extra_profile {
                custom.clone()
            } else if entry.map(|e| e.first_in_line).unwrap_or(false) {
                spec.pools
                    .get("first-profile")
                    .and_then(|p| p.first())
                    .cloned()
                    .unwrap_or_else(|| "Backup Profile".to_string())
            } else {
                let min = spec.naming.chromium_extra_profile_default_min.max(1);
                format!("Profile {min}")
            };
            s = s.replace("{extra-profile}", &profile);
        }

        // Expand `{firefox-default}`.
        if s.contains("{firefox-default}") {
            let ff = if spec.naming.firefox_default_profile_fallback.is_empty() {
                "w7d2kq9p.default-release-1"
            } else {
                spec.naming.firefox_default_profile_fallback.as_str()
            };
            s = s.replace("{firefox-default}", ff);
        }

        // Expand `{inner-first:<id>}`, `{leveldb:<id>:<default>}`, and `{pick:<key>:<pool>}`.
        s = expand_functional_tokens(&s, spec);

        // Expand base spec variables (both kebab-case and snake_case aliases).
        for (key, val) in &spec.variables {
            let expanded_val = self.expand_env(val);
            s = s.replace(&format!("{{{key}}}"), &expanded_val);
            let kebab = key.replace('_', "-");
            if kebab != *key {
                s = s.replace(&format!("{{{kebab}}}"), &expanded_val);
            }
        }

        // Common system aliases that may appear outside `[variables]`.
        if let Some(pd) = self.get_var("PROGRAMDATA") {
            s = s.replace("{program-data}", pd);
            s = s.replace("{program_data}", pd);
        }
        if let Some(sr) = self.get_var("SYSTEMROOT") {
            s = s.replace("{system-root}", sr);
            s = s.replace("{system_root}", sr);
        }
        if let Some(steam) = &self.steam_path {
            s = s.replace("{steam-path}", steam);
        }

        // Finally expand any remaining `%VAR%` environment variables.
        let expanded = self.expand_env(&s);
        normalize_windows_separators(&expanded)
    }

    /// Resolve a `DecoyRegistryEntry` target path, honoring `style = "slash-lower"` when set.
    pub fn format_registry_value(
        &self,
        reg: &DecoyRegistryEntry,
        spec: &DecoySpec,
        entry: &DecoyEntry,
    ) -> String {
        let expanded = self.expand_spec_path(&reg.path, spec, Some(entry));
        if reg.style == "slash-lower" {
            expanded.replace('\\', "/").to_ascii_lowercase()
        } else {
            expanded
        }
    }
}

fn expand_functional_tokens(input: &str, spec: &DecoySpec) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let token = &after[..end];
        if let Some(resolved) = resolve_functional_token(token, spec) {
            out.push_str(&resolved);
        } else {
            out.push('{');
            out.push_str(token);
            out.push('}');
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

fn resolve_functional_token(token: &str, spec: &DecoySpec) -> Option<String> {
    let mut parts = token.splitn(3, ':');
    let kind = parts.next()?;
    match kind {
        "pick" => {
            let key = parts.next()?;
            let pool_name = parts.next()?;
            let pool = spec.pools.get(pool_name)?;
            if pool.is_empty() {
                return None;
            }
            let idx = stable_hash(key) % pool.len();
            Some(pool[idx].clone())
        }
        "leveldb" => {
            let _id = parts.next()?;
            let default_name = parts.next()?;
            Some(default_name.to_string())
        }
        "inner-first" => {
            let _id = parts.next()?;
            let prefix = if spec.naming.inner_leveldb_prefix.is_empty() {
                "000000-"
            } else {
                spec.naming.inner_leveldb_prefix.as_str()
            };
            let ext = if spec.naming.inner_leveldb_ext.is_empty() {
                ".ldb"
            } else {
                spec.naming.inner_leveldb_ext.as_str()
            };
            Some(format!("{prefix}1{ext}"))
        }
        _ => None,
    }
}

fn stable_hash(s: &str) -> usize {
    // Simple deterministic FNV-1a hash so `{pick:key:pool}` is stable across runs.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash as usize
}

/// Normalize forward slashes to Windows backslashes and collapse duplicate internal separators.
pub fn normalize_windows_separators(path: &str) -> String {
    let replaced = path.replace('/', "\\");
    let mut out = String::with_capacity(replaced.len());
    let mut prev_slash = false;
    for (idx, ch) in replaced.chars().enumerate() {
        if ch == '\\' {
            // Preserve leading UNC `\\server\share`.
            if prev_slash && idx > 1 {
                continue;
            }
            prev_slash = true;
            out.push(ch);
        } else {
            prev_slash = false;
            out.push(ch);
        }
    }
    out
}

/// Look up `SteamPath` from `HKCU\Software\Valve\Steam` on Windows.
///
/// Returns `None` if the key/value does not exist, is unreadable, or on non-Windows targets.
#[cfg(windows)]
pub fn lookup_steam_path() -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
        REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    };

    let subkey: Vec<u16> = "Software\\Valve\\Steam\0".encode_utf16().collect();
    let value_name: Vec<u16> = "SteamPath\0".encode_utf16().collect();
    let mut hkey = HKEY::default();

    let open_status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR::from_raw(subkey.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if open_status != ERROR_SUCCESS {
        return None;
    }

    let result = (|| -> Option<String> {
        let mut value_type = REG_VALUE_TYPE::default();
        let mut byte_len = 0u32;
        let q1 = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR::from_raw(value_name.as_ptr()),
                None,
                Some(&mut value_type),
                None,
                Some(&mut byte_len),
            )
        };
        if q1 != ERROR_SUCCESS || byte_len == 0 {
            return None;
        }
        // Only decode string registry values.
        if value_type != REG_SZ && value_type != REG_EXPAND_SZ {
            return None;
        }
        let mut buf = vec![0u8; byte_len as usize];
        let q2 = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR::from_raw(value_name.as_ptr()),
                None,
                Some(&mut value_type),
                Some(buf.as_mut_ptr()),
                Some(&mut byte_len),
            )
        };
        if q2 != ERROR_SUCCESS {
            return None;
        }
        let u16_slice: Vec<u16> = buf[..byte_len as usize]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let trimmed_len = u16_slice
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(u16_slice.len());
        let decoded = String::from_utf16(&u16_slice[..trimmed_len]).ok()?;
        if decoded.trim().is_empty() {
            None
        } else {
            Some(decoded)
        }
    })();

    unsafe {
        let _ = RegCloseKey(hkey);
    }
    result
}

#[cfg(not(windows))]
pub fn lookup_steam_path() -> Option<String> {
    None
}

// ---------------------------------------------------------------------------
// Decoy Manager (auto-detection, plant, verify, remove)
// ---------------------------------------------------------------------------

/// A decoy file template expanded into a concrete filesystem path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDecoyFile {
    pub role: String,
    pub audit: bool,
    pub text: bool,
    pub path: PathBuf,
}

/// Detection summary for a single `[[decoys]]` entry.
#[derive(Debug, Clone)]
pub struct DetectedDecoy {
    pub id: String,
    pub category: String,
    pub kind: String,
    pub default: bool,
    pub is_embedded: bool,
    pub installed_markers: Vec<PathBuf>,
    pub installed_hosts: Vec<PathBuf>,
    pub steam_path: Option<PathBuf>,
    pub is_app_installed: bool,
    pub resolved_files: Vec<ResolvedDecoyFile>,
}

/// Per-decoy verification counts produced exclusively by `fypos-daemon`
/// (so `fypos-ui` never opens or hashes decoy files).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyEntryStatus {
    pub decoy_id: String,
    pub verified: usize,
    pub modified: usize,
    pub missing: usize,
    pub verified_at: String,
}

/// Verification snapshot written by `fypos-daemon` to `C:\ProgramData\FYPOS\decoy_status.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyStatusSnapshot {
    pub updated_at: String,
    pub entries: BTreeMap<String, DecoyEntryStatus>,
    /// Lowercase normalized paths of candidate decoy files that already exist as real user files
    /// (checked by `fypos-daemon` so `fypos-ui` never calls `exists()` on decoy paths).
    #[serde(default)]
    pub existing_untracked_paths: Vec<String>,
    /// Lowercase normalized paths of candidate LevelDB-managed decoy files inside real app
    /// LevelDB folders that FYPOS refuses to plant (because LevelDB deletes obsolete files).
    #[serde(default)]
    pub protected_leveldb_paths: Vec<String>,
}

impl DecoyStatusSnapshot {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read decoy status {}", path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse decoy status {}", path.display()))
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create decoy status dir {}", parent.display())
                })?;
            }
        }
        let raw = serde_json::to_string_pretty(self).context("failed to serialize decoy status")?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, &raw)
            .with_context(|| format!("failed to write temp decoy status {}", tmp.display()))?;
        if fs::rename(&tmp, path).is_err() {
            fs::write(path, &raw)
                .with_context(|| format!("failed to write decoy status {}", path.display()))?;
            let _ = fs::remove_file(&tmp);
        }
        Ok(())
    }
}

/// Decoy management command executed exclusively inside `fypos-daemon` (never by `fypos-ui`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DecoyCommand {
    Plant { decoy_id: String },
    ArmRecommended { decoy_ids: Vec<String> },
    Remove { decoy_id: String, force: bool },
    RemoveAll { decoy_ids: Vec<String> },
    ResetRestoreAndPlant { decoy_id: String },
    VerifyAll,
}

/// Persistent auto-restore tracking state (survives daemon restarts; read by `fypos-ui`).
pub const DECOY_RESTORE_STATE_PATH: &str = r"C:\ProgramData\FYPOS\decoy_restore_state.json";

/// Stop auto-restoring and ask the user once a decoy reaches this many deletions in one day.
pub const MAX_AUTO_RESTORES_PER_DAY: usize = 3;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyRestoreRecord {
    /// Local calendar day (`YYYY-MM-DD`) these deletion counts apply to.
    pub day: String,
    /// Number of deletion events observed for this decoy today.
    pub deletions_today: usize,
    /// True once daily limit was reached and FYPOS paused restoring pending user choice.
    pub paused_awaiting_user: bool,
    /// Optional timestamp of the last successful auto-restore (UTC ISO-8601).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_restored_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyRestoreState {
    #[serde(default)]
    pub decoys: BTreeMap<String, DecoyRestoreRecord>,
}

impl DecoyRestoreState {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read restore state {}", path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse restore state {}", path.display()))
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create restore state dir {}", parent.display())
                })?;
            }
        }
        let raw =
            serde_json::to_string_pretty(self).context("failed to serialize restore state")?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, &raw)
            .with_context(|| format!("failed to write temp restore state {}", tmp.display()))?;
        if fs::rename(&tmp, path).is_err() {
            fs::write(path, &raw)
                .with_context(|| format!("failed to write restore state {}", path.display()))?;
            let _ = fs::remove_file(&tmp);
        }
        Ok(())
    }

    pub fn clear_decoy(&mut self, decoy_id: &str) -> bool {
        self.decoys.remove(decoy_id).is_some()
    }

    pub fn paused_ids(&self) -> Vec<String> {
        self.decoys
            .iter()
            .filter(|(_, r)| r.paused_awaiting_user)
            .map(|(id, _)| id.clone())
            .collect()
    }
}

/// Summary returned by [`restore_missing_decoys`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreMissingSummary {
    /// Decoy IDs that had one or more missing files restored this cycle.
    pub restored: Vec<String>,
    /// Total individual files recreated this cycle.
    pub files_restored: usize,
    /// Detailed `(decoy_id, path, attempt_number_today)` for every file restored this cycle.
    pub restored_files: Vec<(String, PathBuf, usize)>,
    /// Decoy IDs that reached the daily deletion limit this cycle and are now awaiting user choice.
    pub newly_paused: Vec<String>,
    /// Unsafe LevelDB-managed manifest entries dropped instead of restored.
    pub skipped_unsafe_leveldb: Vec<PathBuf>,
    /// Whether `manifest` was updated.
    pub manifest_dirty: bool,
    /// Whether `restore_state` was updated.
    pub state_dirty: bool,
}

/// Return `true` when `filename` matches a LevelDB-managed filename that LevelDB's
/// `RemoveObsoleteFiles()` will delete if it is not referenced in its `MANIFEST-*`.
///
/// Note: hyphenated names such as `000000-1.ldb` (embedded bait) do NOT match LevelDB's
/// `ParseFileName()` numeric SSTable rule and return `false`.
pub fn is_leveldb_managed_filename(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    if matches!(lower.as_str(), "current" | "lock" | "log" | "log.old") {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("manifest-") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(stem) = lower
        .strip_suffix(".ldb")
        .or_else(|| lower.strip_suffix(".sst"))
        .or_else(|| lower.strip_suffix(".log"))
    {
        return !stem.is_empty() && stem.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

/// Return `true` when `dir` is an existing LevelDB directory containing at least one
/// `CURRENT`, `LOCK`, or `MANIFEST-*` file NOT planted by FYPOS (i.e. owned by a real app
/// such as Discord, Discord PTB, Discord Canary, Atomic, or a real browser profile).
pub fn is_real_leveldb_dir(dir: &Path, manifest: &DecoyManifest) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let is_marker = name == "current"
            || name == "lock"
            || name
                .strip_prefix("manifest-")
                .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()));
        if is_marker && manifest.get_by_path(&path).is_none() {
            return true;
        }
    }
    false
}

/// Return `true` when planting/restoring `path` would place a LevelDB-managed file inside
/// a real app's existing LevelDB folder (where the app will delete it as obsolete).
pub fn is_unsafe_leveldb_decoy_path(path: &Path, manifest: &DecoyManifest) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if !is_leveldb_managed_filename(name) {
        return false;
    }
    path.parent()
        .is_some_and(|dir| is_real_leveldb_dir(dir, manifest))
}

/// Remove previously planted, unchanged LevelDB-managed decoy files sitting inside real
/// app LevelDB folders without ever touching real or modified files.
///
/// Returns `(deleted_unchanged_paths, untracked_modified_paths)`.
pub fn cleanup_unsafe_leveldb_decoys(manifest: &mut DecoyManifest) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let snapshot_records: Vec<PlantedFile> = manifest.files.values().cloned().collect();
    let mut deleted = Vec::new();
    let mut preserved = Vec::new();

    for rec in snapshot_records {
        let path = PathBuf::from(&rec.path);
        if !is_unsafe_leveldb_decoy_path(&path, manifest) {
            continue;
        }
        if !path.exists() {
            manifest.remove_by_path(&path);
            deleted.push(path);
            continue;
        }
        if crate::config::is_symlink_or_reparse(&path) {
            manifest.remove_by_path(&path);
            preserved.push(path);
            continue;
        }
        let hash_matches = sha256_file(&path)
            .map(|actual| actual == rec.sha256)
            .unwrap_or(false);
        if hash_matches {
            if fs::remove_file(&path).is_ok() {
                manifest.remove_by_path(&path);
                deleted.push(path);
            }
        } else {
            // Never delete a modified file; stop tracking so auto-restore leaves it alone.
            manifest.remove_by_path(&path);
            preserved.push(path);
        }
    }

    (deleted, preserved)
}

/// True when a decoy imitates an installed app (so missing app markers mean "app is gone").
pub fn is_app_dependent_entry(entry: &DecoyEntry) -> bool {
    !entry.markers.is_empty() || !entry.hosts.is_empty() || entry.id == "steam"
}

/// Restore missing files for decoys that are still armed in `manifest`.
///
/// Safety guarantees:
/// - Never restores decoys removed from `manifest` (disarmed, Remove all, uninstall).
/// - Never restores an app-dependent decoy when its imitated app is no longer installed.
/// - Never overwrites an existing file or symlink (`create_new(true)`).
/// - Groups multiple missing files of the same decoy into one deletion event per cycle.
/// - Stops restoring after [`MAX_AUTO_RESTORES_PER_DAY`] deletions in a day and flags the decoy
///   with `paused_awaiting_user = true` so the UI asks the user.
pub fn restore_missing_decoys(
    manifest: &mut DecoyManifest,
    spec: &DecoySpec,
    path_ctx: &PathContext,
    restore_state: &mut DecoyRestoreState,
    today_local: &str,
) -> RestoreMissingSummary {
    let mut summary = RestoreMissingSummary::default();
    let manager = DecoyManager::new(spec.clone());

    // Group currently missing manifest-tracked files by decoy_id.
    let mut missing_by_decoy: BTreeMap<String, Vec<PlantedFile>> = BTreeMap::new();
    for pf in manifest.files.values() {
        let p = Path::new(&pf.path);
        if fs::symlink_metadata(p).is_err() {
            missing_by_decoy
                .entry(pf.decoy_id.clone())
                .or_default()
                .push(pf.clone());
        }
    }

    // Prune restore state for decoys no longer present in the manifest.
    let armed_ids: std::collections::BTreeSet<String> = manifest
        .files
        .values()
        .map(|pf| pf.decoy_id.clone())
        .collect();
    let stale_ids: Vec<String> = restore_state
        .decoys
        .keys()
        .filter(|id| !armed_ids.contains(*id))
        .cloned()
        .collect();
    for id in stale_ids {
        restore_state.decoys.remove(&id);
        summary.state_dirty = true;
    }

    for (decoy_id, missing_files) in missing_by_decoy {
        let Some(entry) = spec.get(&decoy_id) else {
            continue;
        };
        if is_app_dependent_entry(entry) {
            let det = manager.detect_entry(entry, path_ctx);
            if !det.is_app_installed {
                continue;
            }
        }

        let rec = restore_state.decoys.entry(decoy_id.clone()).or_default();
        if rec.day != today_local {
            rec.day = today_local.to_string();
            rec.deletions_today = 0;
            rec.paused_awaiting_user = false;
            summary.state_dirty = true;
        }
        if rec.paused_awaiting_user {
            continue;
        }

        // First filter out any LevelDB-managed file inside a real app's LevelDB folder so we
        // never fight the app's obsolete-file cleanup loop or count it as a deletion.
        let mut safe_missing = Vec::with_capacity(missing_files.len());
        for pf in missing_files {
            let target = PathBuf::from(&pf.path);
            if is_unsafe_leveldb_decoy_path(&target, manifest) {
                manifest.remove_by_path(&target);
                summary.skipped_unsafe_leveldb.push(target);
                summary.manifest_dirty = true;
                continue;
            }
            safe_missing.push(pf);
        }
        if safe_missing.is_empty() {
            continue;
        }

        rec.deletions_today += 1;
        let attempt_num = rec.deletions_today;
        summary.state_dirty = true;

        if rec.deletions_today >= MAX_AUTO_RESTORES_PER_DAY {
            rec.paused_awaiting_user = true;
            summary.newly_paused.push(decoy_id);
            continue;
        }

        // Resolve text flags from the spec when available.
        let det = manager.detect_entry(entry, path_ctx);
        let mut restored_any = false;
        for pf in safe_missing {
            let target = PathBuf::from(&pf.path);
            if fs::symlink_metadata(&target).is_ok() {
                // Never overwrite an existing file or symlink.
                continue;
            }
            if let Some(parent) = target.parent() {
                if !parent.as_os_str().is_empty() && fs::create_dir_all(parent).is_err() {
                    continue;
                }
            }
            let is_text = det
                .resolved_files
                .iter()
                .find(|f| f.role == pf.role)
                .map(|f| f.text)
                .unwrap_or_else(|| {
                    matches!(
                        target
                            .extension()
                            .and_then(|e| e.to_str())
                            .map(|s| s.to_ascii_lowercase())
                            .as_deref(),
                        Some("txt" | "cfg" | "ini" | "json" | "xml" | "rdp" | "ovpn" | "pem")
                    )
                });
            let content = generate_decoy_content(&pf.role, is_text, &target);
            let Ok(mut file) = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&target)
            else {
                continue;
            };
            if std::io::Write::write_all(&mut file, &content).is_err() {
                let _ = fs::remove_file(&target);
                continue;
            }
            drop(file);
            let digest = sha256_hex(&content);
            manifest.insert(PlantedFile {
                decoy_id: pf.decoy_id.clone(),
                role: pf.role,
                path: pf.path,
                sha256: digest,
                planted_at: now_utc_iso8601(),
            });
            summary.manifest_dirty = true;
            summary.files_restored += 1;
            summary
                .restored_files
                .push((decoy_id.clone(), target, attempt_num));
            restored_any = true;
        }

        if restored_any {
            rec.last_restored_at = Some(now_utc_iso8601());
            summary.restored.push(decoy_id);
        }
    }

    summary
}

/// Command envelope queued under `C:\ProgramData\FYPOS\decoy_commands\`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyCommandEnvelope {
    pub id: String,
    pub command: DecoyCommand,
    #[serde(default)]
    pub custom_decoy_paths: BTreeMap<String, String>,
}

/// Result written by `fypos-daemon` after executing a queued [`DecoyCommandEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyCommandResult {
    pub id: String,
    pub ok: bool,
    pub message: String,
}

/// Persistent record of a decoy file planted by FYPOS.
///
/// Used so `plant_decoy`, `verify_decoy`, and `remove_decoy` NEVER overwrite
/// or delete real user files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlantedFile {
    pub decoy_id: String,
    pub role: String,
    pub path: String,
    pub sha256: String,
    pub planted_at: String,
}

/// Manifest tracking all FYPOS-planted decoy files.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DecoyManifest {
    pub files: BTreeMap<String, PlantedFile>,
}

impl DecoyManifest {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read decoy manifest {}", path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse decoy manifest {}", path.display()))
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create manifest dir {}", parent.display())
                })?;
            }
        }
        let raw =
            serde_json::to_string_pretty(self).context("failed to serialize decoy manifest")?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, &raw)
            .with_context(|| format!("failed to write temp decoy manifest {}", tmp.display()))?;
        if fs::rename(&tmp, path).is_err() {
            fs::write(path, &raw)
                .with_context(|| format!("failed to write decoy manifest {}", path.display()))?;
            let _ = fs::remove_file(&tmp);
        }
        Ok(())
    }

    fn key_for(path: &Path) -> String {
        path.to_string_lossy().to_ascii_lowercase()
    }

    pub fn get_by_path(&self, path: &Path) -> Option<&PlantedFile> {
        self.files.get(&Self::key_for(path))
    }

    pub fn insert(&mut self, file: PlantedFile) {
        let key = file.path.to_ascii_lowercase();
        self.files.insert(key, file);
    }

    pub fn remove_by_path(&mut self, path: &Path) -> Option<PlantedFile> {
        self.files.remove(&Self::key_for(path))
    }

    pub fn files_for_decoy(&self, decoy_id: &str) -> Vec<PlantedFile> {
        self.files
            .values()
            .filter(|f| f.decoy_id == decoy_id)
            .cloned()
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlantFileOutcome {
    Planted {
        path: PathBuf,
        sha256: String,
    },
    AlreadyPlanted {
        path: PathBuf,
    },
    /// Existing file is not tracked by FYPOS manifest; left untouched.
    SkippedExisting {
        path: PathBuf,
    },
    /// Candidate is a LevelDB-managed filename inside an existing real app's LevelDB folder.
    SkippedProtectedLevelDb {
        path: PathBuf,
    },
}

#[derive(Debug, Clone, Default)]
pub struct PlantReport {
    pub decoy_id: String,
    pub outcomes: Vec<PlantFileOutcome>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyOutcome {
    Verified {
        path: PathBuf,
        sha256: String,
    },
    Modified {
        path: PathBuf,
        expected_sha256: String,
        actual_sha256: String,
    },
    Missing {
        path: PathBuf,
    },
}

#[derive(Debug, Clone, Default)]
pub struct VerifyReport {
    pub decoy_id: String,
    pub outcomes: Vec<VerifyOutcome>,
}

impl VerifyReport {
    pub fn all_verified(&self) -> bool {
        !self.outcomes.is_empty()
            && self
                .outcomes
                .iter()
                .all(|o| matches!(o, VerifyOutcome::Verified { .. }))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoveOutcome {
    Removed {
        path: PathBuf,
    },
    AlreadyMissing {
        path: PathBuf,
    },
    /// File was modified after planting and `force` was false.
    SkippedModified {
        path: PathBuf,
    },
}

#[derive(Debug, Clone, Default)]
pub struct RemoveReport {
    pub decoy_id: String,
    pub outcomes: Vec<RemoveOutcome>,
}

/// Manages decoy detection, planting, verification, and safe removal.
#[derive(Debug, Clone)]
pub struct DecoyManager {
    spec: DecoySpec,
}

impl DecoyManager {
    pub fn new(spec: DecoySpec) -> Self {
        Self { spec }
    }

    pub fn spec(&self) -> &DecoySpec {
        &self.spec
    }

    /// Detect installed apps, custom locations, and resolved decoy file paths.
    pub fn detect_all(&self, ctx: &PathContext) -> Vec<DetectedDecoy> {
        self.spec
            .decoys
            .iter()
            .map(|entry| self.detect_entry(entry, ctx))
            .collect()
    }

    /// Detect installation state and resolve file paths for a single decoy entry.
    pub fn detect_entry(&self, entry: &DecoyEntry, ctx: &PathContext) -> DetectedDecoy {
        let mut installed_markers = Vec::new();
        for marker in &entry.markers {
            let expanded = ctx.expand_spec_path(marker, &self.spec, Some(entry));
            installed_markers.extend(expand_glob_path(&expanded));
        }

        let mut installed_hosts = Vec::new();
        for host in &entry.hosts {
            let expanded = ctx.expand_spec_path(host, &self.spec, Some(entry));
            installed_hosts.extend(expand_glob_path(&expanded));
        }

        let steam_path = if entry.id == "steam" {
            ctx.steam_path.as_deref().map(PathBuf::from)
        } else {
            None
        };

        let is_embedded = entry.inside.is_some() || entry.within.is_some();
        let is_app_installed =
            !installed_markers.is_empty() || !installed_hosts.is_empty() || steam_path.is_some();

        let resolved_files = entry
            .files
            .iter()
            .map(|f| ResolvedDecoyFile {
                role: f.role.clone(),
                audit: f.audit,
                text: f.text,
                path: PathBuf::from(ctx.expand_spec_path(&f.path, &self.spec, Some(entry))),
            })
            .collect();

        DetectedDecoy {
            id: entry.id.clone(),
            category: entry.category.clone(),
            kind: entry.kind.clone(),
            default: entry.default,
            is_embedded,
            installed_markers,
            installed_hosts,
            steam_path,
            is_app_installed,
            resolved_files,
        }
    }

    /// Plant all files for a decoy entry without ever overwriting existing non-FYPOS files.
    pub fn plant_decoy(
        &self,
        decoy_id: &str,
        ctx: &PathContext,
        manifest: &mut DecoyManifest,
    ) -> Result<PlantReport> {
        let entry = self
            .spec
            .get(decoy_id)
            .ok_or_else(|| anyhow!("unknown decoy id: {decoy_id}"))?;
        let detected = self.detect_entry(entry, ctx);
        let mut outcomes = Vec::with_capacity(detected.resolved_files.len());

        for file in detected.resolved_files {
            if file.path.exists() {
                if let Some(existing) = manifest.get_by_path(&file.path) {
                    if let Ok(actual) = sha256_file(&file.path) {
                        if actual == existing.sha256 {
                            outcomes.push(PlantFileOutcome::AlreadyPlanted { path: file.path });
                            continue;
                        }
                    }
                }
                // Never overwrite an existing user file or modified untracked file.
                outcomes.push(PlantFileOutcome::SkippedExisting { path: file.path });
                continue;
            }

            // Never plant a LevelDB-managed filename (e.g. 000005.ldb, 000003.log, CURRENT, LOCK,
            // MANIFEST-*) inside an existing real app's LevelDB directory — LevelDB deletes
            // obsolete files that are not listed in its manifest.
            if is_unsafe_leveldb_decoy_path(&file.path, manifest) {
                outcomes.push(PlantFileOutcome::SkippedProtectedLevelDb { path: file.path });
                continue;
            }

            if let Some(parent) = file.path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).with_context(|| {
                        format!("failed to create decoy parent dir {}", parent.display())
                    })?;
                }
            }

            let content = generate_decoy_content(&file.role, file.text, &file.path);
            let digest = sha256_hex(&content);
            fs::write(&file.path, &content)
                .with_context(|| format!("failed to plant decoy file {}", file.path.display()))?;

            manifest.insert(PlantedFile {
                decoy_id: decoy_id.to_string(),
                role: file.role,
                path: file.path.to_string_lossy().to_string(),
                sha256: digest.clone(),
                planted_at: now_utc_iso8601(),
            });

            outcomes.push(PlantFileOutcome::Planted {
                path: file.path,
                sha256: digest,
            });
        }

        Ok(PlantReport {
            decoy_id: decoy_id.to_string(),
            outcomes,
        })
    }

    /// Verify integrity of all manifest-tracked files for a decoy ID.
    pub fn verify_decoy(&self, decoy_id: &str, manifest: &DecoyManifest) -> VerifyReport {
        let mut outcomes = Vec::new();
        for record in manifest.files_for_decoy(decoy_id) {
            let path = PathBuf::from(&record.path);
            if !path.exists() {
                outcomes.push(VerifyOutcome::Missing { path });
                continue;
            }
            match sha256_file(&path) {
                Ok(actual) if actual == record.sha256 => {
                    outcomes.push(VerifyOutcome::Verified {
                        path,
                        sha256: actual,
                    });
                }
                Ok(actual) => {
                    outcomes.push(VerifyOutcome::Modified {
                        path,
                        expected_sha256: record.sha256,
                        actual_sha256: actual,
                    });
                }
                Err(_) => outcomes.push(VerifyOutcome::Missing { path }),
            }
        }
        VerifyReport {
            decoy_id: decoy_id.to_string(),
            outcomes,
        }
    }

    /// Remove only manifest-tracked decoy files (never touching untracked user files).
    pub fn remove_decoy(
        &self,
        decoy_id: &str,
        manifest: &mut DecoyManifest,
        force: bool,
    ) -> Result<RemoveReport> {
        let records = manifest.files_for_decoy(decoy_id);
        let mut outcomes = Vec::with_capacity(records.len());

        for record in records {
            let path = PathBuf::from(&record.path);
            if !path.exists() {
                manifest.remove_by_path(&path);
                outcomes.push(RemoveOutcome::AlreadyMissing { path });
                continue;
            }

            if crate::config::is_symlink_or_reparse(&path) {
                outcomes.push(RemoveOutcome::SkippedModified { path });
                continue;
            }

            let matches_hash = sha256_file(&path)
                .map(|actual| actual == record.sha256)
                .unwrap_or(false);
            if !matches_hash && !force {
                outcomes.push(RemoveOutcome::SkippedModified { path });
                continue;
            }

            fs::remove_file(&path)
                .with_context(|| format!("failed to remove decoy file {}", path.display()))?;
            manifest.remove_by_path(&path);
            outcomes.push(RemoveOutcome::Removed { path });
        }

        Ok(RemoveReport {
            decoy_id: decoy_id.to_string(),
            outcomes,
        })
    }
}

/// Expand simple `*` segment wildcards against the filesystem and return existing matches.
pub fn expand_glob_path(pattern: &str) -> Vec<PathBuf> {
    if !pattern.contains('*') {
        let p = PathBuf::from(pattern);
        return if p.exists() { vec![p] } else { Vec::new() };
    }

    let normalized = normalize_windows_separators(pattern);
    let segments: Vec<&str> = normalized.split('\\').collect();
    let mut current: Vec<PathBuf> = Vec::new();

    for (idx, seg) in segments.iter().enumerate() {
        if idx == 0 {
            if seg.ends_with(':') {
                current.push(PathBuf::from(format!("{seg}\\")));
            } else {
                current.push(PathBuf::from(seg));
            }
            continue;
        }
        if seg.is_empty() {
            continue;
        }

        let mut next = Vec::new();
        for base in &current {
            if seg.contains('*') {
                if let Ok(entries) = fs::read_dir(base) {
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        if wildcard_match(seg, &name.to_string_lossy()) {
                            let candidate = entry.path();
                            if candidate.exists() {
                                next.push(candidate);
                            }
                        }
                    }
                }
            } else {
                let candidate = base.join(seg);
                if candidate.exists() {
                    next.push(candidate);
                }
            }
        }
        current = next;
        if current.is_empty() {
            break;
        }
    }

    current
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    let t = text.to_ascii_lowercase();
    let parts: Vec<&str> = p.split('*').collect();
    if parts.len() == 1 {
        return p == t;
    }

    let mut pos = 0usize;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if i == 0 {
            if !t.starts_with(part) {
                return false;
            }
            pos = part.len();
        } else if i == parts.len() - 1 {
            return t[pos..].ends_with(part);
        } else if let Some(found) = t[pos..].find(part) {
            pos += found + part.len();
        } else {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Realistic placeholder content & pure-Rust SQLite3 schema generator
// ---------------------------------------------------------------------------

/// Generate realistic, strictly non-sensitive placeholder content for a decoy file.
pub fn generate_decoy_content(role: &str, is_text: bool, _path: &Path) -> Vec<u8> {
    match role {
        // SQLite3 databases with valid headers and real table schemas.
        "login-data" => build_sqlite_db(&[
            ("logins", "CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR, username_element VARCHAR, username_value VARCHAR, password_element VARCHAR, password_value BLOB, date_created INTEGER NOT NULL)"),
            ("meta", "CREATE TABLE meta (key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)"),
        ]),
        "cookies" => build_sqlite_db(&[
            ("cookies", "CREATE TABLE cookies (creation_utc INTEGER NOT NULL, host_key TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL, encrypted_value BLOB NOT NULL, path TEXT NOT NULL, expires_utc INTEGER NOT NULL)"),
            ("meta", "CREATE TABLE meta (key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)"),
        ]),
        "web-data" => build_sqlite_db(&[
            ("autofill", "CREATE TABLE autofill (name VARCHAR, value VARCHAR, count INTEGER DEFAULT 1)"),
            ("credit_cards", "CREATE TABLE credit_cards (guid VARCHAR PRIMARY KEY, name_on_card VARCHAR, expiration_month INTEGER, expiration_year INTEGER, card_number_encrypted BLOB)"),
        ]),
        "firefox-cookies" => build_sqlite_db(&[
            ("moz_cookies", "CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER)"),
        ]),
        "firefox-logins-db" => build_sqlite_db(&[
            ("logins", "CREATE TABLE logins (id INTEGER PRIMARY KEY, hostname TEXT, username TEXT, password TEXT)"),
        ]),
        "firefox-key4" => build_sqlite_db(&[
            ("metadata", "CREATE TABLE metadata (id TEXT PRIMARY KEY, item1 BLOB, item2 BLOB)"),
            ("nssPrivate", "CREATE TABLE nssPrivate (id INTEGER PRIMARY KEY, a11 BLOB, a102 BLOB)"),
        ]),

        // Browser / Electron state & profiles.
        "local-state" | "discord-local-state" => {
            br#"{"os_crypt":{"encrypted_key":"RFBBUEkBAAAA0Iyd3wEV0RGMegDAT8KX6wEAAABmYWtlLWZ5cG9zLWRlY295LWtleQ=="},"profile":{"info_cache":{"Default":{"name":"Personal"}}}}"#.to_vec()
        }
        "preferences" => {
            br#"{"profile":{"name":"Personal"},"account_info":[],"safebrowsing":{"enabled":true}}"#.to_vec()
        }
        "firefox-profiles-ini" => {
            b"[General]\r\nStartWithLastProfile=1\r\nVersion=2\r\n\r\n[Profile0]\r\nName=default-release-1\r\nIsRelative=1\r\nPath=Profiles/w7d2kq9p.default-release-1\r\nDefault=1\r\n".to_vec()
        }
        "firefox-logins" | "thunderbird-logins" => {
            br#"{"nextId":1,"logins":[],"potentiallyVulnerablePasswords":[],"version":3}"#.to_vec()
        }
        "firefox-times" => br#"{"created":1700000000000,"firstUse":null}"#.to_vec(),
        "thunderbird-prefs" => b"user_pref(\"mail.identity.id1.useremail\", \"backup@example.invalid\");\r\n".to_vec(),

        // LevelDB artifacts.
        "leveldb-current" => b"MANIFEST-000001\n".to_vec(),
        "leveldb-manifest" => b"\x01\x09comparator\x12leveldb.BytewiseComparator\x02\x00".to_vec(),
        "discord-ldb" | "discord-web-log" | "metamask-log" | "atomic-log" => {
            b"FYPOS_DECOY_LEVELDB_PLACEHOLDER\x00".to_vec()
        }
        "empty" => Vec::new(),

        // Standalone credential baits (clearly synthetic canary data).
        "password-list" => {
            b"Service: Example Portal\r\nURL: https://portal.example.invalid\r\nUser: backup@example.invalid\r\nPass: Fypos-Canary-Not-Real-0000\r\n".to_vec()
        }
        "seed-phrase" => {
            b"Backup recovery phrase (placeholder):\r\nabandon ability able about above absent absorb abstract absurd abuse access accident\r\n".to_vec()
        }
        "backup-codes" => {
            b"Backup verification codes:\r\n0000-0001\r\n0000-0002\r\n0000-0003\r\n0000-0004\r\n".to_vec()
        }
        "keepass" => {
            // KeePass 2.x KDBX magic header (signature1, signature2, version 4.0) + placeholder bytes.
            let mut buf = Vec::with_capacity(32);
            buf.extend_from_slice(&0x9AA2_D903u32.to_le_bytes());
            buf.extend_from_slice(&0xB54B_FB67u32.to_le_bytes());
            buf.extend_from_slice(&0x0004_0000u32.to_le_bytes());
            buf.extend_from_slice(&[0u8; 20]);
            buf
        }
        "rdp-file" => {
            b"full address:s:workstation.example.invalid\r\nusername:s:DOMAIN\\backup\r\n".to_vec()
        }
        "ovpn" => {
            b"client\r\ndev tun\r\nproto udp\r\nremote vpn.example.invalid 1194\r\n".to_vec()
        }
        "ssh-key" => {
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nRlBPUy1ERUNPWS1QTEFDRUhPTERFUi1OT1QtQS1SRUFMLUtFWQ==\n-----END OPENSSH PRIVATE KEY-----\n".to_vec()
        }
        "aws-credentials" => {
            b"[default]\r\naws_access_key_id = AKIAEXAMPLEDECOY0000\r\naws_secret_access_key = FyposCanaryPlaceholderSecretNotReal00000\r\n".to_vec()
        }
        "aws-config" => b"[default]\r\nregion = us-east-1\r\noutput = json\r\n".to_vec(),
        "git-credentials" => {
            b"https://backup:fypos_canary_token_not_real@git.example.invalid\r\n".to_vec()
        }
        "filezilla-sites" => {
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<FileZilla3><Servers><Server><Host>sftp.example.invalid</Host><Port>22</Port><User>backup</User></Server></Servers></FileZilla3>\r\n".to_vec()
        }
        "filezilla-recent" => {
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<FileZilla3><RecentServers/></FileZilla3>\r\n".to_vec()
        }
        "winscp-ini" => {
            b"[Configuration\\Interface]\r\nRandomSeedFile=%APPDATA%\\winscp.rnd\r\n[Sessions\\Backup]\r\nHostName=sftp.example.invalid\r\nUserName=backup\r\n".to_vec()
        }
        "mremoteng" => {
            b"<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<Connections Name=\"Connections\" Export=\"false\"></Connections>\r\n".to_vec()
        }
        "steam-loginusers" => {
            b"\"users\"\r\n{\r\n\t\"76561198000000000\"\r\n\t{\r\n\t\t\"AccountName\"\t\t\"backup_placeholder\"\r\n\t\t\"PersonaName\"\t\t\"Backup\"\r\n\t}\r\n}\r\n".to_vec()
        }
        "steam-config" => {
            b"\"InstallConfigStore\"\r\n{\r\n\t\"Software\"\r\n\t{\r\n\t\t\"Valve\"\r\n\t\t{\r\n\t\t\t\"Steam\"\t\t{}\r\n\t\t}\r\n\t}\r\n}\r\n".to_vec()
        }
        "bitwarden-data" => {
            br#"{"global_environment_environment":{},"authenticatedAccounts":[]}"#.to_vec()
        }
        "exodus-passphrase" => br#"{"passphrase":"placeholder-not-real"}"#.to_vec(),
        "exodus-seco" => b"SECO\x00\x00\x00\x01FYPOS_DECOY".to_vec(),
        "electrum-wallet" => br#"{"seed_version":18,"wallet_type":"standard"}"#.to_vec(),
        "telegram-tdf" => b"TDF$\x01\x00\x00\x00FYPOS_DECOY".to_vec(),
        "roblox-cookies" => br#"{"CookiesData":""}"#.to_vec(),
        "roblox-app-storage" => br#"{"AppInstallationId":"00000000-0000-0000-0000-000000000000"}"#.to_vec(),
        "minecraft-accounts" | "lunar-accounts" => br#"{"accounts":{}}"#.to_vec(),
        "obs-service" => br#"{"type":"rtmp_common","settings":{"server":"rtmp://example.invalid/live","key":""}}"#.to_vec(),
        "riot-settings" => b"riot-login:\n  persist:\n    session:\n      cookies: []\n".to_vec(),
        "epic-settings" => b"[/Script/Engine.GameUserSettings]\r\nResolutionSizeX=1920\r\nResolutionSizeY=1080\r\n".to_vec(),
        "steam-sentry" => b"SSFN\x00FYPOS_DECOY_PLACEHOLDER".to_vec(),
        _ if is_text => format!("# FYPOS decoy placeholder ({role})\r\n").into_bytes(),
        _ => format!("FYPOS_DECOY:{role}").into_bytes(),
    }
}

/// Build a valid, minimal SQLite 3 database file with the requested empty tables.
///
/// Each table gets its own empty leaf-table b-tree page (pages `2..=1+N`), and
/// page 1 holds the 100-byte database header plus the `sqlite_schema` leaf b-tree.
fn build_sqlite_db(tables: &[(&str, &str)]) -> Vec<u8> {
    const PAGE_SIZE: usize = 4096;
    let num_pages = 1 + tables.len();
    let mut db = vec![0u8; PAGE_SIZE * num_pages];

    // 100-byte SQLite3 file header.
    db[0..16].copy_from_slice(b"SQLite format 3\0");
    db[16..18].copy_from_slice(&(PAGE_SIZE as u16).to_be_bytes());
    db[18] = 1; // write version
    db[19] = 1; // read version
    db[20] = 0; // reserved space
    db[21] = 64; // max embedded payload fraction
    db[22] = 32; // min embedded payload fraction
    db[23] = 32; // leaf payload fraction
    db[24..28].copy_from_slice(&1u32.to_be_bytes()); // file change counter
    db[28..32].copy_from_slice(&(num_pages as u32).to_be_bytes()); // db size in pages
    db[40..44].copy_from_slice(&1u32.to_be_bytes()); // schema cookie
    db[44..48].copy_from_slice(&4u32.to_be_bytes()); // schema format 4
    db[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8 encoding
    db[92..96].copy_from_slice(&1u32.to_be_bytes()); // version-valid-for
    db[96..100].copy_from_slice(&3_045_000u32.to_be_bytes()); // SQLite 3.45.0

    // Populate `sqlite_schema` cells from the end of page 1 growing downward.
    let mut content_ptr = PAGE_SIZE;
    let mut cell_ptrs = Vec::with_capacity(tables.len());

    for (idx, (name, sql)) in tables.iter().enumerate() {
        let rowid = (idx + 1) as u64;
        let root_page = (idx + 2) as u8;
        let cell = encode_sqlite_schema_cell(rowid, name, root_page, sql);
        content_ptr -= cell.len();
        db[content_ptr..content_ptr + cell.len()].copy_from_slice(&cell);
        cell_ptrs.push(content_ptr as u16);

        // Initialize empty leaf table b-tree page for this table.
        let page_off = (idx + 1) * PAGE_SIZE;
        db[page_off] = 0x0D; // leaf table b-tree
        db[page_off + 5..page_off + 7].copy_from_slice(&(PAGE_SIZE as u16).to_be_bytes());
    }

    // Page 1 b-tree header at offset 100.
    db[100] = 0x0D; // leaf table b-tree
    db[103..105].copy_from_slice(&(tables.len() as u16).to_be_bytes());
    db[105..107].copy_from_slice(&(content_ptr as u16).to_be_bytes());
    for (i, ptr) in cell_ptrs.iter().enumerate() {
        let off = 108 + i * 2;
        db[off..off + 2].copy_from_slice(&ptr.to_be_bytes());
    }

    db
}

fn encode_sqlite_schema_cell(rowid: u64, table_name: &str, root_page: u8, sql: &str) -> Vec<u8> {
    let type_bytes = b"table";
    let name_bytes = table_name.as_bytes();
    let sql_bytes = sql.as_bytes();

    // Record header serial types: (type, name, tbl_name, rootpage, sql)
    let mut rec_header_body = Vec::new();
    encode_varint((type_bytes.len() * 2 + 13) as u64, &mut rec_header_body);
    encode_varint((name_bytes.len() * 2 + 13) as u64, &mut rec_header_body);
    encode_varint((name_bytes.len() * 2 + 13) as u64, &mut rec_header_body);
    encode_varint(1, &mut rec_header_body); // 1-byte signed integer for rootpage >= 2
    encode_varint((sql_bytes.len() * 2 + 13) as u64, &mut rec_header_body);

    // Compute header length including its own varint length byte(s).
    let mut header_len = rec_header_body.len() + 1;
    let mut header_len_bytes = Vec::new();
    encode_varint(header_len as u64, &mut header_len_bytes);
    if header_len_bytes.len() != 1 {
        header_len = rec_header_body.len() + header_len_bytes.len();
        header_len_bytes.clear();
        encode_varint(header_len as u64, &mut header_len_bytes);
    }

    let mut payload = Vec::with_capacity(
        header_len_bytes.len()
            + rec_header_body.len()
            + type_bytes.len()
            + name_bytes.len() * 2
            + 1
            + sql_bytes.len(),
    );
    payload.extend_from_slice(&header_len_bytes);
    payload.extend_from_slice(&rec_header_body);
    payload.extend_from_slice(type_bytes);
    payload.extend_from_slice(name_bytes);
    payload.extend_from_slice(name_bytes);
    payload.push(root_page);
    payload.extend_from_slice(sql_bytes);

    let mut cell = Vec::with_capacity(payload.len() + 4);
    encode_varint(payload.len() as u64, &mut cell);
    encode_varint(rowid, &mut cell);
    cell.extend_from_slice(&payload);
    cell
}

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    if v <= 0x7f {
        out.push(v as u8);
        return;
    }
    let mut tmp = [0u8; 9];
    let mut n = 0usize;
    while v > 0 {
        tmp[n] = (v & 0x7f) as u8;
        v >>= 7;
        n += 1;
    }
    for i in (0..n).rev() {
        let byte = if i == 0 { tmp[i] } else { tmp[i] | 0x80 };
        out.push(byte);
    }
}
