//! ETW file monitoring powered by `ferrisetw` (`Microsoft-Windows-Kernel-File`).
//!
//! Monitors file create/open/read events matching active decoy paths loaded via `fypos-core`
//! and forwards hits to [`crate::responder::Responder`].

use anyhow::{anyhow, Result};
use ferrisetw::native::EvntraceNativeError;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{TraceError, UserTrace};
use ferrisetw::EventRecord;
use fypos_core::DecoyManifest;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use crate::responder::{resolve_process_info, Responder};

/// `Microsoft-Windows-Kernel-File` provider GUID.
const KERNEL_FILE_PROVIDER_GUID: &str = "EDD08927-9CC4-4E65-B970-C2560FB5C289";
/// Keywords: KERNEL_FILE_KEYWORD_FILENAME (0x10) | CREATE (0x80) | READ (0x100) | CREATE_NEW_FILE (0x1000).
const KERNEL_FILE_KEYWORDS: u64 = 0x10 | 0x80 | 0x100 | 0x1000;

/// Event IDs emitted by `Microsoft-Windows-Kernel-File`.
const EVENT_ID_NAME_CREATE: u16 = 10;
const EVENT_ID_CREATE: u16 = 12;
const EVENT_ID_CLOSE: u16 = 14;
const EVENT_ID_READ: u16 = 15;
const EVENT_ID_CREATE_NEW_FILE: u16 = 30;

const MAX_TRACKED_FILE_OBJECTS: usize = 4096;
const FILE_OBJECT_TTL: std::time::Duration = std::time::Duration::from_secs(30);
const TRACE_SESSION_NAME: &str = "FYPOS-FileMonitor";

#[derive(Debug, Clone)]
struct TrackedFileObject {
    dos_path: String,
    opener_pid: u32,
    recorded_at: std::time::Instant,
}

/// Pure helper deciding whether a `FileObject` cache hit on `EVENT_ID_READ` belongs to `pid`
/// and has not expired (preventing recycled kernel `FILE_OBJECT` addresses from blaming an
/// unrelated process such as `conhost.exe` if an `EVENT_ID_CLOSE` was dropped).
pub fn is_valid_cached_file_object(
    opener_pid: u32,
    event_pid: u32,
    age: std::time::Duration,
) -> bool {
    opener_pid == event_pid && age <= FILE_OBJECT_TTL
}

/// Lookup table mapping lowercase normalized decoy paths to their decoy ID.
#[derive(Debug, Clone, Default)]
pub struct DecoyPathIndex {
    entries: HashMap<String, String>,
}

impl DecoyPathIndex {
    /// Build an index from all files recorded in `DecoyManifest`.
    pub fn from_manifest(manifest: &DecoyManifest) -> Self {
        let mut entries = HashMap::with_capacity(manifest.files.len());
        for planted in manifest.files.values() {
            entries.insert(normalize_path_key(&planted.path), planted.decoy_id.clone());
        }
        Self { entries }
    }

    /// Add an explicit decoy path (used by `--test-fire` and unit tests).
    pub fn insert(&mut self, path: impl AsRef<str>, decoy_id: impl Into<String>) {
        self.entries
            .insert(normalize_path_key(path.as_ref()), decoy_id.into());
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return the decoy ID if `path` matches a tracked decoy file.
    pub fn match_path(&self, path: &str) -> Option<&str> {
        let key = normalize_path_key(path);
        self.entries.get(&key).map(String::as_str)
    }
}

fn normalize_path_key(path: &str) -> String {
    let trimmed = path.strip_prefix(r"\\?\").unwrap_or(path);
    trimmed.replace('/', "\\").to_ascii_lowercase()
}

/// Maps NT device paths (e.g. `\Device\HarddiskVolume3\...`) to Win32 drive paths (`C:\...`).
#[derive(Debug, Clone, Default)]
pub struct DevicePathMap {
    prefixes: Vec<(String, String)>,
}

impl DevicePathMap {
    #[cfg(windows)]
    pub fn from_system() -> Self {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};

        let mut prefixes = Vec::new();
        let drives = unsafe { GetLogicalDrives() };
        let mut buf = vec![0u16; 512];

        for bit in 0..26u32 {
            if (drives & (1 << bit)) == 0 {
                continue;
            }
            let letter = (b'A' + bit as u8) as char;
            let dos_name: Vec<u16> = format!("{letter}:\0").encode_utf16().collect();
            let len =
                unsafe { QueryDosDeviceW(PCWSTR::from_raw(dos_name.as_ptr()), Some(&mut buf)) };
            if len == 0 {
                continue;
            }
            let raw = String::from_utf16_lossy(&buf[..len as usize]);
            if let Some(device) = raw.split('\0').next().filter(|s| !s.is_empty()) {
                prefixes.push((device.to_ascii_lowercase(), format!("{letter}:")));
            }
        }
        // Match longest device prefix first.
        prefixes.sort_by_key(|(d, _)| std::cmp::Reverse(d.len()));
        Self { prefixes }
    }

    #[cfg(not(windows))]
    pub fn from_system() -> Self {
        Self::default()
    }

    /// Convert an NT device path to a Win32 drive path if a matching volume prefix exists.
    pub fn to_dos_path(&self, raw: &str) -> String {
        let lower = raw.to_ascii_lowercase();
        for (device, drive) in &self.prefixes {
            if lower.starts_with(device) {
                let tail = &raw[device.len()..];
                if tail.is_empty() || tail.starts_with('\\') {
                    return format!("{drive}{tail}");
                }
            }
        }
        raw.to_string()
    }
}

/// Active `ferrisetw` file-access monitor. Dropping stops the trace session cleanly.
pub struct EtwMonitor {
    trace: Option<UserTrace>,
}

impl Drop for EtwMonitor {
    fn drop(&mut self) {
        if let Some(trace) = self.trace.take() {
            if let Err(err) = trace.stop() {
                tracing::warn!(
                    session = TRACE_SESSION_NAME,
                    ?err,
                    "UserTrace::stop failed during drop; issuing ControlTraceW(STOP)"
                );
                let _ = stop_etw_session_by_name(TRACE_SESSION_NAME);
            }
        }
    }
}

/// Decide whether a `ferrisetw::trace::TraceError` should trigger stopping a stale session.
///
/// Only allowed when the caller holds the daemon single-instance mutex so we can
/// never tear down a live daemon's trace session.
pub fn should_recover_stale_etw_session(holds_singleton: bool, err: &TraceError) -> bool {
    holds_singleton
        && matches!(
            err,
            TraceError::EtwNativeError(EvntraceNativeError::AlreadyExist)
        )
}

/// Stop an orphaned ETW trace session by name via `ControlTraceW`.
#[cfg(windows)]
fn stop_etw_session_by_name(session_name: &str) -> Result<()> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Diagnostics::Etw::{
        ControlTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_PROPERTIES,
        WNODE_FLAG_TRACED_GUID,
    };

    let name_utf16: Vec<u16> = session_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let name_bytes = name_utf16.len() * std::mem::size_of::<u16>();
    let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let total_bytes = props_size + name_bytes;
    let mut buf = vec![0u8; total_bytes];

    let props_ptr = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    unsafe {
        (*props_ptr).Wnode.BufferSize = total_bytes as u32;
        (*props_ptr).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props_ptr).LoggerNameOffset = props_size as u32;
        std::ptr::copy_nonoverlapping(
            name_utf16.as_ptr() as *const u8,
            buf.as_mut_ptr().add(props_size),
            name_bytes,
        );
        let status = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(name_utf16.as_ptr()),
            props_ptr,
            EVENT_TRACE_CONTROL_STOP,
        );
        // ERROR_SUCCESS (0) or ERROR_WMI_INSTANCE_NOT_FOUND (4201) are both clean.
        if status.0 != 0 && status.0 != 4201 {
            return Err(anyhow!(
                "ControlTraceW(STOP) failed for '{session_name}' with code {}",
                status.0
            ));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn stop_etw_session_by_name(_session_name: &str) -> Result<()> {
    Ok(())
}

impl EtwMonitor {
    /// Start a live `Microsoft-Windows-Kernel-File` ETW session (requires elevation).
    ///
    /// Reads `index` through an `Arc<RwLock<DecoyPathIndex>>` so manifest updates take
    /// effect immediately while the monitor is running. If `holds_singleton` is `true`
    /// and a stale `FYPOS-FileMonitor` session already exists from a crashed process,
    /// stops that orphaned session and retries once.
    pub fn start_with_recovery(
        index: Arc<RwLock<DecoyPathIndex>>,
        responder: Arc<Responder>,
        holds_singleton: bool,
    ) -> Result<Self> {
        match Self::start_inner(Arc::clone(&index), Arc::clone(&responder)) {
            Ok(monitor) => Ok(monitor),
            Err(first_err) => {
                if !should_recover_stale_etw_session(holds_singleton, &first_err) {
                    return Err(anyhow!(
                        "failed to start ETW session '{TRACE_SESSION_NAME}': {first_err:?}"
                    ));
                }
                tracing::warn!(
                    session = TRACE_SESSION_NAME,
                    error = ?first_err,
                    "stale ETW session detected while holding singleton mutex; stopping and retrying once"
                );
                eprintln!(
                    "[FYPOS WARN] Stale ETW session '{TRACE_SESSION_NAME}' detected; stopping and retrying..."
                );
                stop_etw_session_by_name(TRACE_SESSION_NAME)?;
                Self::start_inner(index, responder).map_err(|e| {
                    anyhow!(
                        "failed to start ETW session '{TRACE_SESSION_NAME}' after recovery: {e:?}"
                    )
                })
            }
        }
    }

    fn start_inner(
        index: Arc<RwLock<DecoyPathIndex>>,
        responder: Arc<Responder>,
    ) -> std::result::Result<Self, TraceError> {
        let device_map = Arc::new(DevicePathMap::from_system());
        let file_objects: Arc<Mutex<HashMap<u64, TrackedFileObject>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let provider = Provider::by_guid(KERNEL_FILE_PROVIDER_GUID)
            .any(KERNEL_FILE_KEYWORDS)
            .level(4)
            .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
                handle_etw_event(
                    record,
                    locator,
                    &index,
                    &device_map,
                    &file_objects,
                    &responder,
                );
            })
            .build();

        let trace = UserTrace::new()
            .named(TRACE_SESSION_NAME.to_string())
            .enable(provider)
            .start_and_process()?;

        tracing::info!(
            session = TRACE_SESSION_NAME,
            "ETW Microsoft-Windows-Kernel-File monitor started"
        );
        Ok(Self { trace: Some(trace) })
    }

    /// Explicitly stop the running ETW trace session (with ControlTraceW fallback).
    pub fn stop(mut self) -> Result<()> {
        if let Some(trace) = self.trace.take() {
            if let Err(err) = trace.stop() {
                let fallback = stop_etw_session_by_name(TRACE_SESSION_NAME);
                if let Err(fb_err) = fallback {
                    return Err(anyhow!(
                        "failed to stop ETW session '{TRACE_SESSION_NAME}': {err:?} (fallback: {fb_err})"
                    ));
                }
            }
        }
        Ok(())
    }
}

fn handle_etw_event(
    record: &EventRecord,
    locator: &SchemaLocator,
    index: &RwLock<DecoyPathIndex>,
    device_map: &DevicePathMap,
    file_objects: &Mutex<HashMap<u64, TrackedFileObject>>,
    responder: &Responder,
) {
    let event_id = record.event_id();
    // Do NOT trigger or cache on EVENT_ID_NAME_CREATE (10): it is a kernel name-cache event
    // that can be attributed to a transient/unrelated PID rather than the real file reader.
    let is_create = matches!(event_id, EVENT_ID_CREATE | EVENT_ID_CREATE_NEW_FILE);
    let is_read = event_id == EVENT_ID_READ;
    let is_close = event_id == EVENT_ID_CLOSE;
    let _ = EVENT_ID_NAME_CREATE;
    if !is_create && !is_read && !is_close {
        return;
    }

    let Ok(schema) = locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);
    let pid = record.process_id();

    if is_close {
        if let Ok(file_obj) = parser.try_parse::<u64>("FileObject") {
            if let Ok(mut map) = file_objects.lock() {
                map.remove(&file_obj);
            }
        }
        return;
    }

    let dos_path = if is_create {
        let Ok(raw_name) = parser.try_parse::<String>("FileName") else {
            return;
        };
        let converted = device_map.to_dos_path(&raw_name);
        // Only cache decoy-matching FileObjects to keep memory overhead near zero.
        let is_decoy = index
            .read()
            .map(|idx| idx.match_path(&converted).is_some())
            .unwrap_or(false);
        if is_decoy {
            if let Ok(file_obj) = parser.try_parse::<u64>("FileObject") {
                if let Ok(mut map) = file_objects.lock() {
                    if map.len() >= MAX_TRACKED_FILE_OBJECTS {
                        map.clear();
                    }
                    map.insert(
                        file_obj,
                        TrackedFileObject {
                            dos_path: converted.clone(),
                            opener_pid: pid,
                            recorded_at: std::time::Instant::now(),
                        },
                    );
                }
            }
        }
        converted
    } else {
        let Ok(file_obj) = parser.try_parse::<u64>("FileObject") else {
            return;
        };
        let Ok(mut map) = file_objects.lock() else {
            return;
        };
        let Some(cached) = map.get(&file_obj) else {
            return;
        };
        if !is_valid_cached_file_object(cached.opener_pid, pid, cached.recorded_at.elapsed()) {
            // Stale or recycled FileObject handle from a different PID — evict and ignore.
            map.remove(&file_obj);
            return;
        }
        cached.dos_path.clone()
    };

    let decoy_id = {
        let Ok(idx) = index.read() else {
            return;
        };
        let Some(id) = idx.match_path(&dos_path) else {
            return;
        };
        id.to_string()
    };

    let info = resolve_process_info(pid);
    if let Err(err) = responder.handle_decoy_hit(&info, &decoy_id) {
        tracing::error!(pid, decoy = %decoy_id, %err, "failed to handle decoy hit");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoy_path_index_matches_case_insensitive_and_extended_paths() {
        let mut idx = DecoyPathIndex::default();
        idx.insert(
            r"C:\Users\Alice\Documents\passwords.txt",
            "documents-passwords",
        );
        assert_eq!(
            idx.match_path(r"\\?\c:/users/alice/documents/PASSWORDS.TXT"),
            Some("documents-passwords")
        );
        assert_eq!(idx.match_path(r"C:\Users\Alice\Documents\notes.txt"), None);
    }

    #[test]
    fn device_path_map_converts_nt_volume_prefix() {
        let map = DevicePathMap {
            prefixes: vec![
                (r"\device\harddiskvolume10".to_string(), "D:".to_string()),
                (r"\device\harddiskvolume1".to_string(), "C:".to_string()),
            ],
        };
        assert_eq!(
            map.to_dos_path(r"\Device\HarddiskVolume10\Games\file.dat"),
            r"D:\Games\file.dat"
        );
        assert_eq!(
            map.to_dos_path(r"\Device\HarddiskVolume1\Users\Alice\passwords.txt"),
            r"C:\Users\Alice\passwords.txt"
        );
    }

    #[test]
    fn stale_etw_recovery_requires_singleton_and_already_exists_error() {
        let already_exist = TraceError::EtwNativeError(EvntraceNativeError::AlreadyExist);
        assert!(should_recover_stale_etw_session(true, &already_exist));
        // Never stop a session when we don't hold the singleton mutex!
        assert!(!should_recover_stale_etw_session(false, &already_exist));
        // Don't stop on unrelated ferrisetw error variants.
        assert!(!should_recover_stale_etw_session(
            true,
            &TraceError::InvalidTraceName
        ));
        assert!(!should_recover_stale_etw_session(
            true,
            &TraceError::EtwNativeError(EvntraceNativeError::InvalidHandle)
        ));
        assert!(!should_recover_stale_etw_session(
            true,
            &TraceError::EtwNativeError(EvntraceNativeError::IoError(
                std::io::Error::from_raw_os_error(5)
            ))
        ));
    }

    #[test]
    fn file_object_cache_rejects_mismatched_pid_or_expired_entry() {
        assert!(is_valid_cached_file_object(
            1234,
            1234,
            std::time::Duration::from_secs(1)
        ));
        assert!(!is_valid_cached_file_object(
            1234,
            9999,
            std::time::Duration::from_secs(1)
        ));
        assert!(!is_valid_cached_file_object(
            1234,
            1234,
            FILE_OBJECT_TTL + std::time::Duration::from_secs(1)
        ));
    }
}
