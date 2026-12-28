//! ETW file monitoring powered by `ferrisetw` (`Microsoft-Windows-Kernel-File`).
//!
//! Monitors file create/open events matching active decoy paths loaded via `fypos-core`
//! and forwards hits to [`crate::responder::Responder`].
//!
//! Performance notes:
//! - Subscribes ONLY to `FILENAME | CREATE | CREATE_NEW_FILE` (NOT `READ`, which fires on
//!   every `ReadFile` across Windows and burns CPU even when idle).
//! - Applies a kernel-mode `EventFilter::ByEventIds([12, 30])` (with fallback if unsupported)
//!   so non-open events never wake the consumer thread.
//! - Drops `pid == self_pid`, `pid == 0`, `pid == 4`, and `armed_count == 0` at the top of
//!   the callback before any lock, schema lookup, or heap allocation.
//! - Uses a zero-allocation UTF-16LE basename pre-filter on `EVENT_ID_CREATE` /
//!   `EVENT_ID_CREATE_NEW_FILE` so >99.9% of OS file opens are rejected without calling
//!   `SchemaLocator`, `Parser`, or allocating a `String`.

use anyhow::{anyhow, Result};
use ferrisetw::native::EvntraceNativeError;
use ferrisetw::parser::Parser;
use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{TraceError, TraceProperties, UserTrace};
use ferrisetw::EventRecord;
use fypos_core::DecoyManifest;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::responder::{resolve_process_info, Responder};

/// `Microsoft-Windows-Kernel-File` provider GUID.
const KERNEL_FILE_PROVIDER_GUID: &str = "EDD08927-9CC4-4E65-B970-C2560FB5C289";
/// Keywords: KERNEL_FILE_KEYWORD_FILENAME (0x10) | CREATE (0x80) | CREATE_NEW_FILE (0x1000).
/// Deliberately excludes KERNEL_FILE_KEYWORD_READ (0x100): every readable handle is obtained
/// through IRP_MJ_CREATE (event 12), and READ floods user mode on an idle OS.
const KERNEL_FILE_KEYWORDS: u64 = 0x10 | 0x80 | 0x1000;

/// Event IDs emitted by `Microsoft-Windows-Kernel-File` for file open/create.
const EVENT_ID_CREATE: u16 = 12;
const EVENT_ID_CREATE_NEW_FILE: u16 = 30;

pub(crate) const TRACE_SESSION_NAME: &str = "FYPOS-FileMonitor";

/// Sentinel indicating `CreatePathOffsets` has not yet inspected the schema.
const OFFSET_UNINITIALIZED: usize = usize::MAX - 1;
/// Sentinel indicating the field is not at a fixed offset; fall back to `ferrisetw::Parser`.
const OFFSET_USE_PARSER: usize = usize::MAX;

/// Cached fixed byte offsets for the trailing null-terminated UTF-16LE `FileName` field
/// in `Microsoft-Windows-Kernel-File` CREATE (12) / CREATE_NEW_FILE (30) events.
struct CreatePathOffsets {
    create_64: AtomicUsize,
    create_32: AtomicUsize,
    create_new_64: AtomicUsize,
    create_new_32: AtomicUsize,
}

impl Default for CreatePathOffsets {
    fn default() -> Self {
        Self {
            create_64: AtomicUsize::new(OFFSET_UNINITIALIZED),
            create_32: AtomicUsize::new(OFFSET_UNINITIALIZED),
            create_new_64: AtomicUsize::new(OFFSET_UNINITIALIZED),
            create_new_32: AtomicUsize::new(OFFSET_UNINITIALIZED),
        }
    }
}

impl CreatePathOffsets {
    fn slot(&self, event_id: u16, is_64bit: bool) -> Option<&AtomicUsize> {
        match (event_id, is_64bit) {
            (EVENT_ID_CREATE, true) => Some(&self.create_64),
            (EVENT_ID_CREATE, false) => Some(&self.create_32),
            (EVENT_ID_CREATE_NEW_FILE, true) => Some(&self.create_new_64),
            (EVENT_ID_CREATE_NEW_FILE, false) => Some(&self.create_new_32),
            _ => None,
        }
    }
}

/// Optional runtime counters for diagnostics (updated atomically, never logged per event).
#[derive(Default)]
pub struct EtwStats {
    pub dropped_self_events: AtomicU64,
    pub fast_rejected_events: AtomicU64,
    pub matched_events: AtomicU64,
}

/// Lookup table mapping lowercase normalized decoy paths to their decoy ID,
/// plus a lowercase basename set used by the zero-allocation ETW pre-filter.
#[derive(Debug, Clone, Default)]
pub struct DecoyPathIndex {
    entries: HashMap<String, String>,
    basenames: HashSet<String>,
    has_non_ascii_basename: bool,
}

impl DecoyPathIndex {
    /// Build an index from all files recorded in `DecoyManifest`.
    pub fn from_manifest(manifest: &DecoyManifest) -> Self {
        let mut idx = Self {
            entries: HashMap::with_capacity(manifest.files.len()),
            basenames: HashSet::with_capacity(manifest.files.len()),
            has_non_ascii_basename: false,
        };
        for planted in manifest.files.values() {
            idx.insert(&planted.path, planted.decoy_id.clone());
        }
        idx
    }

    /// Add an explicit decoy path (used by `--test-fire` and unit tests).
    pub fn insert(&mut self, path: impl AsRef<str>, decoy_id: impl Into<String>) {
        let key = normalize_path_key(path.as_ref());
        let base = key.rsplit('\\').next().unwrap_or(&key);
        if !base.is_empty() {
            if !base.is_ascii() {
                self.has_non_ascii_basename = true;
            }
            self.basenames.insert(base.to_string());
        }
        self.entries.insert(key, decoy_id.into());
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Fast basename check against raw UTF-16LE `FileName` bytes with zero heap allocation.
    /// Returns `true` if the event might match a decoy and should proceed to full decoding.
    pub fn may_match_utf16_path(&self, utf16_bytes: &[u8]) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        if self.has_non_ascii_basename {
            return true;
        }
        let Some(base_u16) = extract_utf16_basename(utf16_bytes) else {
            return false;
        };
        if base_u16.is_empty() {
            return false;
        }
        let mut stack_buf = [0u8; 256];
        if base_u16.len() > stack_buf.len() * 2 {
            // Very long filename — fall through to full decode.
            return true;
        }
        let mut len = 0usize;
        for chunk in base_u16.chunks_exact(2) {
            let cu = u16::from_le_bytes([chunk[0], chunk[1]]);
            if cu == 0 {
                break;
            }
            if cu > 0x7F {
                // Non-ASCII filename cannot match an ASCII-only basename set.
                return false;
            }
            stack_buf[len] = (cu as u8).to_ascii_lowercase();
            len += 1;
        }
        if len == 0 {
            return false;
        }
        if let Ok(base_str) = std::str::from_utf8(&stack_buf[..len]) {
            self.basenames.contains(base_str)
        } else {
            true
        }
    }

    /// Return the decoy ID if `path` matches a tracked decoy file.
    pub fn match_path(&self, path: &str) -> Option<&str> {
        let key = normalize_path_key(path);
        self.entries.get(&key).map(String::as_str)
    }
}

/// Extract the UTF-16LE byte slice of the basename (after the last `\` or `/`,
/// stopping at the first NUL code unit).
fn extract_utf16_basename(bytes: &[u8]) -> Option<&[u8]> {
    let even_len = bytes.len() & !1;
    let mut end = even_len;
    let mut last_sep: Option<usize> = None;
    let mut i = 0usize;
    while i < even_len {
        let cu = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        if cu == 0 {
            end = i;
            break;
        }
        if cu == (b'\\' as u16) || cu == (b'/' as u16) {
            last_sep = Some(i + 2);
        }
        i += 2;
    }
    let start = last_sep.unwrap_or(0);
    if start > end {
        return None;
    }
    Some(&bytes[start..end])
}

/// Decode a null-terminated UTF-16LE byte slice into a `String`.
fn decode_utf16le_nul(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let cu = u16::from_le_bytes([chunk[0], chunk[1]]);
        if cu == 0 {
            break;
        }
        units.push(cu);
    }
    String::from_utf16_lossy(&units)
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
                prefixes.push((device.to_string(), format!("{letter}:")));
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
        let raw_bytes = raw.as_bytes();
        for (device, drive) in &self.prefixes {
            let dlen = device.len();
            if raw_bytes.len() >= dlen && raw_bytes[..dlen].eq_ignore_ascii_case(device.as_bytes())
            {
                let tail = &raw[dlen..];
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
pub(crate) fn stop_etw_session_by_name(session_name: &str) -> Result<()> {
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
pub(crate) fn stop_etw_session_by_name(_session_name: &str) -> Result<()> {
    Ok(())
}

/// Fast pure predicate: should this ETW event be dropped immediately before any work?
pub fn should_drop_etw_event_early(
    event_pid: u32,
    self_pid: u32,
    event_id: u16,
    armed_count: usize,
) -> bool {
    if event_pid == self_pid || event_pid == 0 || event_pid == 4 {
        return true;
    }
    if event_id != EVENT_ID_CREATE && event_id != EVENT_ID_CREATE_NEW_FILE {
        return true;
    }
    armed_count == 0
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
        armed_count: Arc<AtomicUsize>,
        responder: Arc<Responder>,
        holds_singleton: bool,
    ) -> Result<Self> {
        let stats = Arc::new(EtwStats::default());
        match Self::start_inner(
            Arc::clone(&index),
            Arc::clone(&armed_count),
            Arc::clone(&responder),
            Arc::clone(&stats),
            true,
        ) {
            Ok(monitor) => Ok(monitor),
            Err(first_err) => {
                if should_recover_stale_etw_session(holds_singleton, &first_err) {
                    tracing::warn!(
                        session = TRACE_SESSION_NAME,
                        error = ?first_err,
                        "stale ETW session detected while holding singleton mutex; stopping and retrying once"
                    );
                    eprintln!(
                        "[FYPOS WARN] Stale ETW session '{TRACE_SESSION_NAME}' detected; stopping and retrying..."
                    );
                    stop_etw_session_by_name(TRACE_SESSION_NAME)?;
                    return Self::start_inner(index, armed_count, responder, stats, true).map_err(
                        |e| {
                            anyhow!(
                                "failed to start ETW session '{TRACE_SESSION_NAME}' after recovery: {e:?}"
                            )
                        },
                    );
                }

                // If kernel-side EventFilter::ByEventIds was rejected on an older Windows build,
                // retry once without the filter (user-mode early-drop still keeps overhead low).
                tracing::warn!(
                    session = TRACE_SESSION_NAME,
                    error = ?first_err,
                    "ETW start with EventFilter failed; retrying without kernel event-ID filter"
                );
                let _ = stop_etw_session_by_name(TRACE_SESSION_NAME);
                Self::start_inner(index, armed_count, responder, stats, false).map_err(|e| {
                    anyhow!(
                        "failed to start ETW session '{TRACE_SESSION_NAME}': {e:?} (initial with filter: {first_err:?})"
                    )
                })
            }
        }
    }

    fn start_inner(
        index: Arc<RwLock<DecoyPathIndex>>,
        armed_count: Arc<AtomicUsize>,
        responder: Arc<Responder>,
        stats: Arc<EtwStats>,
        use_event_id_filter: bool,
    ) -> std::result::Result<Self, TraceError> {
        let device_map = Arc::new(DevicePathMap::from_system());
        let offsets = Arc::new(CreatePathOffsets::default());
        let self_pid = std::process::id();

        let mut builder = Provider::by_guid(KERNEL_FILE_PROVIDER_GUID)
            .any(KERNEL_FILE_KEYWORDS)
            .level(4);

        if use_event_id_filter {
            builder = builder.add_filter(EventFilter::ByEventIds(vec![
                EVENT_ID_CREATE,
                EVENT_ID_CREATE_NEW_FILE,
            ]));
        }

        let provider = builder
            .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
                handle_etw_event(
                    record,
                    locator,
                    self_pid,
                    &index,
                    &armed_count,
                    &device_map,
                    &offsets,
                    &stats,
                    &responder,
                );
            })
            .build();

        let trace_props = TraceProperties {
            buffer_size: 128,
            min_buffer: 4,
            max_buffer: 32,
            flush_timer: Duration::from_secs(2),
            ..TraceProperties::default()
        };

        let trace = UserTrace::new()
            .named(TRACE_SESSION_NAME.to_string())
            .set_trace_properties(trace_props)
            .enable(provider)
            .start_and_process()?;

        tracing::info!(
            session = TRACE_SESSION_NAME,
            event_id_filter = use_event_id_filter,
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

/// Inspect the cached schema once per `(event_id, pointer_size)` to learn whether
/// `OpenPath` / `FileName` is the trailing UTF-16LE string at a known fixed offset.
#[cfg(windows)]
fn resolve_filename_offset(
    record: &EventRecord,
    locator: &SchemaLocator,
    offsets: &CreatePathOffsets,
) -> usize {
    let raw_ptr = record as *const EventRecord as *const windows::Win32::System::Diagnostics::Etw::EVENT_RECORD;
    let is_64bit = unsafe { ((*raw_ptr).EventHeader.Flags & 0x0020) == 0 }; // !EVENT_HEADER_FLAG_32_BIT_HEADER
    let Some(slot) = offsets.slot(record.event_id(), is_64bit) else {
        return OFFSET_USE_PARSER;
    };
    let cached = slot.load(Ordering::Relaxed);
    if cached != OFFSET_UNINITIALIZED {
        return cached;
    }

    // Standard Microsoft-Windows-Kernel-File CREATE (12) / CREATE_NEW_FILE (30) layout:
    //   Irp (ptr) + FileObject (ptr) + TTID (u32) + CreateOptions (u32)
    //   + FileAttributes (u32) + ShareAccess (u32) + OpenPath (NUL-terminated UTF-16LE)
    // Verify via ferrisetw::Parser once that the bytes at the candidate offset match
    // the schema's parsed "FileName" string before trusting the fast path.
    let candidate = if is_64bit { 8 + 8 + 4 + 4 + 4 + 4 } else { 4 + 4 + 4 + 4 + 4 + 4 };
    let mut verified = OFFSET_USE_PARSER;
    if let Ok(schema) = locator.event_schema(record) {
        let parser = Parser::create(record, &schema);
        if let Ok(parsed_name) = parser.try_parse::<String>("FileName") {
            let user_bytes = unsafe {
                let r = &*raw_ptr;
                std::slice::from_raw_parts(r.UserData as *const u8, r.UserDataLength as usize)
            };
            if user_bytes.len() > candidate {
                let decoded = decode_utf16le_nul(&user_bytes[candidate..]);
                if decoded == parsed_name {
                    verified = candidate;
                }
            }
        }
    }
    slot.store(verified, Ordering::Relaxed);
    verified
}

#[cfg(not(windows))]
fn resolve_filename_offset(
    _record: &EventRecord,
    _locator: &SchemaLocator,
    _offsets: &CreatePathOffsets,
) -> usize {
    OFFSET_USE_PARSER
}

#[allow(clippy::too_many_arguments)]
fn handle_etw_event(
    record: &EventRecord,
    locator: &SchemaLocator,
    self_pid: u32,
    index: &RwLock<DecoyPathIndex>,
    armed_count: &AtomicUsize,
    device_map: &DevicePathMap,
    offsets: &CreatePathOffsets,
    stats: &EtwStats,
    responder: &Responder,
) {
    // 1. Ultra-cheap early exit: drop FYPOS's own events, kernel PIDs, non-CREATE events,
    //    and everything when no decoys are armed — before ANY lock, schema, or allocation.
    let pid = record.process_id();
    let event_id = record.event_id();
    if pid == self_pid {
        stats.dropped_self_events.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if should_drop_etw_event_early(pid, self_pid, event_id, armed_count.load(Ordering::Relaxed)) {
        return;
    }

    // 2. Fast zero-allocation basename pre-filter directly against the raw UTF-16LE buffer.
    let offset = resolve_filename_offset(record, locator, offsets);
    let dos_path = if offset != OFFSET_USE_PARSER {
        #[cfg(windows)]
        let user_bytes = unsafe {
            let raw_ptr = record as *const EventRecord
                as *const windows::Win32::System::Diagnostics::Etw::EVENT_RECORD;
            let r = &*raw_ptr;
            std::slice::from_raw_parts(r.UserData as *const u8, r.UserDataLength as usize)
        };
        #[cfg(not(windows))]
        let user_bytes: &[u8] = &[];

        if user_bytes.len() <= offset {
            return;
        }
        let path_bytes = &user_bytes[offset..];
        let maybe_match = index
            .read()
            .map(|idx| idx.may_match_utf16_path(path_bytes))
            .unwrap_or(false);
        if !maybe_match {
            stats.fast_rejected_events.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let raw_name = decode_utf16le_nul(path_bytes);
        device_map.to_dos_path(&raw_name)
    } else {
        let Ok(schema) = locator.event_schema(record) else {
            return;
        };
        let parser = Parser::create(record, &schema);
        let Ok(raw_name) = parser.try_parse::<String>("FileName") else {
            return;
        };
        device_map.to_dos_path(&raw_name)
    };

    // 3. Exact full-path match against the decoy manifest index.
    let decoy_id = {
        let Ok(idx) = index.read() else {
            return;
        };
        let Some(id) = idx.match_path(&dos_path) else {
            return;
        };
        id.to_string()
    };

    stats.matched_events.fetch_add(1, Ordering::Relaxed);
    let info = resolve_process_info(pid);
    if let Err(err) = responder.handle_decoy_hit(&info, &decoy_id) {
        tracing::error!(pid, decoy = %decoy_id, %err, "failed to handle decoy hit");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16le_nul(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(|cu| cu.to_le_bytes())
            .collect()
    }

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
    fn utf16_basename_prefilter_rejects_unrelated_and_keeps_candidates() {
        let mut idx = DecoyPathIndex::default();
        idx.insert(
            r"C:\Users\Alice\Documents\passwords.txt",
            "documents-passwords",
        );
        assert!(!idx.may_match_utf16_path(&utf16le_nul(r"\Device\HarddiskVolume3\Windows\System32\ntdll.dll")));
        assert!(!idx.may_match_utf16_path(&utf16le_nul(r"\Device\HarddiskVolume3\Users\Alice\notes.txt")));
        assert!(idx.may_match_utf16_path(&utf16le_nul(r"\Device\HarddiskVolume3\Users\Alice\Documents\PASSWORDS.TXT")));
        assert!(idx.may_match_utf16_path(&utf16le_nul(r"C:/other/passwords.txt")));
        // Non-ASCII basename cannot match ASCII-only index.
        assert!(!idx.may_match_utf16_path(&utf16le_nul(r"C:\Users\Alice\pässwords.txt")));

        // When index holds a non-ASCII basename, pre-filter conservatively passes through.
        idx.insert(r"C:\Users\Alice\däcoy.txt", "non-ascii");
        assert!(idx.may_match_utf16_path(&utf16le_nul(r"C:\Users\Alice\anything.txt")));
    }

    #[test]
    fn early_drop_filters_self_kernel_non_create_and_zero_decoys() {
        assert!(should_drop_etw_event_early(500, 500, EVENT_ID_CREATE, 10));
        assert!(should_drop_etw_event_early(0, 500, EVENT_ID_CREATE, 10));
        assert!(should_drop_etw_event_early(4, 500, EVENT_ID_CREATE, 10));
        assert!(should_drop_etw_event_early(1234, 500, 15, 10)); // READ
        assert!(should_drop_etw_event_early(1234, 500, 14, 10)); // CLOSE
        assert!(should_drop_etw_event_early(1234, 500, EVENT_ID_CREATE, 0));
        assert!(!should_drop_etw_event_early(1234, 500, EVENT_ID_CREATE, 1));
        assert!(!should_drop_etw_event_early(1234, 500, EVENT_ID_CREATE_NEW_FILE, 1));
    }

    #[test]
    fn device_path_map_converts_nt_volume_prefix() {
        let map = DevicePathMap {
            prefixes: vec![
                (r"\Device\HarddiskVolume10".to_string(), "D:".to_string()),
                (r"\Device\HarddiskVolume1".to_string(), "C:".to_string()),
            ],
        };
        assert_eq!(
            map.to_dos_path(r"\device\harddiskvolume10\Games\file.dat"),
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
}
