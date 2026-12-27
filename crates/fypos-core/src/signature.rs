//! Authenticode signature verification (embedded PKCS#7 and Windows catalog `.cat` files)
//! and publisher signer extraction via Win32 APIs, cached by path and file change metadata.
//!
//! Uses `WinVerifyTrust` with offline / cache-only revocation checks to stay fast and safe in
//! hot ETW paths, and falls back to `CryptCATAdmin*` for catalog-signed inbox Windows binaries
//! such as `conhost.exe`, `svchost.exe`, `csrss.exe`, `lsass.exe`, and `explorer.exe`.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

/// Maximum cached signature results to keep memory usage bounded.
const MAX_SIGNATURE_CACHE_ENTRIES: usize = 4096;

/// How a binary's signature was verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureKind {
    /// Embedded PKCS#7 Authenticode signature inside the PE file itself.
    Embedded,
    /// Detached Windows security catalog (`.cat`) signature verified via `CryptCATAdmin`.
    Catalog,
    /// Verification ran cleanly, and the binary is unsigned or has a bad/untrusted signature.
    None,
    /// Verification could not run (e.g. I/O, access denied, or catalog API error).
    Error,
}

impl SignatureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Embedded => "embedded",
            Self::Catalog => "catalog",
            Self::None => "none",
            Self::Error => "error",
        }
    }
}

/// Result of inspecting a binary's Authenticode signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureInfo {
    /// True iff `WinVerifyTrust` returned `ERROR_SUCCESS` (0).
    pub is_valid: bool,
    /// Signer publisher simple display name extracted from the embedded or catalog PKCS#7.
    pub signer: Option<String>,
    /// Raw status returned by `WinVerifyTrust` (`0` = valid).
    pub verify_status: i32,
    /// Whether the signature was embedded, catalog-based, absent/invalid, or errored.
    pub kind: SignatureKind,
    /// Non-`None` when verification could not run due to an operational error
    /// (distinct from an unsigned or invalid signature).
    pub error: Option<String>,
}

impl SignatureInfo {
    pub fn unsigned(status: i32) -> Self {
        Self {
            is_valid: false,
            signer: None,
            verify_status: status,
            kind: SignatureKind::None,
            error: None,
        }
    }

    pub fn verify_error(status: i32, message: impl Into<String>) -> Self {
        Self {
            is_valid: false,
            signer: None,
            verify_status: status,
            kind: SignatureKind::Error,
            error: Some(message.into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SignatureCacheKey {
    norm_path: String,
    file_size: u64,
    last_write_time: u64,
    change_time: u64,
}

static SIGNATURE_CACHE: OnceLock<Mutex<HashMap<SignatureCacheKey, SignatureInfo>>> =
    OnceLock::new();

fn cache() -> &'static Mutex<HashMap<SignatureCacheKey, SignatureInfo>> {
    SIGNATURE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Verify an executable's Authenticode signature (embedded first, then Windows catalog),
/// returning cached results keyed by `(normalized path, size, last_write_time, change_time)`.
///
/// Only treat `signer` as trusted when `is_valid == true`.
#[cfg(windows)]
pub fn verify_authenticode(path: &Path) -> SignatureInfo {
    let key = cache_key_for(path);
    if let Some(ref k) = key {
        if let Ok(guard) = cache().lock() {
            if let Some(hit) = guard.get(k) {
                return hit.clone();
            }
        }
    }

    let info = verify_authenticode_uncached(path);

    // Do not cache transient operational errors so a subsequent check can retry.
    if info.kind != SignatureKind::Error {
        if let Some(k) = key {
            if let Ok(mut guard) = cache().lock() {
                if guard.len() >= MAX_SIGNATURE_CACHE_ENTRIES {
                    guard.clear();
                }
                guard.insert(k, info.clone());
            }
        }
    }

    info
}

#[cfg(not(windows))]
pub fn verify_authenticode(_path: &Path) -> SignatureInfo {
    SignatureInfo::unsigned(-1)
}

#[cfg(windows)]
fn cache_key_for(path: &Path) -> Option<SignatureCacheKey> {
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        FileBasicInfo, GetFileInformationByHandleEx, FILE_BASIC_INFO,
    };

    let meta = std::fs::metadata(path).ok()?;
    let norm_path = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    let change_time = std::fs::File::open(path)
        .ok()
        .and_then(|f| {
            let mut basic = FILE_BASIC_INFO::default();
            let ok = unsafe {
                GetFileInformationByHandleEx(
                    HANDLE(f.as_raw_handle()),
                    FileBasicInfo,
                    (&mut basic as *mut FILE_BASIC_INFO).cast(),
                    std::mem::size_of::<FILE_BASIC_INFO>() as u32,
                )
            };
            if ok.is_ok() {
                Some(basic.ChangeTime as u64)
            } else {
                None
            }
        })
        .unwrap_or(meta.last_write_time());

    Some(SignatureCacheKey {
        norm_path,
        file_size: meta.file_size(),
        last_write_time: meta.last_write_time(),
        change_time,
    })
}

#[cfg(windows)]
fn verify_authenticode_uncached(path: &Path) -> SignatureInfo {
    if !path.exists() {
        return SignatureInfo::verify_error(-1, format!("file does not exist: {}", path.display()));
    }

    let wide_path: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // 1. Try embedded PKCS#7 Authenticode signature first.
    let embedded_status = win_verify_trust_file(&wide_path);
    if embedded_status == 0 {
        let signer = extract_signer_name(&wide_path, true);
        return SignatureInfo {
            is_valid: true,
            signer,
            verify_status: 0,
            kind: SignatureKind::Embedded,
            error: None,
        };
    }

    // Standard HRESULTs returned when a PE has no embedded signature (normal for catalog-signed
    // Windows system files). Any other failure like TRUST_E_BAD_DIGEST (0x80096010) is a real
    // bad/tampered embedded signature and must NOT be hidden by a catalog fallback.
    const TRUST_E_NOSIGNATURE: i32 = 0x800B0100u32 as i32;
    const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B0003u32 as i32;
    const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B0001u32 as i32;
    const CRYPT_E_FILE_ERROR: i32 = 0x80092003u32 as i32;

    if embedded_status == CRYPT_E_FILE_ERROR {
        return SignatureInfo::verify_error(
            embedded_status,
            format!("WinVerifyTrust could not read file (0x{embedded_status:08X})"),
        );
    }

    if !matches!(
        embedded_status,
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN
    ) {
        return SignatureInfo::unsigned(embedded_status);
    }

    // 2. Fall back to Windows security catalog verification (CryptCATAdmin*).
    verify_catalog_signature(path, &wide_path, embedded_status)
}

#[cfg(windows)]
fn verify_catalog_signature(path: &Path, wide_path: &[u16], fallback_status: i32) -> SignatureInfo {
    use std::os::windows::io::AsRawHandle;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{GetLastError, HANDLE};
    use windows::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
        CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
    };
    use windows::Win32::Security::WinTrust::DRIVER_ACTION_VERIFY;

    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(err) => {
            return SignatureInfo::verify_error(
                err.raw_os_error().unwrap_or(-1),
                format!("failed to open file for catalog verification: {err}"),
            );
        }
    };
    let hfile = HANDLE(file.as_raw_handle());

    // Try SHA256 then SHA1, and both default (NULL) subsystem and DRIVER_ACTION_VERIFY.
    // Note: in `windows-rs 0.58`, `CryptCATAdminEnumCatalogFromHash` accepts `None` for the
    // first call and passes `prev_cat` to continue iteration (or stops cleanly).
    let attempts: [(Option<windows::core::GUID>, &str); 4] = [
        (None, "SHA256\0"),
        (Some(DRIVER_ACTION_VERIFY), "SHA256\0"),
        (None, "SHA1\0"),
        (Some(DRIVER_ACTION_VERIFY), "SHA1\0"),
    ];

    let mut last_error: Option<(i32, String)> = None;
    let mut found_any_catalog = false;
    let mut last_bad_status = fallback_status;

    for (subsystem_opt, algo_str) in attempts {
        let algo: Vec<u16> = algo_str.encode_utf16().collect();
        let mut cat_admin: isize = 0;
        let acquired = unsafe {
            CryptCATAdminAcquireContext2(
                &mut cat_admin,
                subsystem_opt.as_ref().map(|g| g as *const _),
                PCWSTR(algo.as_ptr()),
                None,
                0,
            )
        };
        if acquired.is_err() || cat_admin == 0 {
            let code = unsafe { GetLastError().0 as i32 };
            last_error = Some((
                code,
                format!("CryptCATAdminAcquireContext2({algo_str}) failed (error {code})"),
            ));
            continue;
        }

        let attempt_res = (|| -> Result<Option<SignatureInfo>, (i32, String)> {
            let mut hash_len = 0u32;
            let _ = unsafe {
                CryptCATAdminCalcHashFromFileHandle2(cat_admin, hfile, &mut hash_len, None, 0)
            };
            if hash_len == 0 || hash_len > 256 {
                let code = unsafe { GetLastError().0 as i32 };
                return Err((
                    code,
                    format!("CryptCATAdminCalcHashFromFileHandle2 sizing failed (error {code})"),
                ));
            }

            let mut hash = vec![0u8; hash_len as usize];
            if unsafe {
                CryptCATAdminCalcHashFromFileHandle2(
                    cat_admin,
                    hfile,
                    &mut hash_len,
                    Some(hash.as_mut_ptr()),
                    0,
                )
            }
            .is_err()
            {
                let code = unsafe { GetLastError().0 as i32 };
                return Err((
                    code,
                    format!("CryptCATAdminCalcHashFromFileHandle2 failed (error {code})"),
                ));
            }
            hash.truncate(hash_len as usize);

            let member_tag_str: String = hash.iter().map(|b| format!("{b:02X}")).collect();
            let member_tag_w: Vec<u16> = member_tag_str
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();

            let mut prev_cat: isize = 0;
            loop {
                let cat_ctx = unsafe {
                    CryptCATAdminEnumCatalogFromHash(cat_admin, &hash, 0, Some(&mut prev_cat))
                };
                if cat_ctx == 0 {
                    break;
                }
                found_any_catalog = true;

                let mut cat_info = CATALOG_INFO {
                    cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
                    ..Default::default()
                };
                if unsafe { CryptCATCatalogInfoFromContext(cat_ctx, &mut cat_info, 0) }.is_ok() {
                    let status = win_verify_trust_catalog(
                        wide_path,
                        hfile,
                        &cat_info.wszCatalogFile,
                        &member_tag_w,
                        &hash,
                        cat_admin,
                    );
                    if status == 0 {
                        let cat_path_len = cat_info
                            .wszCatalogFile
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(cat_info.wszCatalogFile.len());
                        let cat_path_w = &cat_info.wszCatalogFile
                            [..=cat_path_len.min(cat_info.wszCatalogFile.len().saturating_sub(1))];
                        let signer = extract_signer_name(cat_path_w, false);
                        unsafe {
                            let _ = CryptCATAdminReleaseCatalogContext(cat_admin, cat_ctx, 0);
                        }
                        return Ok(Some(SignatureInfo {
                            is_valid: true,
                            signer,
                            verify_status: 0,
                            kind: SignatureKind::Catalog,
                            error: None,
                        }));
                    }
                    last_bad_status = status;
                }
                prev_cat = cat_ctx;
            }

            if prev_cat != 0 {
                unsafe {
                    let _ = CryptCATAdminReleaseCatalogContext(cat_admin, prev_cat, 0);
                }
            }
            Ok(None)
        })();

        unsafe {
            let _ = CryptCATAdminReleaseContext(cat_admin, 0);
        }

        match attempt_res {
            Ok(Some(valid)) => return valid,
            Ok(None) => {}
            Err(err) => last_error = Some(err),
        }
    }

    if found_any_catalog {
        SignatureInfo::unsigned(last_bad_status)
    } else if let Some((code, msg)) = last_error {
        SignatureInfo::verify_error(code, msg)
    } else {
        SignatureInfo::unsigned(fallback_status)
    }
}

#[cfg(windows)]
fn win_verify_trust_file(wide_path: &[u16]) -> i32 {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HANDLE, HWND};
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_DATA_UICONTEXT, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE,
        WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR::from_raw(wide_path.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    let mut trust_data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: HANDLE::default(),
        pwszURLReference: windows::core::PWSTR::null(),
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwUIContext: WINTRUST_DATA_UICONTEXT(0),
        pSignatureSettings: std::ptr::null_mut(),
    };

    let mut policy_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut policy_guid,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        )
    };

    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            HWND::default(),
            &mut policy_guid,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        );
    }

    status
}

#[cfg(windows)]
fn win_verify_trust_catalog(
    member_path_w: &[u16],
    member_handle: windows::Win32::Foundation::HANDLE,
    catalog_path_w: &[u16],
    member_tag_w: &[u16],
    hash: &[u8],
    cat_admin: isize,
) -> i32 {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HANDLE, HWND};
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
        WINTRUST_DATA_0, WINTRUST_DATA_UICONTEXT, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
        WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    let mut cat_info = WINTRUST_CATALOG_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
        dwCatalogVersion: 0,
        pcwszCatalogFilePath: PCWSTR::from_raw(catalog_path_w.as_ptr()),
        pcwszMemberTag: PCWSTR::from_raw(member_tag_w.as_ptr()),
        pcwszMemberFilePath: PCWSTR::from_raw(member_path_w.as_ptr()),
        hMemberFile: member_handle,
        pbCalculatedFileHash: hash.as_ptr() as *mut u8,
        cbCalculatedFileHash: hash.len() as u32,
        pcCatalogContext: std::ptr::null_mut(),
        hCatAdmin: cat_admin,
    };

    let mut trust_data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_CATALOG,
        Anonymous: WINTRUST_DATA_0 {
            pCatalog: &mut cat_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: HANDLE::default(),
        pwszURLReference: windows::core::PWSTR::null(),
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwUIContext: WINTRUST_DATA_UICONTEXT(0),
        pSignatureSettings: std::ptr::null_mut(),
    };

    let mut policy_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut policy_guid,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        )
    };

    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            HWND::default(),
            &mut policy_guid,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        );
    }

    status
}

#[cfg(windows)]
fn extract_signer_name(wide_path: &[u16], embedded: bool) -> Option<String> {
    use windows::Win32::Security::Cryptography::{
        CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW,
        CryptMsgClose, CryptMsgGetParam, CryptQueryObject, CERT_FIND_SUBJECT_CERT, CERT_INFO,
        CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY,
        CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO, CMSG_SIGNER_INFO_PARAM, HCERTSTORE,
        PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };

    let content_flag = if embedded {
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED
    } else {
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED
    };

    let mut encoding = windows::Win32::Security::Cryptography::CERT_QUERY_ENCODING_TYPE(0);
    let mut content_type = windows::Win32::Security::Cryptography::CERT_QUERY_CONTENT_TYPE(0);
    let mut format_type = windows::Win32::Security::Cryptography::CERT_QUERY_FORMAT_TYPE(0);
    let mut store = HCERTSTORE::default();
    let mut msg: *mut std::ffi::c_void = std::ptr::null_mut();

    let query_ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide_path.as_ptr().cast(),
            content_flag,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            Some(&mut encoding),
            Some(&mut content_type),
            Some(&mut format_type),
            Some(&mut store),
            Some(&mut msg),
            None,
        )
    };
    if query_ok.is_err() || msg.is_null() || store.is_invalid() {
        if !msg.is_null() {
            unsafe {
                let _ = CryptMsgClose(Some(msg));
            }
        }
        if !store.is_invalid() {
            unsafe {
                let _ = CertCloseStore(store, 0);
            }
        }
        return None;
    }

    let result = (|| -> Option<String> {
        let mut signer_info_size = 0u32;
        unsafe {
            CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, None, &mut signer_info_size).ok()?;
        }
        if signer_info_size < std::mem::size_of::<CMSG_SIGNER_INFO>() as u32
            || signer_info_size > 128 * 1024
        {
            return None;
        }

        let mut signer_buf = vec![0u8; signer_info_size as usize];
        unsafe {
            CryptMsgGetParam(
                msg,
                CMSG_SIGNER_INFO_PARAM,
                0,
                Some(signer_buf.as_mut_ptr().cast()),
                &mut signer_info_size,
            )
            .ok()?;
        }

        let signer_info = unsafe { &*(signer_buf.as_ptr() as *const CMSG_SIGNER_INFO) };
        let cert_lookup = CERT_INFO {
            Issuer: signer_info.Issuer,
            SerialNumber: signer_info.SerialNumber,
            ..Default::default()
        };

        let cert_ctx = unsafe {
            CertFindCertificateInStore(
                store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_SUBJECT_CERT,
                Some((&cert_lookup as *const CERT_INFO).cast()),
                None,
            )
        };
        if cert_ctx.is_null() {
            return None;
        }

        let name_len =
            unsafe { CertGetNameStringW(cert_ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, None) };
        let signer = if name_len > 1 {
            let mut name_buf = vec![0u16; name_len as usize];
            let written = unsafe {
                CertGetNameStringW(
                    cert_ctx,
                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                    0,
                    None,
                    Some(&mut name_buf),
                )
            };
            if written > 1 {
                Some(String::from_utf16_lossy(
                    &name_buf[..(written as usize - 1)],
                ))
            } else {
                None
            }
        } else {
            None
        };

        unsafe {
            let _ = CertFreeCertificateContext(Some(cert_ctx));
        }
        signer.filter(|s| !s.trim().is_empty())
    })();

    unsafe {
        let _ = CryptMsgClose(Some(msg));
        let _ = CertCloseStore(store, 0);
    }

    result
}
