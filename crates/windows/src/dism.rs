use optimizer_core::{DismRestore, Health};
use std::{ffi::c_void, io, ptr};
use windows_sys::Win32::{
    Foundation::{FreeLibrary, HANDLE, HMODULE},
    System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
};
use windows_sys::core::{HRESULT, PCWSTR, w};

type Initialize = unsafe extern "system" fn(i32, PCWSTR, PCWSTR) -> HRESULT;
type Shutdown = unsafe extern "system" fn() -> HRESULT;
type OpenSession = unsafe extern "system" fn(PCWSTR, PCWSTR, PCWSTR, *mut u32) -> HRESULT;
type CloseSession = unsafe extern "system" fn(u32) -> HRESULT;
type Progress = unsafe extern "system" fn(u32, u32, *mut c_void);
type CheckImageHealth =
    unsafe extern "system" fn(u32, i32, HANDLE, Option<Progress>, *mut c_void, *mut i32) -> HRESULT;
type RestoreImageHealth = unsafe extern "system" fn(
    u32,
    *const PCWSTR,
    u32,
    i32,
    HANDLE,
    Option<Progress>,
    *mut c_void,
) -> HRESULT;
const ONLINE_IMAGE: PCWSTR = w!("DISM_{53BFAE52-B167-4E2F-A258-0A37B57FF845}");

pub struct Dism {
    _library: SystemLibrary,
    initialize: Initialize,
    shutdown: Shutdown,
    open_session: OpenSession,
    close_session: CloseSession,
    check_image_health: CheckImageHealth,
    restore_image_health: RestoreImageHealth,
}

struct SystemLibrary(HMODULE);

impl Drop for SystemLibrary {
    fn drop(&mut self) {
        // The module handle is owned by this wrapper and all exports are now unused.
        unsafe { FreeLibrary(self.0) };
    }
}

impl Dism {
    pub fn load() -> io::Result<Self> {
        // Restrict the elevated worker's DLL lookup to System32.
        let library = unsafe {
            LoadLibraryExW(
                w!("DismApi.dll"),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if library.is_null() {
            return Err(io::Error::last_os_error());
        }
        let library = SystemLibrary(library);
        macro_rules! export {
            ($name:literal, $signature:ty) => {{
                // This export's signature and calling convention come from DismApi.h.
                let address = unsafe { GetProcAddress(library.0, $name.as_ptr().cast()) }
                    .ok_or_else(io::Error::last_os_error)?;
                unsafe {
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $signature>(address)
                }
            }};
        }
        Ok(Self {
            initialize: export!(c"DismInitialize", Initialize),
            shutdown: export!(c"DismShutdown", Shutdown),
            open_session: export!(c"DismOpenSession", OpenSession),
            close_session: export!(c"DismCloseSession", CloseSession),
            check_image_health: export!(c"DismCheckImageHealth", CheckImageHealth),
            restore_image_health: export!(c"DismRestoreImageHealth", RestoreImageHealth),
            _library: library,
        })
    }

    /// Run once in the dedicated worker process. DISM initialization is process-wide.
    pub fn scan_online_image(self) -> (Health, HRESULT) {
        // The image identifier is static and the optional pointers are null.
        unsafe {
            self.check_image(
                ONLINE_IMAGE,
                true,
                ptr::null(),
                ptr::null(),
                None,
                ptr::null_mut(),
            )
        }
    }

    /// Service the running OS using Windows' configured repair sources.
    pub fn restore_online_image(self) -> DismRestore {
        // The session points to the running image. The null source array has
        // zero entries. No cancellation handle, callback or context is passed.
        let result = unsafe {
            self.with_session(ONLINE_IMAGE, ptr::null(), ptr::null(), |session| {
                (self.restore_image_health)(
                    session,
                    ptr::null(),
                    0,
                    0,
                    ptr::null_mut(),
                    None,
                    ptr::null_mut(),
                )
            })
        };
        match result {
            Ok((status, cleanup)) => DismRestore {
                hresult: Some(status),
                cleanup_hresult: cleanup.into_iter().find(|status| *status != 0),
            },
            Err(status) => DismRestore {
                hresult: Some(status),
                cleanup_hresult: None,
            },
        }
    }

    /// Check a disposable, applied Windows image from the explicit lab build.
    #[cfg(feature = "dism-lab")]
    pub fn check_lab_image(
        self,
        image: &std::path::Path,
        scan_image: bool,
        log: &std::path::Path,
        scratch: &std::path::Path,
        progress_file: &std::path::Path,
    ) -> io::Result<(Health, HRESULT)> {
        use std::{os::windows::ffi::OsStrExt, path::Path, sync::atomic::AtomicBool};

        fn wide_absolute(path: &Path) -> io::Result<Vec<u16>> {
            let wide: Vec<_> = path.as_os_str().encode_wide().collect();
            if !path.is_absolute() || wide.contains(&0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Expected an absolute Windows path",
                ));
            }
            Ok(wide.into_iter().chain([0]).collect())
        }

        let image = wide_absolute(image)?;
        let log = wide_absolute(log)?;
        let scratch = wide_absolute(scratch)?;
        let progress = LabProgress {
            path: progress_file,
            reported: AtomicBool::new(false),
        };
        // The terminated buffers and shared callback state live until the
        // synchronous DISM query returns. The callback only shares the state.
        Ok(unsafe {
            self.check_image(
                image.as_ptr(),
                scan_image,
                log.as_ptr(),
                scratch.as_ptr(),
                Some(mark_lab_progress),
                ptr::from_ref(&progress).cast_mut().cast(),
            )
        })
    }

    /// Pointers must stay valid through the synchronous DISM calls. If present,
    /// the callback and its state must be safe to invoke on a DISM thread.
    unsafe fn check_image(
        self,
        image: PCWSTR,
        scan_image: bool,
        log: PCWSTR,
        scratch: PCWSTR,
        progress: Option<Progress>,
        progress_state: *mut c_void,
    ) -> (Health, HRESULT) {
        // The state stays writable for the synchronous query. The caller
        // guarantees the validity of the optional callback and its context.
        let mut state = -1;
        let result = unsafe {
            self.with_session(image, log, scratch, |session| {
                (self.check_image_health)(
                    session,
                    i32::from(scan_image),
                    ptr::null_mut(),
                    progress,
                    progress_state,
                    &mut state,
                )
            })
        };
        match result {
            Ok((scanned, [closed, shutdown])) => {
                classify_health(state, [scanned, closed, shutdown])
            }
            Err(status) => (Health::Inconclusive, status),
        }
    }

    /// The strings must be terminated and valid through the call, or null for
    /// the optional log and scratch paths. The operation must use the live
    /// session synchronously and must not let the session escape.
    unsafe fn with_session<T>(
        &self,
        image: PCWSTR,
        log: PCWSTR,
        scratch: PCWSTR,
        operation: impl FnOnce(u32) -> T,
    ) -> Result<(T, [HRESULT; 2]), HRESULT> {
        const LOG_ERRORS: i32 = 0;
        // Always close an opened session and shut down an initialized library.
        unsafe {
            let result = (self.initialize)(LOG_ERRORS, log, scratch);
            if result < 0 {
                return Err(result);
            }
            let mut session = 0;
            let opened = (self.open_session)(image, ptr::null(), ptr::null(), &mut session);
            if opened != 0 {
                if opened > 0 {
                    (self.close_session)(session);
                }
                (self.shutdown)();
                return Err(opened);
            }
            let result = operation(session);
            let closed = (self.close_session)(session);
            let shutdown = (self.shutdown)();
            Ok((result, [closed, shutdown]))
        }
    }
}

fn classify_health(state: i32, results: [HRESULT; 3]) -> (Health, HRESULT) {
    if let Some(status) = results.into_iter().find(|status| *status != 0) {
        return (Health::Inconclusive, status);
    }
    let health = match state {
        0 => Health::Healthy,
        1 => Health::Repairable,
        2 => Health::NonRepairable,
        _ => Health::Inconclusive,
    };
    (health, 0)
}

#[cfg(feature = "dism-lab")]
struct LabProgress<'a> {
    path: &'a std::path::Path,
    reported: std::sync::atomic::AtomicBool,
}

#[cfg(feature = "dism-lab")]
unsafe extern "system" fn mark_lab_progress(current: u32, total: u32, context: *mut c_void) {
    if current == 0 {
        return;
    }
    // DISM passes the shared LabProgress reference from check_lab_image and
    // invokes callbacks within that call. The atomic permits concurrent reports.
    let progress = unsafe { &*context.cast::<LabProgress<'_>>() };
    if !progress
        .reported
        .swap(true, std::sync::atomic::Ordering::Relaxed)
    {
        let _ = std::fs::write(progress.path, format!("{current}/{total}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_requires_a_known_state_and_successful_cleanup() {
        assert_eq!(classify_health(0, [0; 3]), (Health::Healthy, 0));
        assert_eq!(classify_health(1, [0; 3]), (Health::Repairable, 0));
        assert_eq!(classify_health(2, [0; 3]), (Health::NonRepairable, 0));
        assert_eq!(classify_health(-1, [0; 3]), (Health::Inconclusive, 0));
        assert_eq!(classify_health(1, [0, 1, 0]), (Health::Inconclusive, 1));
        let denied = 0x8007_0005_u32 as i32;
        assert_eq!(
            classify_health(1, [denied, 1, 0]),
            (Health::Inconclusive, denied)
        );
    }
}
