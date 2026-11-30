use crate::install_directory;
use optimizer_core::RepairConfirmation;
use std::{io, os::windows::ffi::OsStrExt, ptr};
use windows_sys::{
    Win32::{
        Foundation::{CloseHandle, WAIT_OBJECT_0},
        System::{
            Com::{
                COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
            },
            RemoteDesktop::ProcessIdToSessionId,
            StationsAndDesktops::{
                GetProcessWindowStation, GetUserObjectInformationW, UOI_FLAGS, USEROBJECTFLAGS,
            },
            Threading::{GetCurrentProcessId, GetExitCodeProcess, INFINITE, WaitForSingleObject},
        },
        UI::{
            Shell::{
                SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
            },
            WindowsAndMessaging::{
                IDNO, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_SETFOREGROUND, MB_YESNO,
                MessageBoxW, SW_HIDE, WSF_VISIBLE,
            },
        },
    },
    core::{PCWSTR, w},
};

const WORKER: &str = "te-optimizer-worker.exe";

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Operation {
    Scan,
    DismRepair,
    SmartShort(u32),
}

pub fn is_installed() -> bool {
    install_directory().is_ok_and(|directory| directory.join(WORKER).is_file())
}

/// Request owner authorization through Windows and wait on this call's background thread.
pub fn run(operation: Operation) -> io::Result<u32> {
    let directory = install_directory()?;
    let executable = directory.join(WORKER);
    let wide = |path: &std::path::Path| {
        path.as_os_str()
            .encode_wide()
            .chain([0])
            .collect::<Vec<_>>()
    };
    let executable = wide(&executable);
    let directory = wide(&directory);

    // Call on a dedicated thread. The shell may use an STA COM extension to elevate.
    unsafe {
        let result = CoInitializeEx(
            ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        );
        if result < 0 {
            return Err(io::Error::other(format!(
                "Could not initialize Windows Shell (0x{:08X})",
                result as u32
            )));
        }
        let result = launch_and_wait(&executable, &directory, operation);
        CoUninitialize();
        result
    }
}

unsafe fn launch_and_wait(
    executable: &[u16],
    directory: &[u16],
    operation: Operation,
) -> io::Result<u32> {
    // SHELLEXECUTEINFOW is a C struct whose optional pointers and flags can be zero.
    let mut launch: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    launch.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    launch.fMask = SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS;
    launch.lpVerb = w!("runas");
    launch.lpFile = executable.as_ptr();
    let smart_parameters;
    launch.lpParameters = match operation {
        Operation::Scan => w!("scan"),
        Operation::DismRepair => w!("repair-dism"),
        Operation::SmartShort(disk) => {
            smart_parameters = format!("smart-short {disk}")
                .encode_utf16()
                .chain([0])
                .collect::<Vec<_>>();
            smart_parameters.as_ptr()
        }
    };
    launch.lpDirectory = directory.as_ptr();
    launch.nShow = SW_HIDE;
    // The nul-terminated buffers outlive the call. Close any returned process handle.
    if unsafe { ShellExecuteExW(&mut launch) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if launch.hProcess.is_null() {
        return Err(io::Error::other(
            "Windows did not return a maintenance process handle",
        ));
    }
    let mut code = 0;
    let status = unsafe {
        if WaitForSingleObject(launch.hProcess, INFINITE) != WAIT_OBJECT_0
            || GetExitCodeProcess(launch.hProcess, &mut code) == 0
        {
            Err(io::Error::last_os_error())
        } else {
            Ok(code)
        }
    };
    unsafe { CloseHandle(launch.hProcess) };
    status
}

/// Require a user session with a visible window station before offering repair.
pub fn require_interactive_session() -> io::Result<()> {
    let mut session = 0;
    let mut information = USEROBJECTFLAGS {
        fInherit: 0,
        fReserved: 0,
        dwFlags: 0,
    };
    // Windows writes to the local outputs. The station handle is borrowed
    // from this process and stays valid through the query.
    unsafe {
        if ProcessIdToSessionId(GetCurrentProcessId(), &mut session) == 0 {
            return Err(io::Error::last_os_error());
        }
        let station = GetProcessWindowStation();
        if station.is_null()
            || GetUserObjectInformationW(
                station,
                UOI_FLAGS,
                ptr::from_mut(&mut information).cast(),
                std::mem::size_of::<USEROBJECTFLAGS>() as u32,
                ptr::null_mut(),
            ) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    if session == 0 || information.dwFlags & WSF_VISIBLE as u32 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "This maintenance operation requires an interactive Windows session",
        ));
    }
    Ok(())
}

/// Display the repair-specific opt-in from the elevated worker after preflight.
pub fn confirm_dism_repair() -> RepairConfirmation {
    confirm_action(
        w!(
            "A fresh DISM scan found repairable damage in the Windows component store.\n\nRepair the component store now? Windows may download repair files through Windows Update. A full DISM scan will verify the result."
        ),
        w!("TE Windows Optimizer — Confirm DISM repair"),
    )
}

pub fn confirm_smart_short(disk: u32, model: &str) -> RepairConfirmation {
    let text = format!(
        "Run a short NVMe self-test on Disk {disk} ({model})?\n\nThe test covers the controller and its active namespaces. It can briefly affect drive performance and may continue if you close the dashboard."
    ).encode_utf16().chain([0]).collect::<Vec<_>>();
    confirm_action(
        text.as_ptr(),
        w!("TE Windows Optimizer — Confirm SMART self-test"),
    )
}

fn confirm_action(text: PCWSTR, title: PCWSTR) -> RepairConfirmation {
    // Callers supply NUL-terminated text and title buffers that outlive the
    // synchronous call. There is no cross-session notification flag.
    let result = unsafe {
        MessageBoxW(
            ptr::null_mut(),
            text,
            title,
            MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING | MB_SETFOREGROUND,
        )
    };
    match result {
        IDYES => RepairConfirmation::Approved,
        IDNO => RepairConfirmation::Declined,
        _ => RepairConfirmation::Unavailable {
            windows_error: io::Error::last_os_error().raw_os_error(),
        },
    }
}
