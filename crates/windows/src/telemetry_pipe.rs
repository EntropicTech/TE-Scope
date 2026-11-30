//! Local, logon-scoped transport for the unelevated telemetry windows.

use std::{
    collections::hash_map::DefaultHasher,
    ffi::c_void,
    fs::{File, OpenOptions},
    hash::{Hash, Hasher},
    io,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, ERROR_PIPE_CONNECTED,
        INVALID_HANDLE_VALUE, LocalFree,
    },
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SDDL_REVISION_1,
        },
        GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_GROUPS, TOKEN_QUERY, TokenLogonSid,
    },
    Storage::FileSystem::{PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION},
    System::{
        Pipes::{ConnectNamedPipe, CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS},
        SystemInformation::GetTickCount64,
        Threading::{CreateMutexW, GetCurrentProcess, OpenProcessToken},
    },
};

pub struct Endpoint {
    name: String,
    sid: String,
}

impl Endpoint {
    pub fn current() -> io::Result<Self> {
        let sid = logon_sid()?;
        let mut scope = DefaultHasher::new();
        // Independent installations and local test builds use independent endpoints.
        std::env::current_exe()?.hash(&mut scope);
        Ok(Self {
            name: format!(
                "TEWindowsOptimizer.Telemetry.v1.{sid}.{:016x}",
                scope.finish()
            ),
            sid,
        })
    }

    pub fn connect(&self) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(format!(r"\\.\pipe\{}", self.name))
    }

    pub fn claim_listener(&self) -> io::Result<Option<OwnedHandle>> {
        let mutex = wide(&format!(r"Local\{}", self.name));
        // Default security is scoped to the current account. No initial mutex ownership is needed.
        let (handle, status) = unsafe {
            let handle = CreateMutexW(ptr::null(), 0, mutex.as_ptr());
            (handle, io::Error::last_os_error())
        };
        if handle.is_null() {
            return Err(status);
        }
        // A successful return owns a handle, including when a previous broker holds a reference.
        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
        Ok((status.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32)).then_some(handle))
    }

    pub fn listen(&self) -> io::Result<File> {
        let sddl = wide(&format!("D:P(A;;GA;;;{})", self.sid));
        let mut descriptor = ptr::null_mut();
        // The string is NUL terminated and the writable slot receives a LocalAlloc descriptor.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let descriptor = LocalAllocation(descriptor);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let path = wide(&format!(r"\\.\pipe\{}", self.name));
        // The descriptor lives through creation. Byte-mode pipes are synchronous and reject remote clients.
        let handle = unsafe {
            CreateNamedPipeW(
                path.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_REJECT_REMOTE_CLIENTS,
                8,
                8192,
                8192,
                0,
                &attributes,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // File owns the valid, non-inheritable pipe handle.
        unsafe { Ok(File::from_raw_handle(handle)) }
    }
}

pub fn accept(pipe: &File) -> io::Result<()> {
    // The server owns this synchronous listening instance. A client may have connected already.
    if unsafe { ConnectNamedPipe(pipe.as_raw_handle(), ptr::null_mut()) } != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) {
        Ok(())
    } else {
        Err(error)
    }
}

pub fn boot_time() -> Duration {
    // Windows provides a monotonic elapsed time common to all processes on this boot.
    Duration::from_millis(unsafe { GetTickCount64() })
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // The Windows security conversion APIs allocate these buffers with LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

fn logon_sid() -> io::Result<String> {
    let mut token = ptr::null_mut();
    // The process pseudo-handle is valid and the token output slot is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // OpenProcessToken returned a new owned handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut length = 0;
    // A null zero-size buffer requests the size of the variable-length group record.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenLogonSid,
            ptr::null_mut(),
            0,
            &mut length,
        )
    };
    let minimum = size_of::<TOKEN_GROUPS>() as u32;
    if io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
        || !(minimum..=4096).contains(&length)
    {
        return Err(io::Error::other("Windows did not report a logon SID"));
    }
    let mut storage = vec![0_usize; (length as usize).div_ceil(size_of::<usize>())];
    let mut sid = ptr::null_mut();
    // The buffer is correctly aligned and writable for the requested length. TokenLogonSid
    // returns one group with a SID pointing into the buffer. Keep it live through conversion.
    unsafe {
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenLogonSid,
            storage.as_mut_ptr().cast(),
            length,
            &mut length,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let groups = &*storage.as_ptr().cast::<TOKEN_GROUPS>();
        if length < minimum || groups.GroupCount != 1 || groups.Groups[0].Sid.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid Windows logon SID",
            ));
        }
        if ConvertSidToStringSidW(groups.Groups[0].Sid, &mut sid) == 0 {
            return Err(io::Error::last_os_error());
        }
        let allocation = LocalAllocation(sid.cast());
        // The conversion returned a NUL-terminated Windows SID string owned by allocation.
        let mut units = 0;
        while *sid.add(units) != 0 {
            units += 1;
        }
        let result = String::from_utf16_lossy(std::slice::from_raw_parts(sid, units));
        drop(allocation);
        Ok(result)
    }
}
