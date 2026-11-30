//! Local TCP and UDP endpoint inventory from Windows IP Helper.

use std::{
    collections::HashMap,
    ffi::OsString,
    fmt,
    mem::{align_of, offset_of, size_of},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    os::windows::{
        ffi::OsStringExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::PathBuf,
    slice,
    time::SystemTime,
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_DATA,
        ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND, FILETIME, GetLastError, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    },
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_CLOSED,
        MIB_TCP_STATE_CLOSING, MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB,
        MIB_TCP_STATE_FIN_WAIT1, MIB_TCP_STATE_FIN_WAIT2, MIB_TCP_STATE_LAST_ACK,
        MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_RESERVED, MIB_TCP_STATE_SYN_RCVD,
        MIB_TCP_STATE_SYN_SENT, MIB_TCP_STATE_TIME_WAIT, MIB_TCP6ROW_OWNER_PID,
        MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
    System::{
        SystemInformation::GetSystemTimePreciseAsFileTime,
        Threading::{
            GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW, WaitForSingleObject,
        },
    },
};

const INITIAL_TABLE_BYTES: usize = 16 * 1024;
const MAX_TABLE_BYTES: usize = 4 * 1024 * 1024;
const MAX_TABLE_ATTEMPTS: usize = 5;
const MAX_TABLE_ROWS: usize = 65_536;
const MAX_OWNERS: usize = 4096;
const MAX_PATH_UNITS: usize = 32_768;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointSource {
    TcpV4,
    TcpV6,
    UdpV4,
    UdpV6,
}

impl fmt::Display for EndpointSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TcpV4 => "TCP IPv4",
            Self::TcpV6 => "TCP IPv6",
            Self::UdpV4 => "UDP IPv4",
            Self::UdpV6 => "UDP IPv6",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointReadError {
    Windows(u32),
    LimitExceeded,
    TableChanged,
    MalformedTable,
}

impl fmt::Display for EndpointReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Windows(code) => write!(f, "Windows error {code}"),
            Self::LimitExceeded => f.write_str("Endpoint table exceeds the collection limit"),
            Self::TableChanged => f.write_str("Endpoint table size kept changing"),
            Self::MalformedTable => f.write_str("Windows returned an invalid endpoint table"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    DeleteTcb,
    Reserved,
    Unknown(u32),
}

impl From<u32> for TcpState {
    fn from(code: u32) -> Self {
        match code as i32 {
            MIB_TCP_STATE_CLOSED => Self::Closed,
            MIB_TCP_STATE_LISTEN => Self::Listen,
            MIB_TCP_STATE_SYN_SENT => Self::SynSent,
            MIB_TCP_STATE_SYN_RCVD => Self::SynReceived,
            MIB_TCP_STATE_ESTAB => Self::Established,
            MIB_TCP_STATE_FIN_WAIT1 => Self::FinWait1,
            MIB_TCP_STATE_FIN_WAIT2 => Self::FinWait2,
            MIB_TCP_STATE_CLOSE_WAIT => Self::CloseWait,
            MIB_TCP_STATE_CLOSING => Self::Closing,
            MIB_TCP_STATE_LAST_ACK => Self::LastAck,
            MIB_TCP_STATE_TIME_WAIT => Self::TimeWait,
            MIB_TCP_STATE_DELETE_TCB => Self::DeleteTcb,
            MIB_TCP_STATE_RESERVED => Self::Reserved,
            _ => Self::Unknown(code),
        }
    }
}

impl fmt::Display for TcpState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Closed => "Closed",
            Self::Listen => "Listening",
            Self::SynSent => "SYN sent",
            Self::SynReceived => "SYN received",
            Self::Established => "Established",
            Self::FinWait1 => "FIN wait 1",
            Self::FinWait2 => "FIN wait 2",
            Self::CloseWait => "Close wait",
            Self::Closing => "Closing",
            Self::LastAck => "Last ACK",
            Self::TimeWait => "Time wait",
            Self::DeleteTcb => "Deleting TCP entry",
            Self::Reserved => "Reserved",
            Self::Unknown(code) => return write!(f, "Unknown ({code})"),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkEndpoint {
    pub local: SocketAddr,
    /// Absent for TCP listeners and for the local-only UDP table.
    pub remote: Option<SocketAddr>,
    pub state: Option<TcpState>,
    pub pid: u32,
}

#[derive(Debug)]
pub struct EndpointSourceSnapshot {
    pub kind: EndpointSource,
    /// A successful empty table is represented by `Ok` with zero rows.
    pub rows: Result<Vec<NetworkEndpoint>, EndpointReadError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProcessIdentity {
    pub pid: u32,
    /// Windows process creation time in FILETIME ticks.
    pub created: u64,
}

#[derive(Debug)]
pub enum ProcessOwner {
    Known {
        identity: ProcessIdentity,
        name: Option<String>,
        executable: Result<PathBuf, u32>,
    },
    AccessDenied,
    Gone,
    ChangedDuringSnapshot,
    Unavailable(u32),
    NotReported,
    LimitReached,
}

#[derive(Debug)]
pub struct EndpointSnapshot {
    pub captured_at: SystemTime,
    pub sources: [EndpointSourceSnapshot; 4],
    pub owners: HashMap<u32, ProcessOwner>,
}

impl EndpointSnapshot {
    /// Looks up ownership for a PID in this snapshot's endpoint rows.
    pub fn owner(&self, pid: u32) -> &ProcessOwner {
        if pid == 0 {
            return &ProcessOwner::NotReported;
        }
        self.owners.get(&pid).unwrap_or(&ProcessOwner::LimitReached)
    }
}

/// Reads four independent tables and resolves the reported owners locally.
pub fn collect() -> EndpointSnapshot {
    use EndpointSource::{TcpV4, TcpV6, UdpV4, UdpV6};

    let captured_at = SystemTime::now();
    let mut started = blank_filetime();
    // SAFETY: Windows synchronously writes one FILETIME into this live, writable stack slot.
    unsafe { GetSystemTimePreciseAsFileTime(&mut started) };
    let started = filetime_ticks(started);
    let sources = [TcpV4, TcpV6, UdpV4, UdpV6].map(|kind| EndpointSourceSnapshot {
        kind,
        rows: read_source(kind),
    });
    let mut owners = HashMap::new();
    for pid in sources
        .iter()
        .filter_map(|source| source.rows.as_ref().ok())
        .flatten()
        .map(|row| row.pid)
        .filter(|pid| *pid != 0)
    {
        if owners.len() == MAX_OWNERS {
            break;
        }
        owners
            .entry(pid)
            .or_insert_with(|| read_owner(pid, started));
    }
    EndpointSnapshot {
        captured_at,
        sources,
        owners,
    }
}

fn read_source(kind: EndpointSource) -> Result<Vec<NetworkEndpoint>, EndpointReadError> {
    let (buffer, bytes) = read_table(kind)?;
    // SAFETY: Each fixed source requests its matching OWNER_PID SDK table. Its row struct
    // contains only integers and byte arrays, so every initialized bit pattern is valid.
    unsafe {
        match kind {
            EndpointSource::TcpV4 => decode_rows(
                &buffer,
                bytes,
                offset_of!(MIB_TCPTABLE_OWNER_PID, table),
                decode_tcp4,
            ),
            EndpointSource::TcpV6 => decode_rows(
                &buffer,
                bytes,
                offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
                decode_tcp6,
            ),
            EndpointSource::UdpV4 => decode_rows(
                &buffer,
                bytes,
                offset_of!(MIB_UDPTABLE_OWNER_PID, table),
                decode_udp4,
            ),
            EndpointSource::UdpV6 => decode_rows(
                &buffer,
                bytes,
                offset_of!(MIB_UDP6TABLE_OWNER_PID, table),
                decode_udp6,
            ),
        }
    }
}

fn read_table(kind: EndpointSource) -> Result<(Vec<u32>, usize), EndpointReadError> {
    let mut requested = INITIAL_TABLE_BYTES;
    for _ in 0..MAX_TABLE_ATTEMPTS {
        let words = requested.div_ceil(size_of::<u32>());
        let mut buffer = vec![0_u32; words];
        let capacity = words * size_of::<u32>();
        let (status, bytes) = query_table(kind, &mut buffer);
        match status {
            0 => return Ok((buffer, bytes)),
            ERROR_INSUFFICIENT_BUFFER => {
                if bytes > MAX_TABLE_BYTES {
                    return Err(EndpointReadError::LimitExceeded);
                }
                if capacity == MAX_TABLE_BYTES {
                    break;
                }
                requested = bytes.max(capacity * 2).min(MAX_TABLE_BYTES);
            }
            code => return Err(EndpointReadError::Windows(code)),
        }
    }
    Err(EndpointReadError::TableChanged)
}

fn query_table(kind: EndpointSource, buffer: &mut [u32]) -> (u32, usize) {
    let mut bytes = size_of_val(buffer) as u32;
    let output = buffer.as_mut_ptr().cast();
    let family = u32::from(match kind {
        EndpointSource::TcpV4 | EndpointSource::UdpV4 => AF_INET,
        EndpointSource::TcpV6 | EndpointSource::UdpV6 => AF_INET6,
    });
    // SAFETY: The mutable slice provides a DWORD-aligned buffer writable for `bytes`
    // bytes. Both fixed table operations write synchronously and retain neither pointer.
    let status = unsafe {
        match kind {
            EndpointSource::TcpV4 | EndpointSource::TcpV6 => {
                GetExtendedTcpTable(output, &mut bytes, 0, family, TCP_TABLE_OWNER_PID_ALL, 0)
            }
            EndpointSource::UdpV4 | EndpointSource::UdpV6 => {
                GetExtendedUdpTable(output, &mut bytes, 0, family, UDP_TABLE_OWNER_PID, 0)
            }
        }
    };
    (status, bytes as usize)
}

// R must be the matching Windows row type and accept all bit patterns. The offset comes
// from its SDK table layout. All referenced bytes are initialized by the backing Vec.
unsafe fn decode_rows<R: Copy>(
    buffer: &[u32],
    bytes: usize,
    offset: usize,
    decode: impl Fn(R) -> NetworkEndpoint,
) -> Result<Vec<NetworkEndpoint>, EndpointReadError> {
    if !(size_of::<u32>()..=size_of_val(buffer)).contains(&bytes) {
        return Err(EndpointReadError::MalformedTable);
    }
    let count = buffer[0] as usize;
    if count > MAX_TABLE_ROWS {
        return Err(EndpointReadError::LimitExceeded);
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    if offset > bytes
        || align_of::<R>() > align_of::<u32>()
        || !offset.is_multiple_of(align_of::<R>())
        || count > (bytes - offset) / size_of::<R>()
    {
        return Err(EndpointReadError::MalformedTable);
    }
    // SAFETY: The count, length, offset, and row alignment fit the initialized buffer. The
    // row borrow stays on this thread and lasts no longer than the backing buffer borrow.
    let rows = unsafe { slice::from_raw_parts(buffer.as_ptr().byte_add(offset).cast(), count) };
    Ok(rows.iter().copied().map(decode).collect())
}

fn decode_tcp4(row: MIB_TCPROW_OWNER_PID) -> NetworkEndpoint {
    let state = TcpState::from(row.dwState);
    NetworkEndpoint {
        local: socket4(row.dwLocalAddr, row.dwLocalPort),
        remote: (state != TcpState::Listen).then(|| socket4(row.dwRemoteAddr, row.dwRemotePort)),
        state: Some(state),
        pid: row.dwOwningPid,
    }
}

fn decode_tcp6(row: MIB_TCP6ROW_OWNER_PID) -> NetworkEndpoint {
    let state = TcpState::from(row.dwState);
    NetworkEndpoint {
        local: socket6(row.ucLocalAddr, row.dwLocalPort, row.dwLocalScopeId),
        remote: (state != TcpState::Listen)
            .then(|| socket6(row.ucRemoteAddr, row.dwRemotePort, row.dwRemoteScopeId)),
        state: Some(state),
        pid: row.dwOwningPid,
    }
}

fn decode_udp4(row: MIB_UDPROW_OWNER_PID) -> NetworkEndpoint {
    NetworkEndpoint {
        local: socket4(row.dwLocalAddr, row.dwLocalPort),
        remote: None,
        state: None,
        pid: row.dwOwningPid,
    }
}

fn decode_udp6(row: MIB_UDP6ROW_OWNER_PID) -> NetworkEndpoint {
    NetworkEndpoint {
        local: socket6(row.ucLocalAddr, row.dwLocalPort, row.dwLocalScopeId),
        remote: None,
        state: None,
        pid: row.dwOwningPid,
    }
}

fn socket4(address: u32, port: u32) -> SocketAddr {
    SocketAddrV4::new(Ipv4Addr::from(address.to_ne_bytes()), port_number(port)).into()
}

fn socket6(address: [u8; 16], port: u32, scope: u32) -> SocketAddr {
    SocketAddrV6::new(
        Ipv6Addr::from(address),
        port_number(port),
        0,
        u32::from_be(scope),
    )
    .into()
}

fn port_number(value: u32) -> u16 {
    // The port occupies the low 16 bits of the DWORD in network byte order.
    u16::from_be(value as u16)
}

fn read_owner(pid: u32, started: u64) -> ProcessOwner {
    // SAFETY: OpenProcess accepts scalar inputs. The fixed access mask only allows identity
    // queries and waiting for termination, and the new handle is non-inheritable.
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if raw.is_null() {
        return match last_error() {
            ERROR_ACCESS_DENIED => ProcessOwner::AccessDenied,
            ERROR_INVALID_PARAMETER | ERROR_NOT_FOUND => ProcessOwner::Gone,
            code => ProcessOwner::Unavailable(code),
        };
    }
    // SAFETY: OpenProcess returned a new owned handle, which is closed once by OwnedHandle.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    let [mut created, mut exited, mut kernel, mut user] = [blank_filetime(); 4];
    // SAFETY: The handle stays live and the four FILETIMEs are distinct writable stack slots.
    let times = unsafe {
        GetProcessTimes(
            handle.as_raw_handle(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    };
    let owner = if times == 0 {
        match last_error() {
            ERROR_ACCESS_DENIED => ProcessOwner::AccessDenied,
            code => ProcessOwner::Unavailable(code),
        }
    } else {
        match snapshot_identity(pid, filetime_ticks(created), started) {
            Ok(identity) => {
                let executable = query_image_path(&handle);
                let name = executable
                    .as_ref()
                    .ok()
                    .and_then(|path| path.file_name())
                    .map(|name| name.to_string_lossy().into_owned());
                ProcessOwner::Known {
                    identity,
                    name,
                    executable,
                }
            }
            Err(owner) => owner,
        }
    };
    // SAFETY: The owned process handle has SYNCHRONIZE access and timeout zero never blocks.
    match unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } {
        WAIT_OBJECT_0 => ProcessOwner::Gone,
        WAIT_TIMEOUT => owner,
        _ => ProcessOwner::Unavailable(last_error()),
    }
}

fn snapshot_identity(
    pid: u32,
    created: u64,
    started: u64,
) -> Result<ProcessIdentity, ProcessOwner> {
    // A process created during or after the table reads could be reusing the owner PID.
    // Missing timestamps and ties cannot establish the order either.
    if created == 0 || started == 0 {
        return Err(ProcessOwner::Unavailable(ERROR_INVALID_DATA));
    }
    if created >= started {
        return Err(ProcessOwner::ChangedDuringSnapshot);
    }
    Ok(ProcessIdentity { pid, created })
}

fn query_image_path(handle: &OwnedHandle) -> Result<PathBuf, u32> {
    let mut short_path = [0_u16; 260];
    match query_image_into(handle, &mut short_path) {
        Err(ERROR_INSUFFICIENT_BUFFER) => {
            let mut full_path = vec![0_u16; MAX_PATH_UNITS];
            query_image_into(handle, &mut full_path)
        }
        result => result,
    }
}

fn query_image_into(handle: &OwnedHandle, buffer: &mut [u16]) -> Result<PathBuf, u32> {
    let mut units = buffer.len() as u32;
    // SAFETY: The handle remains live and the exclusive buffer contains `units` UTF-16 slots.
    // The synchronous Windows call writes at most that capacity and updates the length slot.
    let ok = unsafe {
        QueryFullProcessImageNameW(
            handle.as_raw_handle(),
            PROCESS_NAME_WIN32,
            buffer.as_mut_ptr(),
            &mut units,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    if units == 0 || units as usize >= buffer.len() {
        return Err(ERROR_INVALID_DATA);
    }
    Ok(PathBuf::from(OsString::from_wide(
        &buffer[..units as usize],
    )))
}

fn last_error() -> u32 {
    // SAFETY: GetLastError reads the calling thread's value and takes no arguments.
    unsafe { GetLastError() }
}

fn blank_filetime() -> FILETIME {
    FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    }
}

fn filetime_ticks(time: FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp4_listener_ignores_remote_values_and_masks_unused_port_bits() {
        let mut row = MIB_TCPROW_OWNER_PID {
            dwState: MIB_TCP_STATE_LISTEN as u32,
            dwLocalAddr: u32::from_ne_bytes([127, 0, 0, 1]),
            dwLocalPort: 0xCAFE_0000 | u32::from(42_001_u16.to_be()),
            dwRemoteAddr: u32::from_ne_bytes([192, 0, 2, 1]),
            dwRemotePort: u32::from(443_u16.to_be()),
            dwOwningPid: 42,
        };
        let listener = decode_tcp4(row);
        assert_eq!(listener.local, "127.0.0.1:42001".parse().unwrap());
        assert_eq!(listener.remote, None);
        assert_eq!(listener.state, Some(TcpState::Listen));
        assert_eq!(listener.pid, 42);

        row.dwState = MIB_TCP_STATE_ESTAB as u32;
        let connection = decode_tcp4(row);
        assert_eq!(connection.state, Some(TcpState::Established));
        assert_eq!(connection.remote, Some("192.0.2.1:443".parse().unwrap()));
        assert_eq!(TcpState::from(1234), TcpState::Unknown(1234));
    }

    #[test]
    fn ipv6_keeps_scope_and_udp_exposes_a_local_binding_only() {
        let local: Ipv6Addr = "fe80::1234".parse().unwrap();
        let remote: Ipv6Addr = "fe80::4321".parse().unwrap();
        let tcp = decode_tcp6(MIB_TCP6ROW_OWNER_PID {
            ucLocalAddr: local.octets(),
            dwLocalScopeId: 42_u32.to_be(),
            dwLocalPort: u32::from(4321_u16.to_be()),
            ucRemoteAddr: remote.octets(),
            dwRemoteScopeId: 7_u32.to_be(),
            dwRemotePort: u32::from(1234_u16.to_be()),
            dwState: MIB_TCP_STATE_FIN_WAIT2 as u32,
            dwOwningPid: 100,
        });
        let local = SocketAddrV6::new(local, 4321, 0, 42);
        assert_eq!(tcp.local, SocketAddr::V6(local));
        assert_eq!(
            tcp.remote,
            Some(SocketAddr::V6(SocketAddrV6::new(remote, 1234, 0, 7)))
        );
        assert_eq!(tcp.state, Some(TcpState::FinWait2));

        let udp = decode_udp6(MIB_UDP6ROW_OWNER_PID {
            ucLocalAddr: local.ip().octets(),
            dwLocalScopeId: local.scope_id().to_be(),
            dwLocalPort: u32::from(local.port().to_be()),
            dwOwningPid: 100,
        });
        assert_eq!(udp.local, tcp.local);
        assert_eq!(udp.remote, None);
        assert_eq!(udp.state, None);
    }

    #[test]
    fn table_bounds_preserve_empty_and_reject_truncated_or_oversized_results() {
        let decode = |buffer: &[u32], bytes| {
            // SAFETY: The fixture supplies initialized DWORD data and the real UDPv4 row type
            // and offset, whose fields permit all bit patterns.
            unsafe {
                decode_rows(
                    buffer,
                    bytes,
                    offset_of!(MIB_UDPTABLE_OWNER_PID, table),
                    decode_udp4,
                )
            }
        };
        assert_eq!(decode(&[0], 4), Ok(vec![]));
        assert_eq!(decode(&[0], 0), Err(EndpointReadError::MalformedTable));
        assert_eq!(decode(&[0], 8), Err(EndpointReadError::MalformedTable));
        assert_eq!(
            decode(&[1, 0, 0], 12),
            Err(EndpointReadError::MalformedTable)
        );
        assert_eq!(
            decode(&[MAX_TABLE_ROWS as u32 + 1], 4),
            Err(EndpointReadError::LimitExceeded)
        );
        let valid = [1, 0, u32::from(5353_u16.to_be()), 123];
        let row = decode(&valid, size_of_val(&valid)).unwrap()[0];
        assert_eq!(row.local, "0.0.0.0:5353".parse().unwrap());
        assert_eq!(row.pid, 123);
        assert_eq!(row.remote, None);
        assert_eq!(row.state, None);
    }

    #[test]
    fn process_creation_during_collection_cannot_label_the_original_pid() {
        let started = 1_000;
        assert_eq!(snapshot_identity(42, 999, started).unwrap().pid, 42);
        for created in [started, started + 1] {
            assert!(matches!(
                snapshot_identity(42, created, started),
                Err(ProcessOwner::ChangedDuringSnapshot)
            ));
        }
        assert!(matches!(
            snapshot_identity(42, 0, started),
            Err(ProcessOwner::Unavailable(ERROR_INVALID_DATA))
        ));
    }
}
