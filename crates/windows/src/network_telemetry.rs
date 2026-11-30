use std::{
    collections::{HashMap, HashSet},
    io,
    mem::offset_of,
    ptr::{self, NonNull},
    slice,
    time::Instant,
};
use windows_sys::Win32::{
    Foundation::ERROR_NOT_FOUND,
    NetworkManagement::{
        IpHelper::{
            FreeMibTable, GetIfTable2, GetUnicastIpAddressTable, IF_TYPE_SOFTWARE_LOOPBACK,
            MIB_IF_ROW2, MIB_IF_TABLE2, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
        },
        Ndis::{IfOperStatusUp, MediaConnectStateDisconnected},
    },
    Networking::WinSock::{
        AF_UNSPEC, IpDadStateDeprecated as IP_DAD_STATE_DEPRECATED,
        IpDadStatePreferred as IP_DAD_STATE_PREFERRED,
    },
};

const MAX_TABLE_ROWS: usize = 16_384;
// The FilterInterface and EndPointInterface bits in MIB_IF_ROW2's Windows SDK layout.
const FILTER_INTERFACE: u8 = 1 << 1;
const ENDPOINT_INTERFACE: u8 = 1 << 7;

#[derive(serde::Serialize, serde::Deserialize)]
pub struct InterfaceRate {
    pub name: String,
    pub receive: Option<f64>,
    pub send: Option<f64>,
}

#[derive(Default)]
pub struct NetworkSampler {
    previous: HashMap<u64, (Instant, [u64; 2])>,
}

impl NetworkSampler {
    pub fn sample(&mut self) -> io::Result<Vec<InterfaceRate>> {
        let result = addressed_interfaces().and_then(|addressed| {
            let mut raw = ptr::null_mut();
            // Windows receives a writable pointer slot and returns an owned MIB_IF_TABLE2
            // on success. The table stays on this thread and is freed with FreeMibTable.
            let table = unsafe { MibTable::from_query(GetIfTable2(&mut raw), raw)? };
            // MIB_IF_TABLE2 begins with NumEntries and ends with the trailing MIB_IF_ROW2 array.
            let rows = unsafe { table.rows(offset_of!(MIB_IF_TABLE2, Table))? };
            Ok(self.measure(rows, &addressed, Instant::now()))
        });
        if result.is_err() {
            self.previous.clear();
        }
        result
    }

    fn measure(
        &mut self,
        rows: &[MIB_IF_ROW2],
        addressed: &HashSet<u64>,
        now: Instant,
    ) -> Vec<InterfaceRate> {
        let mut rates = Vec::new();
        for row in rows.iter().filter(|row| is_connected(row)) {
            // NET_LUID is an initialized Windows 64-bit value. Value reads the complete union.
            let identity = unsafe { row.InterfaceLuid.Value };
            if !addressed.contains(&identity) {
                continue;
            }
            let counters = [row.InOctets, row.OutOctets];
            let [receive, send] = self.previous.insert(identity, (now, counters)).map_or(
                [None, None],
                |(previous, before)| {
                    let seconds = now.saturating_duration_since(previous).as_secs_f64();
                    if seconds == 0.0 {
                        return [None, None];
                    }
                    std::array::from_fn(|i| {
                        Some(counters[i].checked_sub(before[i])? as f64 / seconds)
                    })
                },
            );
            let len = row
                .Alias
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(row.Alias.len());
            let name = if len == 0 {
                format!("Interface {}", row.InterfaceIndex)
            } else {
                String::from_utf16_lossy(&row.Alias[..len])
            };
            rates.push(InterfaceRate {
                name,
                receive,
                send,
            });
        }
        self.previous.retain(|_, (seen, _)| *seen == now);
        rates.sort_unstable_by(|left, right| left.name.cmp(&right.name));
        rates
    }
}

fn is_connected(row: &MIB_IF_ROW2) -> bool {
    row.OperStatus == IfOperStatusUp
        && row.MediaConnectState != MediaConnectStateDisconnected
        && row.Type != IF_TYPE_SOFTWARE_LOOPBACK
        && row.InterfaceAndOperStatusFlags._bitfield & (FILTER_INTERFACE | ENDPOINT_INTERFACE) == 0
}

fn addressed_interfaces() -> io::Result<HashSet<u64>> {
    let mut raw = ptr::null_mut();
    // The writable slot receives an owned MIB_UNICASTIPADDRESS_TABLE on success.
    let status = unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut raw) };
    if status == ERROR_NOT_FOUND {
        return Ok(HashSet::new());
    }
    // On success this allocation stays on this thread and is freed with FreeMibTable.
    let table = unsafe { MibTable::from_query(status, raw)? };
    // This SDK table begins with NumEntries and ends with MIB_UNICASTIPADDRESS_ROW entries.
    let rows: &[MIB_UNICASTIPADDRESS_ROW] =
        unsafe { table.rows(offset_of!(MIB_UNICASTIPADDRESS_TABLE, Table))? };
    Ok(rows
        .iter()
        .filter(|row| {
            matches!(
                row.DadState,
                IP_DAD_STATE_PREFERRED | IP_DAD_STATE_DEPRECATED
            )
        })
        // The row contains an initialized NET_LUID. Only its integer identity is retained.
        .map(|row| unsafe { row.InterfaceLuid.Value })
        .collect())
}

struct MibTable<T>(NonNull<T>);

impl<T> MibTable<T> {
    // On success raw must be the sole owned pointer allocated by an IP Helper table query.
    unsafe fn from_query(status: u32, raw: *mut T) -> io::Result<Self> {
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        NonNull::new(raw)
            .map(Self)
            .ok_or_else(|| io::Error::other("Windows returned no network table"))
    }

    // The table must have a u32 count at its start and that many initialized, aligned R rows
    // at the caller-supplied SDK array offset.
    unsafe fn rows<R>(&self, offset: usize) -> io::Result<&[R]> {
        // The successful API call initialized the table header, which lives until Drop.
        let count = unsafe { self.0.as_ptr().cast::<u32>().read() } as usize;
        if count > MAX_TABLE_ROWS {
            return Err(io::Error::other(
                "Windows network table exceeds the sample limit",
            ));
        }
        if count == 0 {
            return Ok(&[]);
        }
        // The SDK models a variable-sized trailing row array. The offset includes alignment
        // padding and Windows guarantees count initialized rows in the owned allocation.
        let first = unsafe { self.0.as_ptr().byte_add(offset).cast() };
        // The aligned initialized rows are borrowed only while this owner is live.
        Ok(unsafe { slice::from_raw_parts(first, count) })
    }
}

impl<T> Drop for MibTable<T> {
    fn drop(&mut self) {
        // The table has one owner and no row can outlive it.
        unsafe { FreeMibTable(self.0.as_ptr().cast()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusDown, IfOperStatusNotPresent};

    fn row(identity: u64, alias: &str) -> MIB_IF_ROW2 {
        // The Windows structure contains only integer fields and arrays, including its unions.
        let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
        row.InterfaceLuid.Value = identity;
        row.OperStatus = IfOperStatusUp;
        for (dest, unit) in row.Alias.iter_mut().zip(alias.encode_utf16()) {
            *dest = unit;
        }
        for (dest, unit) in row
            .Description
            .iter_mut()
            .zip("Same adapter model".encode_utf16())
        {
            *dest = unit;
        }
        row
    }

    #[test]
    fn only_connected_interfaces_get_rates_and_same_model_links_keep_their_own_baseline() {
        let mut ethernet = row(1, "Ethernet");
        let mut other = row(2, "Ethernet 2");
        let mut disconnected = row(3, "Wi-Fi");
        disconnected.OperStatus = IfOperStatusDown;
        let mut missing = row(4, "Wi-Fi 2");
        missing.OperStatus = IfOperStatusNotPresent;
        let mut no_media = row(5, "Wi-Fi 3");
        no_media.MediaConnectState = MediaConnectStateDisconnected;
        let mut filter = row(6, "Ethernet filter");
        filter.InterfaceAndOperStatusFlags._bitfield = FILTER_INTERFACE;
        let mut loopback = row(7, "Loopback");
        loopback.Type = IF_TYPE_SOFTWARE_LOOPBACK;
        let miniport = row(8, "WAN Miniport");
        let addressed = HashSet::from([1, 2, 3, 4, 5, 6, 7]);
        let mut sampler = NetworkSampler::default();
        let now = Instant::now();
        let baseline = sampler.measure(
            &[
                ethernet,
                other,
                disconnected,
                missing,
                no_media,
                filter,
                loopback,
                miniport,
            ],
            &addressed,
            now,
        );
        assert_eq!(baseline.len(), 2);
        assert!(
            baseline
                .iter()
                .all(|row| row.receive.is_none() && row.send.is_none())
        );

        ethernet.InOctets = 20;
        other.OutOctets = 120;
        let rates = sampler.measure(&[other, ethernet], &addressed, now + Duration::from_secs(2));
        assert_eq!(rates[0].name, "Ethernet");
        assert_eq!((rates[0].receive, rates[0].send), (Some(10.0), Some(0.0)));
        assert_eq!(rates[1].name, "Ethernet 2");
        assert_eq!((rates[1].receive, rates[1].send), (Some(0.0), Some(60.0)));

        ethernet.InOctets = 1;
        let rates = sampler.measure(&[ethernet], &addressed, now + Duration::from_secs(3));
        assert_eq!(rates[0].receive, None);
        let rates = sampler.measure(&[other], &addressed, now + Duration::from_secs(4));
        assert_eq!(rates[0].send, None);
    }
}
