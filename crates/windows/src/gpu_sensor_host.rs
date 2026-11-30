//! On-demand Radeon reads in an unelevated process with a bounded pipe protocol.

use crate::amd_sensors::{Adapter, AmdSensors, GpuSensors, Sample};
use std::{
    io::{self, BufReader, Read, Write},
    os::windows::{
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    process::{Child, ChildStdin, Command, Stdio},
    ptr,
    sync::{
        Arc,
        mpsc::{self, Receiver},
    },
    thread,
    time::Duration,
};
use windows_sys::Win32::System::{
    JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    },
    Threading::CREATE_NO_WINDOW,
};

pub const ARGUMENT: &str = "--radeon-sensors";
const MAX_ADAPTERS: usize = 32;
const MAX_NAME_BYTES: usize = 256;
const STARTUP_WAIT: Duration = Duration::from_millis(750);
const READING_WAIT: Duration = Duration::from_millis(250);

pub struct Client {
    input: ChildStdin,
    replies: Receiver<Sample>,
    process: Child,
    job: Option<OwnedHandle>,
    first_sample: bool,
}

impl Client {
    pub fn start() -> io::Result<Self> {
        let job = kill_on_close_job()?;
        let mut process = Command::new(std::env::current_exe()?)
            .arg(ARGUMENT)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        // Both handles are owned and valid. The child only reads sensors after its first pipe command.
        if unsafe { AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) } == 0 {
            let error = io::Error::last_os_error();
            let _ = process.kill();
            let _ = process.wait();
            return Err(error);
        }
        let input = process.stdin.take().expect("piped stdin");
        let output = process.stdout.take().expect("piped stdout");
        let (sender, replies) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("radeon-replies".into())
            .spawn(move || {
                let mut output = BufReader::new(output);
                if let Ok(adapters) = read_adapters(&mut output) {
                    while let Ok(sample) = read_sample(&mut output, &adapters) {
                        if sender.send(sample).is_err() {
                            break;
                        }
                    }
                }
            })?;
        Ok(Self {
            input,
            replies,
            process,
            job: Some(job),
            first_sample: true,
        })
    }

    pub fn sample(&mut self, id: Option<i32>) -> Option<Sample> {
        let mut command = [0_u8; 5];
        if let Some(id) = id {
            command[0] = 1;
            command[1..].copy_from_slice(&id.to_le_bytes());
        }
        // One fixed-size command can be outstanding. The pipe always has room for it.
        self.input.write_all(&command).ok()?;
        let wait = if self.first_sample {
            STARTUP_WAIT
        } else {
            READING_WAIT
        };
        self.first_sample = false;
        self.replies.recv_timeout(wait).ok()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // Closing the job also ends an unresponsive vendor call before releasing the worker.
        drop(self.job.take());
        let _ = self.process.wait();
    }
}

pub(crate) fn kill_on_close_job() -> io::Result<OwnedHandle> {
    // A null security descriptor and name create a private unnamed job with default access.
    let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // A successful creation returns one owned handle.
    let job = unsafe { OwnedHandle::from_raw_handle(raw) };
    // All fields are integer counts, sizes, flags, or time values. Zero leaves optional limits unset.
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // The job and the initialized limit structure remain live throughout the call.
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of_val(&limits) as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}

/// Child entry point. Nothing is queried until a valid request arrives on standard input.
pub fn run() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut command = [0_u8; 5];
    if input.read_exact(&mut command).is_err() || command[0] > 1 {
        return Ok(());
    }
    let Some(sensors) = AmdSensors::open() else {
        return Ok(());
    };
    let adapters = sensors.adapters();
    output.write_all(&[adapters.len() as u8])?;
    for adapter in adapters {
        let name = adapter.name.as_bytes();
        if name.len() > MAX_NAME_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        output.write_all(&adapter.id.to_le_bytes())?;
        output.write_all(&(name.len() as u16).to_le_bytes())?;
        output.write_all(name)?;
    }
    loop {
        let id = (command[0] == 1)
            .then(|| i32::from_le_bytes(command[1..].try_into().expect("four bytes")));
        let sample = sensors.sample(id);
        write_sample(&mut output, &sample)?;
        output.flush()?;
        if input.read_exact(&mut command).is_err() || command[0] > 1 {
            return Ok(());
        }
    }
}

fn read_bytes<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_adapters(input: &mut impl Read) -> io::Result<Arc<[Adapter]>> {
    let count = usize::from(read_bytes::<1>(input)?[0]);
    if !(1..=MAX_ADAPTERS).contains(&count) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut adapters = Vec::with_capacity(count);
    for _ in 0..count {
        let id = i32::from_le_bytes(read_bytes(input)?);
        let length = usize::from(u16::from_le_bytes(read_bytes(input)?));
        if !(1..=MAX_NAME_BYTES).contains(&length)
            || adapters.iter().any(|adapter: &Adapter| adapter.id == id)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut name = vec![0; length];
        input.read_exact(&mut name)?;
        let name = String::from_utf8(name).map_err(|_| io::ErrorKind::InvalidData)?;
        adapters.push(Adapter { id, name });
    }
    Ok(adapters.into())
}

fn write_sample(output: &mut impl Write, sample: &Sample) -> io::Result<()> {
    output.write_all(&sample.id.to_le_bytes())?;
    let GpuSensors {
        usage,
        core_mhz,
        memory_mhz,
        temp_c,
        hotspot_c,
        board_w,
        fan_rpm,
        voltage_mv,
    } = sample.sensors;
    for value in [
        usage, core_mhz, memory_mhz, temp_c, hotspot_c, board_w, fan_rpm, voltage_mv,
    ] {
        output.write_all(&value.unwrap_or(f64::NAN).to_le_bytes())?;
    }
    Ok(())
}

fn read_sample(input: &mut impl Read, adapters: &Arc<[Adapter]>) -> io::Result<Sample> {
    let id = i32::from_le_bytes(read_bytes(input)?);
    if !adapters.iter().any(|adapter| adapter.id == id) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut value = || -> io::Result<Option<f64>> {
        let value = f64::from_le_bytes(read_bytes(input)?);
        Ok(value.is_finite().then_some(value))
    };
    let sensors = GpuSensors {
        usage: value()?,
        core_mhz: value()?,
        memory_mhz: value()?,
        temp_c: value()?,
        hotspot_c: value()?,
        board_w: value()?,
        fan_rpm: value()?,
        voltage_mv: value()?,
    };
    Ok(Sample {
        adapters: Arc::clone(adapters),
        id,
        sensors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_keeps_zero_unavailable_and_adapter_identity_distinct() {
        let adapters: Arc<[Adapter]> = vec![Adapter {
            id: 7,
            name: "Fixture".into(),
        }]
        .into();
        let mut output = Vec::new();
        write_sample(
            &mut output,
            &Sample {
                adapters: Arc::clone(&adapters),
                id: 7,
                sensors: GpuSensors {
                    fan_rpm: Some(0.0),
                    voltage_mv: Some(751.0),
                    ..GpuSensors::default()
                },
            },
        )
        .unwrap();
        let reading = read_sample(&mut output.as_slice(), &adapters).unwrap();
        assert_eq!(reading.id, 7);
        assert_eq!(reading.sensors.hotspot_c, None);
        assert_eq!(reading.sensors.fan_rpm, Some(0.0));
        assert_eq!(reading.sensors.voltage_mv, Some(751.0));
        assert!(read_sample(&mut &output[..10], &adapters).is_err());
    }
}
