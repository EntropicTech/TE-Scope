use crate::{read_record, save_record};
use serde::{Deserialize, Serialize};
use std::{io, path::Path};
use time::OffsetDateTime;

const RESULT_SIZE: usize = 28;
const RESULTS: usize = 20;

#[derive(Clone)]
pub struct NvmeSelfTestLog {
    operation: u8,
    progress: Option<u8>,
    results: [[u8; RESULT_SIZE]; RESULTS],
}

#[derive(Debug, Eq, PartialEq)]
pub enum NvmeSelfTestObservation {
    Waiting,
    Running(Option<u8>),
    Finished(u8),
    Unverified,
}

impl NvmeSelfTestLog {
    pub const SIZE: usize = 4 + RESULT_SIZE * RESULTS;

    pub fn parse(page: &[u8]) -> Option<Self> {
        let (entries, _) = page.get(4..Self::SIZE)?.as_chunks::<RESULT_SIZE>();
        let progress = page[1] & 0x7f;
        let mut results: [[u8; RESULT_SIZE]; RESULTS] = entries.try_into().ok()?;
        for entry in &mut results {
            // The contents of unused slots are unspecified.
            if entry[0] & 0x0f == 0x0f {
                *entry = [0; RESULT_SIZE];
                entry[0] = 0x0f;
            }
        }
        Some(Self {
            operation: page[0] & 0x0f,
            progress: (progress <= 100).then_some(progress),
            results,
        })
    }

    pub fn idle(&self) -> bool {
        self.operation == 0
    }

    pub fn since(&self, before: &Self) -> NvmeSelfTestObservation {
        match self.operation {
            1 => return NvmeSelfTestObservation::Running(self.progress),
            0 => {}
            _ => return NvmeSelfTestObservation::Unverified,
        }
        if self.results == before.results {
            return NvmeSelfTestObservation::Waiting;
        }
        let code = self.results[0][0];
        if code >> 4 == 1 && code & 0x0f <= 9 && self.results[1..] == before.results[..RESULTS - 1]
        {
            NvmeSelfTestObservation::Finished(code & 0x0f)
        } else {
            NvmeSelfTestObservation::Unverified
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
pub enum SmartTestState {
    Checking,
    Unsupported,
    Unavailable,
    AlreadyRunning,
    AwaitingConfirmation,
    Declined,
    ConfirmationUnavailable,
    Starting,
    StartNotConfirmed {
        windows_error: Option<i32>,
        protocol_status: Option<u32>,
        protocol_error: Option<u32>,
    },
    Running {
        progress: Option<u8>,
    },
    Finished {
        result_code: u8,
    },
    VerificationUnavailable,
    TimedOut,
}

impl SmartTestState {
    pub fn summary(self) -> &'static str {
        match self {
            Self::Checking => "Checking the drive and its self-test log.",
            Self::Unsupported => "The drive does not report support for this NVMe self-test.",
            Self::Unavailable => {
                "Windows could not identify the drive or read its self-test capabilities and log."
            }
            Self::AlreadyRunning => "The drive reports a self-test already in progress.",
            Self::AwaitingConfirmation => "Waiting for your confirmation in the Windows dialog.",
            Self::Declined => "Self-test declined.",
            Self::ConfirmationUnavailable => {
                "Windows could not display the self-test confirmation."
            }
            Self::Starting => "Sending the short self-test request.",
            Self::StartNotConfirmed { .. } => {
                "Windows did not confirm that the drive accepted the self-test."
            }
            Self::Running { .. } => "Waiting for the drive to report the short self-test result.",
            Self::Finished { result_code: 0 } => "The short self-test passed.",
            Self::Finished {
                result_code: 1..=4 | 8..=9,
            } => "The drive reports that the self-test was aborted.",
            Self::Finished { result_code: 5 } => {
                "The drive reported a self-test error before completion."
            }
            Self::Finished { result_code: 6..=7 } => {
                "The drive reported a failed self-test segment."
            }
            Self::Finished { .. } | Self::VerificationUnavailable => {
                "The result of this self-test could not be verified."
            }
            Self::TimedOut => {
                "The drive did not report a verifiable result within the monitoring window."
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SmartTestReport {
    schema_version: u32,
    pub disk_number: u32,
    pub model: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    pub state: SmartTestState,
}

impl SmartTestReport {
    pub fn new(disk_number: u32) -> Self {
        Self {
            schema_version: 1,
            disk_number,
            model: None,
            updated_at: OffsetDateTime::now_utc(),
            state: SmartTestState::Checking,
        }
    }

    pub fn update(&mut self, state: SmartTestState) {
        self.updated_at = OffsetDateTime::now_utc();
        self.state = state;
    }

    pub fn read(path: &Path) -> io::Result<Self> {
        let record: Self = read_record(path, 4 * 1024)?;
        if record.schema_version != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported SMART test record schema",
            ));
        }
        Ok(record)
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        save_record(path, self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(entries: &[(u8, u8)]) -> [u8; NvmeSelfTestLog::SIZE] {
        let mut bytes = [0; NvmeSelfTestLog::SIZE];
        let (slots, _) = bytes[4..].as_chunks_mut::<RESULT_SIZE>();
        for result in &mut *slots {
            result[0] = 0x0f;
        }
        for (entry, &(code, hours)) in slots.iter_mut().zip(entries) {
            entry[0] = code;
            entry[4] = hours;
        }
        bytes
    }

    #[test]
    fn self_test_log_requires_a_new_short_result() {
        let bytes = fixture(&[(0x10, 68), (0x20, 60)]);
        let baseline = NvmeSelfTestLog::parse(&bytes).unwrap();
        assert!(baseline.idle());
        assert_eq!(baseline.since(&baseline), NvmeSelfTestObservation::Waiting);
        for (entries, expected) in [
            (
                &[(0x10, 68), (0x10, 68), (0x20, 60)][..],
                NvmeSelfTestObservation::Finished(0),
            ),
            (
                &[(0x17, 69), (0x10, 68), (0x20, 60)],
                NvmeSelfTestObservation::Finished(7),
            ),
            (
                &[(0x11, 69), (0x10, 68), (0x20, 60)],
                NvmeSelfTestObservation::Finished(1),
            ),
            (
                &[(0x20, 69), (0x10, 68), (0x20, 60)],
                NvmeSelfTestObservation::Unverified,
            ),
            (
                &[(0x10, 70), (0x10, 69), (0x10, 68), (0x20, 60)],
                NvmeSelfTestObservation::Unverified,
            ),
        ] {
            assert_eq!(
                NvmeSelfTestLog::parse(&fixture(entries))
                    .unwrap()
                    .since(&baseline),
                expected
            );
        }
        assert!(NvmeSelfTestLog::parse(&bytes[..512]).is_none());
    }

    #[test]
    fn progress_is_only_reported_for_a_running_short_test() {
        let mut bytes = fixture(&[]);
        let baseline = NvmeSelfTestLog::parse(&bytes).unwrap();
        bytes[0] = 1;
        bytes[1] = 128 | 34;
        assert_eq!(
            NvmeSelfTestLog::parse(&bytes).unwrap().since(&baseline),
            NvmeSelfTestObservation::Running(Some(34))
        );
        bytes[1] = 101;
        assert_eq!(
            NvmeSelfTestLog::parse(&bytes).unwrap().since(&baseline),
            NvmeSelfTestObservation::Running(None)
        );
        bytes[0] = 2;
        let extended = NvmeSelfTestLog::parse(&bytes).unwrap();
        assert!(!extended.idle());
        assert_eq!(
            extended.since(&baseline),
            NvmeSelfTestObservation::Unverified
        );
    }
}
