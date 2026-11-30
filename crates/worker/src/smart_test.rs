use optimizer_core::{
    NvmeSelfTestLog, NvmeSelfTestObservation, RepairConfirmation, SmartTestReport, SmartTestState,
};
use optimizer_windows::{manual, storage::self_test::NvmeTestDrive};
use std::{
    io,
    path::Path,
    thread,
    time::{Duration, Instant},
};

const POLL_INTERVAL: Duration = Duration::from_secs(5);
const MONITOR_LIMIT: Duration = Duration::from_secs(180);

pub fn run(number: u32, path: &Path) -> io::Result<()> {
    let mut report = SmartTestReport::new(number);
    report.save(path)?;
    let drive = match NvmeTestDrive::open_for_test(number) {
        Ok(drive) => drive,
        Err(state) => {
            report.update(state);
            return report.save(path);
        }
    };
    report.model = drive.model.clone();
    let mut publish = |state| {
        report.update(state);
        report.save(path)
    };
    match drive.supports_self_test() {
        Some(true) => {}
        Some(false) => return publish(SmartTestState::Unsupported),
        None => return publish(SmartTestState::Unavailable),
    }
    if let Err(state) = idle_log(&drive) {
        return publish(state);
    }
    publish(SmartTestState::AwaitingConfirmation)?;
    match manual::confirm_smart_short(
        number,
        drive.model.as_deref().unwrap_or("Model unavailable"),
    ) {
        RepairConfirmation::Approved => {}
        RepairConfirmation::Declined => return publish(SmartTestState::Declined),
        RepairConfirmation::Unavailable { .. } => {
            return publish(SmartTestState::ConfirmationUnavailable);
        }
    }
    let baseline = match idle_log(&drive) {
        Ok(log) => log,
        Err(state) => return publish(state),
    };
    publish(SmartTestState::Starting)?;
    if let Err(state) = drive.start_short() {
        return publish(state);
    }
    let deadline = Instant::now() + MONITOR_LIMIT;
    let mut last = SmartTestState::Running { progress: None };
    let _ = publish(last);
    loop {
        let observation = drive.log().map(|log| log.since(&baseline));
        match observation {
            Some(NvmeSelfTestObservation::Running(progress)) => {
                let state = SmartTestState::Running { progress };
                if state != last && publish(state).is_ok() {
                    last = state;
                }
            }
            Some(NvmeSelfTestObservation::Finished(result_code)) => {
                return publish(SmartTestState::Finished { result_code });
            }
            Some(NvmeSelfTestObservation::Unverified) => {
                return publish(SmartTestState::VerificationUnavailable);
            }
            Some(NvmeSelfTestObservation::Waiting) | None => {}
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return publish(if observation.is_some() {
                SmartTestState::TimedOut
            } else {
                SmartTestState::VerificationUnavailable
            });
        }
        thread::sleep(remaining.min(POLL_INTERVAL));
    }
}

fn idle_log(drive: &NvmeTestDrive) -> Result<NvmeSelfTestLog, SmartTestState> {
    let log = drive.log().ok_or(SmartTestState::Unavailable)?;
    if !log.idle() {
        return Err(SmartTestState::AlreadyRunning);
    }
    Ok(log)
}
