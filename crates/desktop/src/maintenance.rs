use crate::{jobs, read_result};
use eframe::egui;
use optimizer_core::{Health, ScanRecord};
use optimizer_windows::{SCAN_ATTEMPT_RECORD, SCAN_RECORD, schedule};
use std::{io, path::PathBuf, sync::mpsc::Receiver};
use time::OffsetDateTime;

pub struct ScanResults {
    pub completed: io::Result<Option<ScanRecord>>,
    pub attempt: io::Result<Option<ScanRecord>>,
}

impl Default for ScanResults {
    fn default() -> Self {
        Self {
            completed: Ok(None),
            attempt: Ok(None),
        }
    }
}

impl ScanResults {
    pub fn read(root: &io::Result<PathBuf>) -> Self {
        // Read the checkpoint first. A completed record published between the
        // two reads can then supersede its own checkpoint immediately.
        let attempt = read_result(root, SCAN_ATTEMPT_RECORD, ScanRecord::read);
        let completed = read_result(root, SCAN_RECORD, ScanRecord::read);
        Self::select(completed, attempt)
    }

    fn select(
        mut completed: io::Result<Option<ScanRecord>>,
        mut attempt: io::Result<Option<ScanRecord>>,
    ) -> Self {
        let finished =
            |scan: &ScanRecord| scan.completed_at.is_some() && scan.health != Health::InProgress;
        if attempt
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .is_some_and(finished)
        {
            attempt = Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unexpected completed scan in the attempt record",
            ));
        }
        if let Ok(slot) = &mut completed
            && slot.as_ref().is_some_and(|scan| !finished(scan))
        {
            let legacy = slot.take().expect("checked incomplete legacy result");
            if attempt
                .as_ref()
                .ok()
                .and_then(Option::as_ref)
                .is_none_or(|current| current.started_at < legacy.started_at)
            {
                attempt = Ok(Some(legacy));
            }
        }
        if let Ok(Some(scan)) = &completed
            && let Ok(Some(current)) = &attempt
            && current.started_at <= scan.started_at
        {
            attempt = Ok(None);
        }
        Self { completed, attempt }
    }

    pub fn evidence(&self) -> Option<&ScanRecord> {
        value(&self.completed).or_else(|| value(&self.attempt))
    }

    pub fn error(&self) -> Option<&io::Error> {
        self.completed
            .as_ref()
            .err()
            .or_else(|| self.attempt.as_ref().err())
    }
}

pub fn value<T>(result: &io::Result<Option<T>>) -> Option<&T> {
    result.as_ref().ok().and_then(Option::as_ref)
}

#[derive(Default)]
pub struct ScheduleStatus {
    job: Option<Receiver<io::Result<Option<schedule::ScheduledScan>>>>,
    pub result: Option<io::Result<Option<schedule::ScheduledScan>>>,
    pub checked_at: Option<OffsetDateTime>,
}

impl ScheduleStatus {
    pub fn refresh(&mut self, ctx: &egui::Context) {
        if self.job.is_some() {
            return;
        }
        match jobs::start(ctx, "read-maintenance-schedule", schedule::read) {
            Ok(job) => self.job = Some(job),
            Err(error) => self.set(Err(error)),
        }
    }

    pub fn poll(&mut self) {
        if let Some(result) = jobs::poll(&mut self.job) {
            self.set(result);
        }
    }

    pub fn checking(&self) -> bool {
        self.job.is_some()
    }

    fn set(&mut self, result: io::Result<Option<schedule::ScheduledScan>>) {
        self.result = Some(result);
        self.checked_at = Some(OffsetDateTime::now_utc());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    fn started(at: OffsetDateTime) -> ScanRecord {
        let mut scan = ScanRecord::started();
        scan.started_at = at;
        scan
    }

    #[test]
    fn incomplete_scan_never_supersedes_completed_evidence() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let mut last = started(now);
        last.health = Health::Healthy;
        last.completed_at = Some(now + Duration::minutes(3));
        let next = started(now + Duration::days(7));
        let both = ScanResults::select(Ok(Some(last.clone())), Ok(Some(next.clone())));
        assert_eq!(both.evidence().unwrap().started_at, now);
        assert_eq!(value(&both.attempt).unwrap().started_at, next.started_at);

        let mut completed = next.clone();
        completed.health = Health::Inconclusive;
        completed.completed_at = Some(next.started_at + Duration::minutes(3));
        let just_finished = ScanResults::select(Ok(Some(completed)), Ok(Some(next.clone())));
        assert_eq!(
            just_finished.evidence().unwrap().health,
            Health::Inconclusive
        );
        assert!(value(&just_finished.attempt).is_none());

        let older_layout = ScanResults::select(Ok(Some(next)), Ok(None));
        assert!(value(&older_layout.completed).is_none());
        assert_eq!(older_layout.evidence().unwrap().health, Health::InProgress);

        let unavailable = Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unreadable checkpoint",
        ));
        let with_error = ScanResults::select(Ok(Some(last)), unavailable);
        assert_eq!(with_error.evidence().unwrap().health, Health::Healthy);
        assert_eq!(
            with_error.error().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
