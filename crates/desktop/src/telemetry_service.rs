//! One on-demand, unelevated collector for the dashboard, monitor, and recording.

use crate::{
    capture::measure,
    charts::Point,
    telemetry::{CollectorRequest, Frame, FrameBuilder, Reading, Sampler, SensorFrame},
    telemetry_profiles::{GameRequest, Request},
};
use eframe::egui;
use optimizer_core::capture::{Capture, End, INTERVAL_MS, Length, Sample, radeon_model_label};
use optimizer_windows::{
    amd_sensors::{GpuSensors, Sample as AmdSample},
    game_frames::{Status as FrameStatus, Target, Trace},
    telemetry_pipe::{self, Endpoint},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{BTreeMap, VecDeque},
    fs::File,
    io::{self, Read, Write},
    process::{Command, Stdio},
    sync::{
        Arc,
        mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError},
    },
    thread,
    time::{Duration, Instant},
};
use time::OffsetDateTime;

pub const ARGUMENT: &str = "--telemetry-service";
const INTERVAL: Duration = Duration::from_millis(INTERVAL_MS);
const EXIT_GRACE: Duration = Duration::from_secs(3);
const HISTORY_POINTS: usize = 121;
const MAX_REQUEST: usize = 4096;
const MAX_REPLY: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Serialize, Deserialize)]
pub enum CaptureAction {
    Start { length: Length, radeon: Option<i32> },
    Stop,
}

#[derive(Serialize, Deserialize)]
struct Poll {
    view: Option<Request>,
    after: Option<Duration>,
    capture: Option<CaptureAction>,
    capture_seen: Option<Duration>,
    dashboard: bool,
}

#[derive(Default, Serialize, Deserialize)]
pub struct Snapshot {
    pub points: Vec<Point>,
    pub frame: Option<Arc<Frame>>,
    pub last_amd: Option<AmdSample>,
    pub recording: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording_radeon_model: Option<String>,
    pub action_received: bool,
    capture_time: Option<Duration>,
    pub capture: Option<Arc<Capture>>,
}

enum Message {
    Joined(u64),
    Poll(u64, Poll, SyncSender<Snapshot>),
    Left(u64),
}

struct Collector {
    sampler: Sampler,
    builder: FrameBuilder,
    game: GameCollector,
    previous: Option<Instant>,
    next: Instant,
}

#[derive(Default)]
struct GameCollector(Option<(GameRequest, Result<Trace, FrameStatus>)>);

impl GameCollector {
    fn request(&mut self, requested: Option<GameRequest>) {
        if self.0.as_ref().map(|(request, _)| *request) != requested {
            self.0 = None;
            self.0 = requested.map(|request| {
                let trace =
                    Trace::start(request.target).map_err(|error| match error.raw_os_error() {
                        Some(87 | 1168) => FrameStatus::Exited,
                        code => FrameStatus::Error(code.unwrap_or(0) as u32),
                    });
                (request, trace)
            });
        }
    }

    fn sample(&mut self) -> Option<(Target, FrameStatus)> {
        let (request, trace) = self.0.as_mut()?;
        let status = match trace {
            Ok(trace) => trace.sample(),
            Err(status) => *status,
        };
        if matches!(status, FrameStatus::Exited | FrameStatus::Error(_)) {
            *trace = Err(status);
        }
        Some((request.target, status))
    }
}

struct Recording {
    length: Length,
    started: Instant,
    started_at: OffsetDateTime,
    samples: Vec<Sample>,
    primed: bool,
    radeon: Option<RadeonTarget>,
}

struct RadeonTarget {
    id: i32,
    name: Option<String>,
}

impl RadeonTarget {
    fn read(&mut self, sensors: &SensorFrame) -> GpuSensors {
        let Some(sample) = sensors.samples().iter().find(|sample| sample.id == self.id) else {
            return GpuSensors::default();
        };
        let Some(adapter) = sample.adapters.iter().find(|adapter| adapter.id == self.id) else {
            return GpuSensors::default();
        };
        let name = self.name.get_or_insert_with(|| adapter.name.clone());
        if *name == adapter.name {
            sample.sensors
        } else {
            GpuSensors::default()
        }
    }

    fn model(&self) -> &str {
        self.name
            .as_deref()
            .and_then(radeon_model_label)
            .unwrap_or("AMD Radeon")
    }
}

impl Recording {
    fn new(length: Length, radeon: Option<RadeonTarget>) -> Self {
        Self {
            length,
            started: Instant::now(),
            started_at: OffsetDateTime::now_utc(),
            samples: Vec::with_capacity(length.seconds() as usize),
            primed: false,
            radeon,
        }
    }

    fn deadline(&self) -> Instant {
        self.started + Duration::from_secs(self.length.seconds())
    }

    fn finish(self, outcome: End) -> Capture {
        Capture {
            started_at: self.started_at,
            finished_at: OffsetDateTime::now_utc(),
            requested_seconds: self.length.seconds(),
            nominal_interval_ms: INTERVAL_MS,
            outcome,
            radeon_model: self.radeon.as_ref().map(|target| target.model().into()),
            samples: self.samples,
        }
    }
}

#[derive(Default)]
struct Service {
    views: BTreeMap<u64, Option<Request>>,
    collector: Option<Collector>,
    points: VecDeque<Point>,
    frame: Option<Arc<Frame>>,
    last_amd: Option<AmdSample>,
    recording: Option<Recording>,
    capture: Option<(Duration, Arc<Capture>)>,
}

impl Service {
    fn tick(&mut self, now: Instant) {
        self.finish_if_due(now);
        if self.recording.is_none() && !self.views.values().any(Option::is_some) {
            self.collector = None;
            return;
        }
        let collector = self.collector.get_or_insert_with(|| Collector {
            sampler: Sampler::new(),
            builder: FrameBuilder::new(),
            game: GameCollector::default(),
            previous: None,
            next: now,
        });
        collector.game.request(
            self.views
                .values()
                .flatten()
                .copied()
                .find_map(Request::requested_game),
        );
        if now < collector.next {
            return;
        }
        let mut request = CollectorRequest::default();
        for view in self.views.values().flatten() {
            request.add(*view);
        }
        if let Some(target) = self
            .recording
            .as_ref()
            .and_then(|recording| recording.radeon.as_ref())
        {
            let pinned = Some(target.id);
            request.sensors.retain(|id| *id != pinned);
            request.sensors.insert(0, pinned);
        }
        let measurements = collector.sampler.sample(&request, self.recording.is_some());
        let game = collector.game.sample();
        // Optional sensor reads may block. Timestamp the completed observation so
        // their variable wait does not pass for time between counter endpoints.
        let sampled_at = Instant::now();
        let elapsed = collector
            .previous
            .replace(sampled_at)
            .map(|previous| sampled_at.duration_since(previous));
        let mut reading = collector.builder.build(
            telemetry_pipe::boot_time(),
            OffsetDateTime::now_utc(),
            elapsed,
            measurements,
        );
        reading.frame.game = game;
        if let Some((target, FrameStatus::Live(rates))) = reading.frame.game {
            reading.point.game = Some((target, rates));
        }
        collector.next = now + INTERVAL;
        self.record_sample(&reading, sampled_at, elapsed);
        self.publish(reading, elapsed.is_none());
    }

    fn record_sample(&mut self, reading: &Reading, sampled_at: Instant, elapsed: Option<Duration>) {
        self.finish_if_due(sampled_at);
        if let Some(recording) = &mut self.recording {
            if recording.primed
                && let Some(elapsed) = elapsed
            {
                let radeon = recording
                    .radeon
                    .as_mut()
                    .map(|target| target.read(&reading.frame.amd));
                recording.samples.push(measure(
                    reading,
                    sampled_at.duration_since(recording.started),
                    elapsed,
                    radeon,
                ));
            }
            recording.primed = true;
        }
    }

    fn finish_if_due(&mut self, now: Instant) {
        if self
            .recording
            .as_ref()
            .is_some_and(|recording| now >= recording.deadline())
        {
            self.finish(End::Completed);
        }
    }

    fn publish(&mut self, mut reading: Reading, fresh_baseline: bool) {
        if let Some(last) = self.points.back() {
            let gap = reading.point.sampled_at.saturating_sub(last.sampled_at);
            // Keep the preceding graph visible after a long pause. Hover uses the real
            // elapsed time, and the first point after the gap is never joined to the last.
            let chart_gap = if fresh_baseline {
                gap.min(Duration::from_secs(3))
            } else {
                gap
            };
            reading.point.at = last.at + chart_gap;
            reading.point.resumed = fresh_baseline;
        }
        // Only the sanitized recording can carry process measurements across the pipe.
        reading.frame.processes = None;
        if let Some(sample) = reading.frame.amd.samples().first() {
            self.last_amd = Some(sample.clone());
        }
        self.frame = Some(Arc::new(reading.frame));
        if self.points.len() >= HISTORY_POINTS {
            self.points.pop_front();
        }
        self.points.push_back(reading.point);
    }

    fn finish(&mut self, reason: End) {
        if let Some(recording) = self.recording.take() {
            self.capture = Some((
                telemetry_pipe::boot_time(),
                Arc::new(recording.finish(reason)),
            ));
        }
    }

    fn poll(&mut self, id: u64, poll: Poll) -> Snapshot {
        self.views.insert(id, poll.view);
        if poll.dashboard {
            match poll.capture {
                Some(CaptureAction::Start { length, radeon }) if self.recording.is_none() => {
                    let radeon = radeon.map(|id| RadeonTarget {
                        id,
                        name: self.last_amd.as_ref().and_then(|sample| {
                            sample
                                .adapters
                                .iter()
                                .find(|adapter| adapter.id == id)
                                .map(|adapter| adapter.name.clone())
                        }),
                    });
                    self.recording = Some(Recording::new(length, radeon));
                }
                Some(CaptureAction::Stop) => self.finish(End::Stopped),
                _ => {}
            }
        }
        let points: Vec<_> = self
            .points
            .iter()
            .filter(|point| poll.after.is_none_or(|after| point.sampled_at > after))
            .cloned()
            .collect();
        let send_frame = !points.is_empty();
        let capture = self
            .capture
            .as_ref()
            .filter(|(time, _)| poll.dashboard && Some(*time) != poll.capture_seen);
        Snapshot {
            points,
            frame: if send_frame { self.frame.clone() } else { None },
            last_amd: if send_frame {
                self.last_amd.clone()
            } else {
                None
            },
            recording: self.recording.is_some(),
            recording_radeon_model: self
                .recording
                .as_ref()
                .and_then(|recording| recording.radeon.as_ref())
                .map(|target| target.model().into()),
            action_received: poll.capture.is_some(),
            capture_time: capture.map(|(time, _)| *time),
            capture: capture.map(|(_, capture)| Arc::clone(capture)),
        }
    }

    fn deadline(&self, idle: Option<Instant>) -> Option<Instant> {
        [
            idle,
            self.collector.as_ref().map(|collector| collector.next),
            self.recording.as_ref().map(Recording::deadline),
        ]
        .into_iter()
        .flatten()
        .min()
    }
}

pub fn run() -> io::Result<()> {
    let endpoint = Endpoint::current()?;
    let Some(_instance) = endpoint.claim_listener()? else {
        return Ok(());
    };
    let first = endpoint.listen()?;
    let (messages, inbox) = mpsc::channel();
    thread::Builder::new()
        .name("telemetry-connections".into())
        .spawn(move || listen(endpoint, first, messages))?;

    let mut service = Service::default();
    let mut idle = Some(Instant::now() + EXIT_GRACE);
    loop {
        let now = Instant::now();
        service.tick(now);
        if service.views.is_empty() && service.recording.is_none() {
            if now >= *idle.get_or_insert(now + EXIT_GRACE) {
                return Ok(());
            }
        } else {
            idle = None;
        }
        let message = match service.deadline(idle) {
            Some(deadline) => {
                inbox.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            }
            None => inbox.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        match message {
            Ok(Message::Joined(id)) => {
                service.views.insert(id, None);
            }
            Ok(Message::Poll(id, poll, reply)) => {
                let _ = reply.send(service.poll(id, poll));
            }
            Ok(Message::Left(id)) => {
                service.views.remove(&id);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        }
    }
}

fn listen(endpoint: Endpoint, mut pipe: File, messages: Sender<Message>) {
    for id in 1.. {
        if telemetry_pipe::accept(&pipe).is_ok() {
            let sender = messages.clone();
            if thread::Builder::new()
                .name("telemetry-view".into())
                .spawn(move || serve(id, pipe, sender))
                .is_err()
            {
                return;
            }
        }
        match endpoint.listen() {
            Ok(next) => pipe = next,
            Err(_) => return,
        }
    }
}

fn serve(id: u64, mut pipe: File, messages: Sender<Message>) {
    if messages.send(Message::Joined(id)).is_err() {
        return;
    }
    while let Ok(poll) = read::<Poll>(&mut pipe, MAX_REQUEST) {
        let (reply, result) = mpsc::sync_channel(1);
        if messages.send(Message::Poll(id, poll, reply)).is_err() {
            break;
        }
        let Ok(snapshot) = result.recv() else { break };
        if write(&mut pipe, &snapshot, MAX_REPLY).is_err() {
            break;
        }
    }
    let _ = messages.send(Message::Left(id));
}

fn read<T: DeserializeOwned>(stream: &mut File, maximum: usize) -> io::Result<T> {
    let mut header = [0; 4];
    stream.read_exact(&mut header)?;
    let length = u32::from_le_bytes(header) as usize;
    if !(1..=maximum).contains(&length) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes).map_err(io::Error::other)
}

fn write<T: Serialize>(stream: &mut File, data: &T, maximum: usize) -> io::Result<()> {
    let bytes = serde_json::to_vec(data).map_err(io::Error::other)?;
    if bytes.len() > maximum {
        return Err(io::ErrorKind::InvalidData.into());
    }
    stream.write_all(&(bytes.len() as u32).to_le_bytes())?;
    stream.write_all(&bytes)
}

struct Transport {
    commands: Sender<Poll>,
    replies: Receiver<io::Result<Snapshot>>,
}

#[derive(Default)]
pub struct Client {
    transport: Option<Transport>,
    pending: bool,
    sent: Option<Request>,
    next_poll: Option<Instant>,
    latest: Option<Duration>,
    capture_seen: Option<Duration>,
    capture_action: Option<CaptureAction>,
    pub error: Option<String>,
}

impl Client {
    pub fn update(
        &mut self,
        ctx: &egui::Context,
        view: Option<Request>,
        dashboard: bool,
        poll_hidden: bool,
        capture: Option<CaptureAction>,
    ) -> Option<Snapshot> {
        if capture.is_some() {
            self.capture_action = capture;
        }
        if self.transport.is_none() {
            if view.is_none() && self.capture_action.is_none() {
                self.error = None;
                return None;
            }
            if self.error.is_some() && capture.is_none() {
                return None;
            }
            match Transport::start(ctx.clone()) {
                Ok(transport) => {
                    self.transport = Some(transport);
                    self.sent = None;
                    self.error = None;
                    self.pending = false;
                    self.next_poll = None;
                }
                Err(error) => {
                    self.error = Some(error.to_string());
                    return None;
                }
            }
        }
        let transport = self.transport.as_ref().expect("connected above");
        let snapshot = match transport.replies.try_recv() {
            Ok(Ok(snapshot)) => {
                self.pending = false;
                if let Some(point) = snapshot.points.last() {
                    self.latest = Some(point.sampled_at);
                }
                if let Some(time) = snapshot.capture_time {
                    self.capture_seen = Some(time);
                }
                Some(snapshot)
            }
            Err(TryRecvError::Empty) => None,
            failure => {
                self.error = Some(match failure {
                    Ok(Err(error)) => error.to_string(),
                    _ => "The telemetry connection closed.".into(),
                });
                self.transport = None;
                self.pending = false;
                return None;
            }
        };
        if !self.pending {
            let now = Instant::now();
            let polling = view.is_some() || poll_hidden;
            let due = self.next_poll.is_none_or(|next| now >= next);
            if self.sent != view || self.capture_action.is_some() || polling && due {
                let poll = Poll {
                    view,
                    after: self.latest,
                    capture: self.capture_action.take(),
                    capture_seen: self.capture_seen,
                    dashboard,
                };
                if transport.commands.send(poll).is_ok() {
                    self.sent = view;
                    self.next_poll = Some(now + INTERVAL);
                    self.pending = true;
                }
            } else if polling && let Some(next) = self.next_poll {
                ctx.request_repaint_after(next.saturating_duration_since(now));
            }
        }
        snapshot
    }
}

impl Transport {
    fn start(ctx: egui::Context) -> io::Result<Self> {
        let (commands, requests) = mpsc::channel();
        let (reply, replies) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("telemetry-client".into())
            .spawn(move || {
                let result = (|| -> io::Result<()> {
                    let mut pipe = connect()?;
                    while let Ok(poll) = requests.recv() {
                        write(&mut pipe, &poll, MAX_REQUEST)?;
                        let snapshot = read(&mut pipe, MAX_REPLY)?;
                        if reply.send(Ok(snapshot)).is_err() {
                            break;
                        }
                        ctx.request_repaint();
                    }
                    Ok(())
                })();
                if let Err(error) = result {
                    let _ = reply.send(Err(error));
                    ctx.request_repaint();
                }
            })?;
        Ok(Self { commands, replies })
    }
}

fn connect() -> io::Result<File> {
    let endpoint = Endpoint::current()?;
    if let Ok(pipe) = endpoint.connect() {
        return Ok(pipe);
    }
    Command::new(std::env::current_exe()?)
        .arg(ARGUMENT)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match endpoint.connect() {
            Ok(pipe) => return Ok(pipe),
            Err(error) if Instant::now() >= deadline => return Err(error),
            Err(_) => thread::sleep(Duration::from_millis(25)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::{Measurements, SensorFrame};

    fn viewer(view: Option<Request>, after: Option<Duration>) -> Poll {
        Poll {
            view,
            after,
            capture: None,
            capture_seen: None,
            dashboard: true,
        }
    }

    #[test]
    #[ignore = "requires the running DXGI 60 FPS fixture and Windows ETW permission"]
    fn frame_trace_leaves_no_windows_session_when_no_view_requests_it() {
        use crate::telemetry_profiles::OptionalMetrics;
        let game = optimizer_windows::game_frames::windows()
            .into_iter()
            .find(|window| window.title == "DXGI 60 FPS fixture")
            .expect("running graphics fixture");
        let trace_active = || {
            let system = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap());
            let result = Command::new(system.join("System32").join("logman.exe"))
                .args(["query", "-ets"])
                .output()
                .expect("query Windows ETW sessions");
            assert!(result.status.success(), "ETW inventory failed");
            String::from_utf8_lossy(&result.stdout).contains("TE Windows Optimizer Game Frames")
        };
        let mut service = Service::default();
        let base = Request::default();
        let observing = Request {
            game: Some(GameRequest {
                target: game.target,
                attempt: 1,
            }),
            monitor: Some(OptionalMetrics {
                game: true,
                ..Default::default()
            }),
            ..base
        };
        service.poll(1, viewer(Some(base), None));
        service.poll(2, viewer(Some(base), None));
        service.tick(Instant::now());
        assert!(!trace_active(), "visible telemetry without frame cards");

        service.poll(2, viewer(Some(observing), None));
        service.tick(Instant::now());
        assert!(trace_active(), "visible frame cards with a chosen game");
        for _ in 0..4 {
            thread::sleep(INTERVAL);
            service.tick(Instant::now());
        }
        assert!(
            service.points.iter().any(|point| point.game.is_some()),
            "game sample reached shared history"
        );

        service.poll(
            2,
            viewer(
                Some(Request {
                    game: observing.game,
                    ..Default::default()
                }),
                None,
            ),
        );
        service.tick(Instant::now());
        assert!(
            !trace_active(),
            "switched to a template without frame cards"
        );
        assert!(service.collector.is_some(), "regular telemetry continues");

        service.poll(2, viewer(Some(observing), None));
        service.tick(Instant::now());
        assert!(trace_active(), "restored frame-card demand");
        service.poll(2, viewer(None, None));
        service.tick(Instant::now());
        assert!(
            !trace_active(),
            "frame view hidden while dashboard remains live"
        );

        service.poll(1, viewer(None, None));
        service.tick(Instant::now());
        assert!(service.collector.is_none());
        assert!(!trace_active(), "both views hidden");
    }

    #[test]
    fn shared_history_survives_pause_and_a_long_resume_gap() {
        let mut service = Service::default();
        let mut builder = FrameBuilder::default();
        let mut reading = |seconds| {
            builder.build(
                Duration::from_secs(seconds),
                OffsetDateTime::UNIX_EPOCH,
                None,
                Measurements::default(),
            )
        };
        service.publish(reading(30), true);
        service.publish(reading(31), false);
        let initial = service.poll(1, viewer(Some(Request::default()), None));
        assert_eq!(initial.points.len(), 2);
        assert_eq!(
            service
                .poll(2, viewer(Some(Request::default()), None))
                .points
                .len(),
            2
        );
        service.poll(1, viewer(None, None));
        service.poll(2, viewer(None, None));
        service.tick(Instant::now());
        assert!(service.collector.is_none());
        let paused = service.poll(2, viewer(None, None));
        assert_eq!(paused.points[1].sampled_at, Duration::from_secs(31));
        assert_eq!(paused.points.len(), 2);

        service.publish(reading(400), true);
        let resumed = service.poll(
            2,
            viewer(Some(Request::default()), Some(paused.points[1].sampled_at)),
        );
        let point = &resumed.points[0];
        assert_eq!(resumed.points.len(), 1);
        assert!(point.resumed);
        assert_eq!(point.at, Duration::from_secs(34));
        assert_eq!(point.sampled_at, Duration::from_secs(400));
        assert_eq!(
            service
                .poll(3, viewer(Some(Request::default()), None))
                .points
                .len(),
            3
        );
    }

    #[test]
    fn radeon_recording_uses_the_pinned_adapter_and_preserves_missing_samples() {
        use optimizer_windows::amd_sensors::Adapter;

        let adapters = Arc::from([
            Adapter {
                id: 1,
                name: "Fixture Integrated".into(),
            },
            Adapter {
                id: 2,
                name: "Fixture Discrete".into(),
            },
        ]);
        let sample = |id, voltage_mv| AmdSample {
            adapters: Arc::clone(&adapters),
            id,
            sensors: GpuSensors {
                voltage_mv: Some(voltage_mv),
                ..Default::default()
            },
        };
        let mut service = Service {
            last_amd: Some(sample(1, 600.0)),
            ..Default::default()
        };
        let mut poll = viewer(Some(Request::default()), None);
        poll.capture = Some(CaptureAction::Start {
            length: Length::ThirtySeconds,
            radeon: Some(2),
        });
        assert!(service.poll(1, poll).recording);
        service.poll(1, viewer(None, None));
        service.poll(
            2,
            viewer(
                Some(Request {
                    profile: crate::telemetry_profiles::Profile::Undervolt,
                    amd_adapter: Some(1),
                    sensor_retry: 0,
                    monitor: None,
                    game: None,
                }),
                None,
            ),
        );

        let target = service.recording.as_mut().unwrap().radeon.as_mut().unwrap();
        let unrelated = SensorFrame::Sample(vec![sample(1, 600.0)]);
        assert_eq!(target.read(&unrelated).voltage_mv, None);
        let both = SensorFrame::Sample(vec![sample(1, 600.0), sample(2, 700.0)]);
        assert_eq!(target.read(&both).voltage_mv, Some(700.0));
        assert_eq!(target.read(&SensorFrame::Unavailable).voltage_mv, None);
        let mut replaced = sample(2, 800.0);
        Arc::make_mut(&mut replaced.adapters)[1].name = "Replacement Radeon".into();
        assert_eq!(
            target.read(&SensorFrame::Sample(vec![replaced])).voltage_mv,
            None
        );
        service.finish(End::Stopped);
        assert_eq!(
            service.capture.unwrap().1.radeon_model.as_deref(),
            Some("Fixture Discrete")
        );
    }

    #[test]
    fn recording_uses_observation_endpoints_and_excludes_late_samples() {
        let recording = Recording::new(Length::ThirtySeconds, None);
        let start = recording.started;
        let utc = recording.started_at;
        let mut service = Service {
            recording: Some(recording),
            ..Service::default()
        };
        let mut builder = FrameBuilder::default();
        let mut previous = start;
        for offset_ms in [250, 1700, 30_150] {
            let at = start + Duration::from_millis(offset_ms);
            let elapsed = at.duration_since(previous);
            let reading = builder.build(
                Duration::from_millis(offset_ms),
                utc + time::Duration::milliseconds(offset_ms as i64),
                Some(elapsed),
                Measurements::default(),
            );
            service.record_sample(&reading, at, Some(elapsed));
            previous = at;
        }
        let (_, capture) = service.capture.unwrap();
        assert_eq!(capture.outcome, End::Completed);
        assert_eq!(capture.samples.len(), 1);
        let sample = &capture.samples[0];
        assert_eq!(sample.observed_at, utc + time::Duration::milliseconds(1700));
        assert_eq!(sample.elapsed_ms, 1700);
        assert_eq!(sample.interval_ms, 1450);
    }

    #[test]
    #[ignore = "Records native Windows telemetry for 30 seconds with no graphical viewer"]
    fn recording_reaches_its_deadline_with_no_visible_view() {
        let mut service = Service {
            recording: Some(Recording::new(Length::ThirtySeconds, None)),
            ..Service::default()
        };
        while service.recording.is_some() {
            service.tick(Instant::now());
            if let Some(next) = service.deadline(None) {
                thread::sleep(next.saturating_duration_since(Instant::now()));
            }
        }
        assert!(service.collector.is_none());
        let (_, capture) = service.capture.unwrap();
        assert_eq!(capture.outcome, End::Completed);
        assert!((25..=30).contains(&capture.samples.len()));
        assert!(
            capture
                .samples
                .iter()
                .all(|sample| sample.elapsed_ms < 30_000)
        );
        assert!(
            capture
                .samples
                .iter()
                .any(|sample| sample.mean_logical_cpu_percent.is_some())
        );
        assert!(capture.samples.iter().any(|sample| {
            sample
                .processes
                .as_ref()
                .is_some_and(|processes| !processes.top_cpu.is_empty())
        }));
        println!(
            "Recorded {} intervals with no visible viewer",
            capture.samples.len()
        );
    }
}
