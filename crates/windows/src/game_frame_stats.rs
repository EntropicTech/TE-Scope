use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};

const MAX_STREAMS: usize = 8;
const MAX_INTERVALS: usize = 32_768;
const MAX_PENDING: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct FrameRates {
    pub source: i64,
    pub fps: f64,
    pub mean_ms: f64,
    pub worst_ms: f64,
    pub low_fps: Option<f64>,
}

#[derive(Default)]
struct Stream {
    last: i64,
    first: i64,
    intervals: VecDeque<(i64, i64)>,
}

pub(crate) struct Statistics {
    frequency: i64,
    pending: HashMap<(u8, u32), (u64, i64)>,
    streams: BTreeMap<(u8, u64), Stream>,
}

impl Statistics {
    pub fn new(frequency: i64) -> Self {
        Self {
            frequency,
            pending: HashMap::new(),
            streams: BTreeMap::new(),
        }
    }

    pub fn clear(&mut self) {
        self.pending.clear();
        self.streams.clear();
    }

    pub fn start(&mut self, api: u8, thread: u32, stream: u64, timestamp: i64) {
        if self.pending.len() >= MAX_PENDING {
            self.pending
                .retain(|_, (_, start)| timestamp.saturating_sub(*start) < self.frequency);
        }
        if self.pending.len() < MAX_PENDING {
            self.pending.insert((api, thread), (stream, timestamp));
        }
    }

    pub fn end(&mut self, api: u8, thread: u32, success: bool, ended: i64) {
        if let Some((stream, start)) = self.pending.remove(&(api, thread))
            && success
            && (0..=self.frequency * 2).contains(&ended.saturating_sub(start))
        {
            self.present((api, stream), start);
        }
    }

    fn present(&mut self, key: (u8, u64), at: i64) {
        if !self.streams.contains_key(&key) {
            self.streams
                .retain(|_, stream| at.saturating_sub(stream.last) < self.frequency * 3);
            if self.streams.len() >= MAX_STREAMS {
                return;
            }
        }
        let stream = self.streams.entry(key).or_default();
        let interval = at.saturating_sub(stream.last);
        if interval <= 0 {
            return;
        }
        if interval > self.frequency * 2 || stream.first == 0 {
            stream.first = at;
            stream.intervals.clear();
        } else {
            while stream
                .intervals
                .front()
                .is_some_and(|(time, _)| at.saturating_sub(*time) > self.frequency * 30)
                || stream.intervals.len() >= MAX_INTERVALS
            {
                stream.intervals.pop_front();
            }
            stream.intervals.push_back((at, interval));
        }
        stream.last = at;
    }

    pub fn recent(&self, now: i64, scratch: &mut Vec<i64>) -> Option<FrameRates> {
        // Compare every swap chain in the same one-second window. A chain that
        // has stopped presenting must not win on an older window.
        let (stream, count) = self
            .streams
            .values()
            .filter(|stream| now.saturating_sub(stream.last) < self.frequency)
            .map(|stream| {
                let count = stream
                    .intervals
                    .iter()
                    .rev()
                    .take_while(|(at, _)| now.saturating_sub(*at) < self.frequency)
                    .count();
                (stream, count)
            })
            .max_by_key(|(stream, count)| (*count, stream.last))?;
        let (sum, worst) = stream
            .intervals
            .iter()
            .rev()
            .take(count)
            .fold((0.0_f64, 0_i64), |(sum, worst), &(_, interval)| {
                (sum + interval as f64, worst.max(interval))
            });
        // Wait for sufficient coverage and avoid claiming a rate from one frame interval.
        if count < 2 || sum < self.frequency as f64 / 4.0 {
            return None;
        }
        let ms = |ticks: f64| ticks * 1000.0 / self.frequency as f64;
        let mean_ms = ms(sum / count as f64);
        scratch.clear();
        scratch.extend(
            stream
                .intervals
                .iter()
                .rev()
                .take_while(|(at, _)| now.saturating_sub(*at) <= self.frequency * 30)
                .map(|&(_, interval)| interval),
        );
        let low_fps = if scratch.len() >= 100 {
            let slow = scratch.len().div_ceil(100);
            let split = scratch.len() - slow;
            scratch.select_nth_unstable(split);
            let mean = scratch[split..]
                .iter()
                .map(|&interval| interval as f64)
                .sum::<f64>()
                / slow as f64;
            Some(1000.0 / ms(mean))
        } else {
            None
        };
        Some(FrameRates {
            source: stream.first,
            fps: 1000.0 / mean_ms,
            mean_ms,
            worst_ms: ms(worst as f64),
            low_fps,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_one_swap_chain_and_suppresses_stale_rates_and_short_lows() {
        let mut stats = Statistics::new(1000);
        let mut scratch = Vec::new();
        let mut at = 100;
        for frame in 0..=100 {
            at += if frame == 30 { 50 } else { 10 };
            stats.start(0, 3, 22, at);
            stats.end(0, 3, true, at + 1);
            stats.start(0, 2, 22, at + 3);
            stats.end(0, 2, false, at + 4);
            if frame % 2 == 0 {
                stats.present((0, 50), at + 1);
            }
            if frame == 40 {
                assert_eq!(stats.recent(at + 10, &mut scratch).unwrap().low_fps, None);
            }
        }
        let rates = stats.recent(at + 10, &mut scratch).unwrap();
        assert!((90.0..100.0).contains(&rates.fps));
        assert_eq!(rates.worst_ms, 50.0);
        assert_eq!(rates.low_fps, Some(20.0));
        assert!(stats.recent(at + 3000, &mut scratch).is_none());
        stats.clear();
        assert!(stats.recent(at + 10, &mut scratch).is_none());
    }

    #[test]
    fn a_stopped_fast_swap_chain_cannot_override_a_live_slower_chain() {
        let mut stats = Statistics::new(1000);
        let mut scratch = Vec::new();
        for at in (10..=1000).step_by(10) {
            stats.present((0, 1), at);
        }
        assert_eq!(stats.recent(1000, &mut scratch).unwrap().fps, 100.0);
        assert!(stats.recent(2000, &mut scratch).is_none());

        for at in (2000..=3000).step_by(20) {
            stats.present((0, 2), at);
        }
        let rates = stats.recent(3000, &mut scratch).unwrap();
        assert_eq!(rates.fps, 50.0);
        assert_eq!(rates.mean_ms, 20.0);
        assert!(stats.recent(4000, &mut scratch).is_none());
    }
}
