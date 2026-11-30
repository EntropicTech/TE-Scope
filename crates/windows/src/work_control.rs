//! Cooperative pause and cancellation for one-shot disk tools.

use std::sync::{
    Condvar, Mutex,
    atomic::{AtomicU8, Ordering},
};

const RUNNING: u8 = 0;
const PAUSED: u8 = 1;
const CANCELLED: u8 = 2;

#[derive(Default)]
pub struct WorkControl {
    state: AtomicU8,
    mutex: Mutex<()>,
    changed: Condvar,
}

impl WorkControl {
    pub fn set_paused(&self, paused: bool) {
        let next = if paused { PAUSED } else { RUNNING };
        let state = self.state.load(Ordering::Relaxed);
        if state == next || state == CANCELLED {
            return;
        }
        let _guard = self.mutex.lock().unwrap();
        if !self.cancelled() {
            self.state.store(next, Ordering::Relaxed);
            if !paused {
                self.changed.notify_one();
            }
        }
    }

    pub fn cancel(&self) {
        let _guard = self.mutex.lock().unwrap();
        self.state.store(CANCELLED, Ordering::Relaxed);
        self.changed.notify_one();
    }

    pub fn cancelled(&self) -> bool {
        self.state.load(Ordering::Relaxed) == CANCELLED
    }

    /// Wait without polling while paused, then report whether work may proceed.
    pub(crate) fn checkpoint(&self) -> bool {
        let state = self.state.load(Ordering::Relaxed);
        if state != PAUSED {
            return state == RUNNING;
        }
        // Changes hold the same mutex so a resume or cancel cannot be lost before sleeping.
        let guard = self.mutex.lock().unwrap();
        let _guard = self
            .changed
            .wait_while(guard, |_| self.state.load(Ordering::Relaxed) == PAUSED)
            .unwrap();
        !self.cancelled()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, thread, time::Duration};

    #[test]
    fn paused_checkpoint_resumes_or_cancels() {
        for cancel in [false, true] {
            let control = WorkControl::default();
            control.set_paused(true);
            let (entered, entry) = mpsc::channel();
            let (finished, result) = mpsc::channel();
            thread::scope(|scope| {
                scope.spawn(|| {
                    entered.send(()).unwrap();
                    finished.send(control.checkpoint()).unwrap();
                });
                entry.recv().unwrap();
                let while_paused = result.recv_timeout(Duration::from_millis(30));
                if cancel {
                    control.cancel();
                } else {
                    control.set_paused(false);
                }
                assert_eq!(while_paused, Err(mpsc::RecvTimeoutError::Timeout));
                assert_eq!(result.recv().unwrap(), !cancel);
            });
        }
    }
}
