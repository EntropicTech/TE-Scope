use eframe::egui;
use std::{
    io,
    sync::mpsc::{self, Receiver, TryRecvError},
};

pub fn start<T: Send + 'static>(
    ctx: &egui::Context,
    name: &str,
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<Receiver<io::Result<T>>> {
    let (send, receive) = mpsc::channel();
    let ctx = ctx.clone();
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let _ = send.send(work());
            ctx.request_repaint();
        })?;
    Ok(receive)
}

pub fn poll<T>(job: &mut Option<Receiver<io::Result<T>>>) -> Option<io::Result<T>> {
    let result = match job.as_ref()?.try_recv() {
        Ok(result) => result,
        Err(TryRecvError::Empty) => return None,
        Err(TryRecvError::Disconnected) => Err(io::Error::other(
            "The background operation ended unexpectedly",
        )),
    };
    *job = None;
    Some(result)
}
