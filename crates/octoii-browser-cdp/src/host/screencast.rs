use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use octoii_browser_core::{BrowserError, ScreencastConfig, ScreencastFormat, ScreenshotArtifact, ScreenshotFormat};
use serde_json::{Value, json};
use tokio::{
    sync::{broadcast, mpsc, oneshot, watch},
    time::{Instant, interval, sleep_until, timeout},
};

use crate::{CdpTransport, screencast_arguments};

use super::PipeTransport;

const COMMAND_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub(super) struct Screencast {
    frames: mpsc::Sender<Frame>,
    cancel: Option<oneshot::Sender<()>>,
    completed: watch::Receiver<Option<Result<(), BrowserError>>>,
    listeners: broadcast::WeakSender<ScreenshotArtifact>,
}

impl Screencast {
    pub(super) fn start(
        transport: PipeTransport,
        loader: String,
        config: ScreencastConfig,
        deadline: Instant,
        on_stop: impl FnOnce(&Result<(), BrowserError>) + Send + 'static,
    ) -> (
        Self,
        broadcast::Receiver<ScreenshotArtifact>,
        oneshot::Receiver<Result<(), BrowserError>>,
    ) {
        let (output, receiver) = broadcast::channel(ScreencastConfig::FRAME_QUEUE_CAPACITY);
        let listeners = output.downgrade();
        let (frames, incoming) = mpsc::channel(ScreencastConfig::FRAME_QUEUE_CAPACITY);
        let (cancel, cancelled) = oneshot::channel();
        let (ready, started) = oneshot::channel();
        let (complete, completed) = watch::channel(None);
        tokio::spawn(async move {
            let guard = StopScreencast(Some(transport));
            let transport = guard.0.as_ref().expect("screencast transport");
            let result = command(transport, "Page.startScreencast", screencast_arguments(config))
                .await
                .map(|_| ());
            let running = result.is_ok();
            if ready.send(result).is_ok() && running {
                tokio::select! {
                    biased;
                    _ = cancelled => {}
                    () = sleep_until(deadline) => {}
                    () = listeners_left(&output) => {}
                    () = stream_frames(transport, &loader, config, incoming, &output) => {}
                }
            }
            let result = guard.stop().await;
            on_stop(&result);
            complete.send_replace(Some(result));
        });
        (
            Self {
                frames,
                cancel: Some(cancel),
                completed,
                listeners,
            },
            receiver,
            started,
        )
    }

    pub(super) fn running(&self) -> bool {
        self.cancel.is_some()
            && self.completed.borrow().is_none()
            && self.listeners.upgrade().is_some_and(|output| output.receiver_count() > 0)
    }

    pub(super) fn frame(&self, params: &Value) {
        // Chromium throttles frame production until the consumer acknowledges each sessionId.
        let Some(id) = params["sessionId"].as_u64() else { return };
        let data = params["data"]
            .as_str()
            .filter(|encoded| encoded.len() <= ScreencastConfig::MAX_FRAME_BYTES.div_ceil(3) * 4)
            .map(str::to_owned);
        let _ = self.frames.try_send(Frame { id, data });
    }

    pub(super) fn cancel(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(());
        }
    }

    pub(super) fn stopping(&mut self) -> watch::Receiver<Option<Result<(), BrowserError>>> {
        self.cancel();
        self.completed.clone()
    }
}

pub(super) async fn wait_stopped(mut completed: watch::Receiver<Option<Result<(), BrowserError>>>) -> Result<(), BrowserError> {
    completed
        .wait_for(Option::is_some)
        .await
        .map_err(|_| BrowserError::BackendUnavailable("screencast task stopped unexpectedly".into()))?
        .clone()
        .expect("screencast completion")
}

struct Frame {
    id: u64,
    data: Option<String>,
}

struct StopScreencast(Option<PipeTransport>);

impl StopScreencast {
    async fn stop(mut self) -> Result<(), BrowserError> {
        let transport = self.0.as_ref().expect("screencast transport");
        command(transport, "Page.stopScreencast", json!({})).await?;
        self.0 = None;
        Ok(())
    }
}

impl Drop for StopScreencast {
    fn drop(&mut self) {
        if let Some(transport) = self.0.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move {
                let _ = command(&transport, "Page.stopScreencast", json!({})).await;
            });
        }
    }
}

async fn command(transport: &PipeTransport, method: &'static str, params: Value) -> Result<Value, BrowserError> {
    timeout(COMMAND_TIMEOUT, transport.call(method, params))
        .await
        .map_err(|_| BrowserError::Timeout)?
}

async fn listeners_left(output: &broadcast::Sender<ScreenshotArtifact>) {
    let mut check = interval(Duration::from_millis(100));
    loop {
        check.tick().await;
        if output.receiver_count() == 0 {
            return;
        }
    }
}

async fn stream_frames(
    transport: &PipeTransport,
    loader: &str,
    config: ScreencastConfig,
    mut incoming: mpsc::Receiver<Frame>,
    output: &broadcast::Sender<ScreenshotArtifact>,
) {
    while let Some(frame) = incoming.recv().await {
        let Ok(tree) = command(transport, "Page.getFrameTree", json!({})).await else {
            return;
        };
        if tree["frameTree"]["frame"]["loaderId"].as_str() != Some(loader) {
            return;
        }
        if let Some(image) = frame.data.as_deref().and_then(|data| decode_frame(config, data)) {
            let _ = output.send(image);
        }
        if command(transport, "Page.screencastFrameAck", json!({"sessionId": frame.id}))
            .await
            .is_err()
        {
            return;
        }
    }
}

fn decode_frame(config: ScreencastConfig, encoded: &str) -> Option<ScreenshotArtifact> {
    let format = match config.format {
        ScreencastFormat::Jpeg { quality } => ScreenshotFormat::Jpeg { quality },
        ScreencastFormat::Png => ScreenshotFormat::Png,
    };
    let image = ScreenshotArtifact::decode(format, STANDARD.decode(encoded).ok()?, ScreencastConfig::MAX_FRAME_BYTES).ok()?;
    (image.width <= config.max_width && image.height <= config.max_height).then_some(image)
}
