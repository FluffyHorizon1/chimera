//! The bounded queue between decoys and the spool writer.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use chimera_event::Event;
use tokio::sync::mpsc;

/// Decoys hand events to an `EventSink`. It never blocks: when the queue is full (the writer has fallen behind, for
/// example under a flood) the event is dropped and counted, so a decoy can never be stalled or grow memory without
/// bound because of storage.
#[derive(Clone)]
pub struct EventSink {
    tx: mpsc::Sender<Event>,
    dropped: Arc<AtomicU64>,
}

impl EventSink {
    /// Create a sink and the receiver the writer consumes. `capacity` must be at least 1.
    pub fn channel(capacity: usize) -> (Self, mpsc::Receiver<Event>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (
            Self {
                tx,
                dropped: Arc::new(AtomicU64::new(0)),
            },
            rx,
        )
    }

    pub fn emit(&self, event: Event) {
        if self.tx.try_send(event).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Events dropped because the queue was full or closed.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// A read-only view of the queue for metrics (#25) that does not keep the writer running: once every sink is
    /// dropped the writer still drains and stops.
    pub fn probe(&self) -> QueueProbe {
        QueueProbe {
            tx: self.tx.downgrade(),
            capacity: self.tx.max_capacity(),
            dropped: Arc::clone(&self.dropped),
        }
    }
}

/// See [`EventSink::probe`].
#[derive(Clone)]
pub struct QueueProbe {
    tx: mpsc::WeakSender<Event>,
    capacity: usize,
    dropped: Arc<AtomicU64>,
}

impl QueueProbe {
    /// Events waiting for the writer (0 once every sink is gone).
    pub fn depth(&self) -> usize {
        self.tx
            .upgrade()
            .map_or(0, |tx| self.capacity.saturating_sub(tx.capacity()))
    }

    /// The queue's capacity (`sensor.queue_capacity`).
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Events dropped because the queue was full or closed.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}
