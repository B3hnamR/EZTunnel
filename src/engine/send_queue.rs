//! What waits to go into the tunnel, one line per user connection.
//!
//! All connections of a session share one encrypted stream. With a single line in front of it, a
//! small packet of a game or a page waited behind everything the downloads had queued. Here each
//! connection has its own line: the downloads take turns, and connections that send little go
//! first. Frames of one connection always keep their order; frames of different connections are
//! independent, so the other server sees nothing new.
use crate::wire::{DATA_SIZE, Frame};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, MutexGuard},
};
use tokio::{
    sync::{Notify, Semaphore},
    time::{Duration, Instant},
};

/// What a connection may send at once, and per second, and still count as light (bytes).
const LIGHT_BURST: usize = 32 * 1024;
const LIGHT_PER_SECOND: usize = 256 * 1024;
/// Light frames sent in a row before a waiting download gets its turn.
const LIGHT_STREAK: u32 = 8;
/// Bytes of one connection per turn, so that small frames do not cost a connection its share.
const TURN: usize = DATA_SIZE;

struct Line {
    /// Waiting frames, each with whether it took a place in the queue's limit.
    frames: VecDeque<(Frame, bool)>,
    /// What the connection may still send as a light one, as of `since`.
    allowance: usize,
    since: Instant,
    /// Bytes sent in the current turn.
    turn: usize,
    /// The connection goes on: remember its allowance while nothing waits.
    open: bool,
}

#[derive(Default)]
struct Lines {
    lines: HashMap<u32, Line>,
    /// Connections with waiting frames, each in exactly one of the two.
    light: VecDeque<u32>,
    bulk: VecDeque<u32>,
    streak: u32,
}

struct Shared {
    lines: Mutex<Lines>,
    /// Frames that may wait in all lines together.
    room: Semaphore,
    waiting: Notify,
}

impl Shared {
    fn lines(&self) -> MutexGuard<'_, Lines> {
        self.lines.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

pub(super) struct SendQueue(Arc<Shared>);
pub(super) struct SendQueueReader(Arc<Shared>);

pub(super) fn channel(limit: usize) -> (SendQueue, SendQueueReader) {
    let shared = Arc::new(Shared { lines: Mutex::default(), room: Semaphore::new(limit), waiting: Notify::new() });
    (SendQueue(shared.clone()), SendQueueReader(shared))
}

fn stream_of(frame: &Frame) -> u32 {
    match frame {
        Frame::Open { id, .. } | Frame::Opened { id } | Frame::Data { id, .. } | Frame::Eof { id } | Frame::Close { id }
        | Frame::Error { id, .. } | Frame::Credit { id, .. } => *id,
        Frame::Ping { .. } | Frame::Pong { .. } => 0,
    }
}

fn size_of(frame: &Frame) -> usize {
    match frame {
        Frame::Data { data, .. } => data.len() + 32,
        _ => 64,
    }
}

impl Line {
    fn new(now: Instant) -> Self {
        Self { frames: VecDeque::new(), allowance: LIGHT_BURST, since: now, turn: 0, open: false }
    }

    fn is_light(&mut self, now: Instant) -> bool {
        let earned = (now - self.since).min(Duration::from_secs(1)).as_micros() as usize * LIGHT_PER_SECOND / 1_000_000;
        if earned > 0 {
            self.allowance = (self.allowance + earned).min(LIGHT_BURST);
            self.since = now;
        }
        self.frames.front().is_some_and(|(frame, _)| size_of(frame) <= self.allowance)
    }
}

impl Lines {
    fn push(&mut self, frame: Frame, counted: bool) {
        let (id, now) = (stream_of(&frame), Instant::now());
        let line = self.lines.entry(id).or_insert_with(|| Line::new(now));
        match frame {
            Frame::Open { .. } | Frame::Data { .. } => line.open = true,
            Frame::Close { .. } | Frame::Error { .. } => line.open = false,
            _ => {}
        }
        line.frames.push_back((frame, counted));
        if line.frames.len() == 1 {
            line.turn = 0;
            if line.is_light(now) { self.light.push_back(id) } else { self.bulk.push_back(id) }
        }
    }

    fn pop(&mut self) -> Option<(Frame, bool)> {
        let light = !self.light.is_empty() && (self.streak < LIGHT_STREAK || self.bulk.is_empty());
        self.streak = if light { self.streak.saturating_add(1) } else { 0 };
        let id = if light { self.light.pop_front() } else { self.bulk.pop_front() }?;
        let line = self.lines.get_mut(&id)?;
        let (frame, counted) = line.frames.pop_front()?;
        let size = size_of(&frame);
        if light { line.allowance = line.allowance.saturating_sub(size) }
        line.turn += size;
        if line.frames.is_empty() {
            if !line.open { self.lines.remove(&id); }
        } else if light && line.is_light(Instant::now()) {
            self.light.push_back(id);
        } else if !light && line.turn < TURN {
            self.bulk.push_front(id);
        } else {
            line.turn = 0;
            self.bulk.push_back(id);
        }
        Some((frame, counted))
    }
}

impl SendQueue {
    /// Queues a frame, waiting for room. The first frame a connection has waiting always finds
    /// room: otherwise it would wait here behind the downloads instead.
    pub(super) async fn send(&self, frame: Frame) -> Result<(), ()> {
        let id = stream_of(&frame);
        {
            let mut lines = self.0.lines();
            if self.0.room.is_closed() { return Err(()); }
            if lines.lines.get(&id).is_none_or(|line| line.frames.is_empty()) {
                lines.push(frame, false);
                drop(lines);
                self.0.waiting.notify_one();
                return Ok(());
            }
        }
        self.0.room.acquire().await.map_err(|_| ())?.forget();
        self.0.lines().push(frame, true);
        self.0.waiting.notify_one();
        Ok(())
    }

    /// Queues a frame only if there is room now.
    pub(super) fn try_send(&self, frame: Frame) -> Result<(), ()> {
        self.0.room.try_acquire().map_err(|_| ())?.forget();
        self.0.lines().push(frame, true);
        self.0.waiting.notify_one();
        Ok(())
    }

    /// The connection ended: nothing about it is kept once its frames are sent.
    pub(super) fn forget(&self, id: u32) {
        let mut lines = self.0.lines();
        if let Some(line) = lines.lines.get_mut(&id) {
            line.open = false;
            if line.frames.is_empty() { lines.lines.remove(&id); }
        }
    }
}

impl Drop for SendQueue {
    fn drop(&mut self) {
        self.0.room.close();
        self.0.waiting.notify_one();
    }
}

impl SendQueueReader {
    /// The next frame to send; `None` when the session is gone and nothing waits.
    pub(super) async fn recv(&mut self) -> Option<Frame> {
        loop {
            let next = self.0.lines().pop();
            if let Some((frame, counted)) = next {
                if counted { self.0.room.add_permits(1); }
                return Some(frame);
            }
            if self.0.room.is_closed() { return None; }
            self.0.waiting.notified().await;
        }
    }
}

impl Drop for SendQueueReader {
    fn drop(&mut self) {
        self.0.room.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(id: u32, size: usize) -> Frame {
        Frame::Data { id, data: vec![id as u8; size] }
    }

    async fn ids(reader: &mut SendQueueReader, count: usize) -> Vec<u32> {
        let mut ids = Vec::new();
        for _ in 0..count { ids.push(stream_of(&reader.recv().await.unwrap())); }
        ids
    }

    #[tokio::test(start_paused = true)]
    async fn a_small_packet_does_not_wait_behind_downloads_and_downloads_take_turns() {
        let (queue, mut reader) = channel(100);
        for _ in 0..20 { queue.send(data(1, DATA_SIZE)).await.unwrap(); }
        for _ in 0..20 { queue.send(data(2, DATA_SIZE)).await.unwrap(); }
        // The first frames of a connection still count as light.
        ids(&mut reader, 4).await;
        queue.send(data(9, 100)).await.unwrap();
        assert_eq!(ids(&mut reader, 1).await, [9]);
        let turns = ids(&mut reader, 10).await;
        assert_eq!(turns.iter().filter(|id| **id == 1).count(), 5, "{turns:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn light_traffic_cannot_stop_the_downloads() {
        let (queue, mut reader) = channel(1000);
        for _ in 0..6 { queue.send(data(1, DATA_SIZE)).await.unwrap(); }
        ids(&mut reader, 2).await;
        for id in 100..200 { queue.send(data(id, 100)).await.unwrap(); }
        let order = ids(&mut reader, 30).await;
        assert_eq!(order.iter().filter(|id| **id == 1).count(), 3, "{order:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn every_connection_keeps_its_order_to_the_last_frame() {
        let (queue, mut reader) = channel(10_000);
        for round in 0..200u32 {
            for id in 1..=5u32 {
                let size = 4 + (round as usize * 7919 * id as usize) % 16_000;
                let mut bytes = vec![0; size];
                bytes[..4].copy_from_slice(&round.to_be_bytes());
                queue.send(Frame::Data { id, data: bytes }).await.unwrap();
            }
            if round % 3 == 0 {
                time_passes().await;
                for _ in 0..4 { check(&reader.recv().await.unwrap()); }
            }
        }
        for id in 1..=5 { queue.send(Frame::Eof { id }).await.unwrap(); queue.send(Frame::Close { id }).await.unwrap(); }
        drop(queue);
        while let Some(frame) = reader.recv().await { check(&frame); }
        NEXT.with(|next| assert_eq!(next.borrow()[1..], [202; 5], "200 frames, the end and the close"));
        assert!(reader.0.lines().lines.is_empty(), "nothing is kept of ended connections");

        thread_local!(static NEXT: std::cell::RefCell<[u32; 6]> = const { std::cell::RefCell::new([0; 6]) });
        async fn time_passes() { tokio::time::advance(Duration::from_millis(30)).await; }
        fn check(frame: &Frame) {
            NEXT.with(|next| {
                let place = &mut next.borrow_mut()[stream_of(frame) as usize];
                let expected = match frame {
                    Frame::Data { data, .. } => u32::from_be_bytes(data[..4].try_into().unwrap()),
                    Frame::Eof { .. } => 200,
                    _ => 201,
                };
                assert_eq!(*place, expected);
                *place += 1;
            });
        }
    }

    #[tokio::test]
    async fn the_limit_holds_downloads_back_but_not_a_new_connection() {
        let (queue, mut reader) = channel(3);
        for _ in 0..4 { queue.send(data(1, 1000)).await.unwrap(); }
        assert!(tokio::time::timeout(Duration::from_millis(50), queue.send(data(1, 1000))).await.is_err());
        assert!(queue.try_send(Frame::Close { id: 7 }).is_err(), "a peer cannot make the queue grow");
        queue.send(data(2, 1000)).await.unwrap();
        ids(&mut reader, 5).await;
        queue.send(data(1, 1000)).await.unwrap();
        drop(reader);
        assert!(queue.send(data(3, 10)).await.is_err());
        assert!(queue.try_send(data(3, 10)).is_err());
    }
}
