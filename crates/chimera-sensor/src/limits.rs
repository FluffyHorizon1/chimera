//! Concurrent-session limits, sensor-wide and per source address.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use chimera_event::RejectReason;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub struct ConnectionLimiter {
    global: Arc<Semaphore>,
    per_source: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max_per_source: usize,
}

/// Held for the lifetime of a session; releases both limits when dropped.
pub struct SessionGuard {
    _permit: OwnedSemaphorePermit,
    ip: IpAddr,
    per_source: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl ConnectionLimiter {
    pub fn new(max_sessions: usize, max_per_source: usize) -> Self {
        Self {
            global: Arc::new(Semaphore::new(max_sessions)),
            per_source: Arc::new(Mutex::new(HashMap::new())),
            max_per_source,
        }
    }

    pub fn try_acquire(&self, ip: IpAddr) -> Result<SessionGuard, RejectReason> {
        let permit = Arc::clone(&self.global)
            .try_acquire_owned()
            .map_err(|_| RejectReason::GlobalLimit)?;
        let mut map = lock(&self.per_source);
        let count = map.entry(ip).or_insert(0);
        if *count >= self.max_per_source {
            return Err(RejectReason::PerSourceLimit);
        }
        *count += 1;
        drop(map);
        Ok(SessionGuard {
            _permit: permit,
            ip,
            per_source: Arc::clone(&self.per_source),
        })
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let mut map = lock(&self.per_source);
        if let Some(count) = map.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

// The map holds plain counters, so a panic elsewhere cannot leave it logically inconsistent; recover from poisoning.
pub(crate) fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const A: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    const B: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));

    #[test]
    fn enforces_per_source_and_global_limits() {
        let l = ConnectionLimiter::new(3, 2);
        let a1 = l.try_acquire(A).unwrap();
        let _a2 = l.try_acquire(A).unwrap();
        assert_eq!(l.try_acquire(A).err(), Some(RejectReason::PerSourceLimit));
        let _b1 = l.try_acquire(B).unwrap();
        assert_eq!(l.try_acquire(B).err(), Some(RejectReason::GlobalLimit));
        drop(a1);
        let _a3 = l.try_acquire(A).unwrap();
    }

    #[test]
    fn per_source_entries_are_removed_when_idle() {
        let l = ConnectionLimiter::new(4, 1);
        drop(l.try_acquire(A).unwrap());
        assert!(lock(&l.per_source).is_empty());
    }
}
