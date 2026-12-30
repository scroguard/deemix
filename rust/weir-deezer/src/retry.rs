//! Bounded retry with exponential backoff and cancellation support.
//!
//! Replaces `deemix`'s unbounded recursive retry loops so dead hosts, expired sessions, or
//! sustained rate limits always terminate cleanly and respect cancellation.

use std::future::Future;
use std::time::Duration;

use tokio::sync::watch;

use crate::error::{DeezerError, Result};

#[derive(Debug, Clone)]
pub struct RetryPolicy {
    /// Total attempts including the initial try (clamped to `>= 1`).
    pub max_attempts: usize,
    pub base_delay: Duration,
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(10),
        }
    }
}

impl RetryPolicy {
    /// Fast policy suitable for unit and fake-server tests.
    #[must_use]
    pub const fn fast_for_tests(max_attempts: usize) -> Self {
        Self {
            max_attempts,
            base_delay: Duration::from_millis(5),
            max_delay: Duration::from_millis(20),
        }
    }

    #[must_use]
    pub fn delay_for_retry(&self, retry_index: usize) -> Duration {
        let shift = u32::try_from(retry_index.min(10)).unwrap_or(10);
        let mult = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        self.base_delay.saturating_mul(mult).min(self.max_delay)
    }
}

/// Runs `op` up to `policy.max_attempts` times when it returns a retryable [`DeezerError`].
pub async fn run_with_retry<T, F, Fut>(
    policy: &RetryPolicy,
    cancel: Option<&watch::Receiver<bool>>,
    mut op: F,
) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let attempts = policy.max_attempts.max(1);
    let mut last_err = None;
    for attempt in 0..attempts {
        if cancel.is_some_and(|c| *c.borrow()) {
            return Err(DeezerError::Cancelled);
        }
        match op().await {
            Ok(val) => return Ok(val),
            Err(err) => {
                if !err.is_retryable() || attempt + 1 >= attempts {
                    return Err(err);
                }
                let delay = policy.delay_for_retry(attempt);
                last_err = Some(err);
                if let Some(rx) = cancel {
                    let mut rx = rx.clone();
                    tokio::select! {
                        () = tokio::time::sleep(delay) => {}
                        res = rx.wait_for(|&stopped| stopped) => {
                            if res.is_ok() {
                                return Err(DeezerError::Cancelled);
                            }
                        }
                    }
                } else {
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| DeezerError::Transport("retry exhausted".to_owned())))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn retries_are_strictly_bounded() {
        let policy = RetryPolicy::fast_for_tests(3);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);

        let err = run_with_retry(&policy, None, move || {
            let calls = Arc::clone(&calls_ref);
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Err::<(), _>(DeezerError::Transport("simulated reset".to_owned()))
            }
        })
        .await
        .unwrap_err();

        assert!(matches!(err, DeezerError::Transport(_)));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn non_retryable_errors_stop_immediately() {
        let policy = RetryPolicy::fast_for_tests(5);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);

        let err = run_with_retry(&policy, None, move || {
            let calls = Arc::clone(&calls_ref);
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Err::<(), _>(DeezerError::NotLoggedIn)
            }
        })
        .await
        .unwrap_err();

        assert!(matches!(err, DeezerError::NotLoggedIn));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
