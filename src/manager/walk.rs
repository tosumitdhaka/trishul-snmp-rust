//! Subtree walk stop rules and streaming walker.

use std::collections::{HashSet, VecDeque};

/// Default upper bound on tracked OIDs when [`WalkOptions::allow_non_increasing`]
/// is enabled and [`WalkOptions::max_varbinds`] is `None`.
pub const DEFAULT_MAX_SEEN_OIDS: usize = 100_000;
use std::future::Future;

use crate::codec::message::SnmpVersion;
use crate::error::Error;
use crate::manager::Manager;
use crate::types::oid::Oid;
use crate::types::value::SnmpValue;
use crate::types::varbind::{ErrorStatus, Response, VarBind};

/// Options controlling subtree walks.
#[derive(Clone, Copy, Debug)]
pub struct WalkOptions {
    /// Use GETBULK (v2c+). Ignored for v1, which always GETNEXTs.
    pub bulk: bool,
    /// GETBULK repetition count (default 25).
    pub max_repetitions: u32,
    /// Optional cap on total yielded varbinds (`None` = unlimited).
    pub max_varbinds: Option<usize>,
    /// Optional cap on total SNMP round-trips (`None` = unlimited).
    pub max_requests: Option<usize>,
    /// Allow out-of-order (non-increasing) OIDs within the subtree instead of
    /// stopping immediately on `oid < prev_oid`.
    ///
    /// When enabled, seen OIDs are tracked in a bounded `HashSet` (capped by
    /// `max_varbinds` or [`DEFAULT_MAX_SEEN_OIDS`]) so cycles terminate cleanly
    /// without unbounded memory growth. Defaults to `false`.
    pub allow_non_increasing: bool,
}

impl Default for WalkOptions {
    fn default() -> Self {
        Self {
            bulk: true,
            max_repetitions: 25,
            max_varbinds: None,
            max_requests: None,
            allow_non_increasing: false,
        }
    }
}

impl WalkOptions {
    /// Sets whether GETBULK is used on v2c/v3.
    #[must_use]
    pub fn with_bulk(mut self, bulk: bool) -> Self {
        self.bulk = bulk;
        self
    }

    /// Sets the GETBULK `max_repetitions` count.
    #[must_use]
    pub fn with_max_repetitions(mut self, max_repetitions: u32) -> Self {
        self.max_repetitions = max_repetitions;
        self
    }

    /// Caps the maximum number of varbinds yielded by the walk.
    #[must_use]
    pub fn with_max_varbinds(mut self, max_varbinds: usize) -> Self {
        self.max_varbinds = Some(max_varbinds);
        self
    }

    /// Caps the maximum number of SNMP request round-trips performed.
    #[must_use]
    pub fn with_max_requests(mut self, max_requests: usize) -> Self {
        self.max_requests = Some(max_requests);
        self
    }

    /// Enables or disables out-of-order OID tolerance with bounded cycle detection.
    #[must_use]
    pub fn with_allow_non_increasing(mut self, allow: bool) -> Self {
        self.allow_non_increasing = allow;
        self
    }
}

/// Async streaming subtree walker returned by [`Manager::walk_stream`].
pub struct WalkStream<'a> {
    manager: &'a Manager,
    root: Oid,
    current: Oid,
    bulk: bool,
    max_repetitions: u32,
    max_varbinds: Option<usize>,
    max_requests: Option<usize>,
    v1: bool,
    allow_non_increasing: bool,
    max_seen: usize,
    seen: Option<HashSet<Oid>>,
    yielded: usize,
    requests: usize,
    buffer: VecDeque<VarBind>,
    done: bool,
}

impl<'a> WalkStream<'a> {
    pub(crate) fn new(manager: &'a Manager, root: Oid, opts: WalkOptions) -> Result<Self, Error> {
        let v1 = manager.version() == SnmpVersion::V1;
        let bulk = !v1 && opts.bulk;
        if bulk && opts.max_repetitions == 0 {
            return Err(Error::InvalidInput(
                "max_repetitions must be greater than 0 for GETBULK walk".to_string(),
            ));
        }
        Ok(Self {
            manager,
            current: root.clone(),
            root,
            bulk,
            max_repetitions: opts.max_repetitions,
            max_varbinds: opts.max_varbinds,
            max_requests: opts.max_requests,
            v1,
            allow_non_increasing: opts.allow_non_increasing,
            max_seen: opts.max_varbinds.unwrap_or(DEFAULT_MAX_SEEN_OIDS),
            seen: opts.allow_non_increasing.then(HashSet::new),
            yielded: 0,
            requests: 0,
            buffer: VecDeque::new(),
            done: false,
        })
    }

    /// Fetches the next batch of varbinds into `self.buffer`.
    /// Returns `Ok(true)` if at least one item is buffered, `Ok(false)` when
    /// the walk is exhausted.
    async fn fetch_next_batch(&mut self) -> Result<bool, Error> {
        loop {
            if self.max_requests.is_some_and(|cap| self.requests >= cap) {
                self.done = true;
                return Ok(false);
            }
            self.requests += 1;

            let max_reps = if self.bulk {
                Some(self.max_repetitions)
            } else {
                None
            };
            let response = match self.manager.get_oid(&self.current, max_reps).await {
                Ok(resp) => resp,
                Err(err) => {
                    self.done = true;
                    return Err(err);
                }
            };

            if response.error_status != ErrorStatus::NoError {
                if self.bulk
                    && response.error_status == ErrorStatus::TooBig
                    && self.max_repetitions > 1
                {
                    self.max_repetitions = (self.max_repetitions / 2).max(1);
                    continue;
                }
                self.done = true;
                if self.v1 && response.error_status == ErrorStatus::NoSuchName {
                    return Ok(false);
                }
                return Err(Error::WalkAborted {
                    status: response.error_status,
                    index: response.error_index,
                });
            }
            if response.varbinds.is_empty() {
                self.done = true;
                return Ok(false);
            }

            let mut stop = false;
            let mut progressed = false;
            for varbind in response.varbinds {
                if varbind.value == SnmpValue::EndOfMibView {
                    stop = true;
                    break;
                }
                if !varbind.oid.starts_with(&self.root) {
                    stop = true;
                    break;
                }
                if self.allow_non_increasing {
                    let seen = self.seen.as_mut().expect("seen set initialized");
                    if !progressed && varbind.oid == self.current {
                        // Agent echoed the current cursor OID before advancing.
                        continue;
                    }
                    if seen.contains(&varbind.oid) {
                        // Cycle detected: already yielded this OID.
                        stop = true;
                        break;
                    }
                    if seen.len() >= self.max_seen {
                        stop = true;
                        break;
                    }
                    seen.insert(varbind.oid.clone());
                    self.buffer.push_back(varbind);
                    progressed = true;
                } else {
                    let prev_oid = if progressed {
                        &self.buffer.back().expect("progressed").oid
                    } else {
                        &self.current
                    };
                    match varbind.oid.cmp(prev_oid) {
                        std::cmp::Ordering::Less => {
                            stop = true;
                            break;
                        }
                        std::cmp::Ordering::Equal => continue,
                        std::cmp::Ordering::Greater => {
                            self.buffer.push_back(varbind);
                            progressed = true;
                        }
                    }
                }
            }
            if progressed && let Some(last) = self.buffer.back() {
                self.current = last.oid.clone();
            }

            if stop || !progressed {
                self.done = true;
            }
            if !self.buffer.is_empty() {
                return Ok(true);
            }
            if self.done {
                return Ok(false);
            }
        }
    }

    /// Yields the next varbind in the subtree, or `None` when the walk ends.
    pub async fn next(&mut self) -> Option<Result<VarBind, Error>> {
        if self.max_varbinds.is_some_and(|cap| self.yielded >= cap) {
            self.done = true;
            return None;
        }
        if let Some(vb) = self.buffer.pop_front() {
            self.yielded += 1;
            return Some(Ok(vb));
        }
        if self.done {
            return None;
        }
        match self.fetch_next_batch().await {
            Ok(true) => {
                let vb = self.buffer.pop_front()?;
                self.yielded += 1;
                Some(Ok(vb))
            }
            Ok(false) => None,
            Err(err) => Some(Err(err)),
        }
    }

    /// Collects all remaining varbinds from the stream, draining each fetched
    /// batch in bulk rather than polling `next()` per varbind.
    pub async fn collect_all(mut self) -> Result<Vec<VarBind>, Error> {
        let initial_cap = self
            .max_varbinds
            .unwrap_or_else(|| (self.max_repetitions as usize).max(16))
            .min(4096);
        let mut results: Vec<VarBind> = Vec::with_capacity(initial_cap);
        loop {
            if let Some(cap) = self.max_varbinds {
                let remaining = cap.saturating_sub(self.yielded);
                if remaining == 0 {
                    self.done = true;
                    break;
                }
                if !self.buffer.is_empty() {
                    let take = self.buffer.len().min(remaining);
                    results.extend(self.buffer.drain(..take));
                    self.yielded += take;
                    if self.yielded >= cap {
                        self.done = true;
                        break;
                    }
                }
            } else if !self.buffer.is_empty() {
                self.yielded += self.buffer.len();
                results.extend(self.buffer.drain(..));
            }
            if self.done {
                break;
            }
            if !self.fetch_next_batch().await? {
                break;
            }
        }
        Ok(results)
    }
}

/// Walks a subtree using a caller-supplied request closure.
///
/// Termination is decided on these signals, in order:
/// - an error status: for v1, `NoSuchName` ends the walk cleanly; any other
///   status (or a v2c error) aborts with [`Error::WalkAborted`];
/// - an empty response, an `EndOfMibView`, an out-of-subtree OID, or a
///   non-progressing OID ends the walk;
/// - a varbind whose OID echoes the current cursor (agent echo quirk) is
///   skipped without ending the walk;
/// - repeated same-OID responses across requests ("no progress") end it.
pub async fn walk_subtree<F, Fut>(
    request_fn: F,
    root: &Oid,
    bulk: bool,
    max_repetitions: u32,
    v1: bool,
) -> Result<Vec<VarBind>, Error>
where
    F: Fn(&Oid, Option<u32>) -> Fut,
    Fut: Future<Output = Result<Response, Error>> + Send,
{
    let mut results: Vec<VarBind> = Vec::new();
    let mut current = root.clone();
    let mut current_max_reps = max_repetitions;

    loop {
        let response =
            request_fn(&current, if bulk { Some(current_max_reps) } else { None }).await?;

        if response.error_status != ErrorStatus::NoError {
            if bulk && response.error_status == ErrorStatus::TooBig && current_max_reps > 1 {
                current_max_reps = (current_max_reps / 2).max(1);
                continue;
            }
            if v1 && response.error_status == ErrorStatus::NoSuchName {
                break;
            }
            return Err(Error::WalkAborted {
                status: response.error_status,
                index: response.error_index,
            });
        }
        if response.varbinds.is_empty() {
            break;
        }

        let mut stop = false;
        let mut progressed = false;
        for varbind in response.varbinds {
            if varbind.value == SnmpValue::EndOfMibView {
                stop = true;
                break;
            }
            if !varbind.oid.starts_with(root) {
                stop = true;
                break;
            }
            let prev_oid = if progressed {
                &results.last().expect("progressed").oid
            } else {
                &current
            };
            if varbind.oid < *prev_oid {
                stop = true;
                break;
            }
            if varbind.oid == *prev_oid {
                continue;
            }
            results.push(varbind);
            progressed = true;
        }
        if progressed && let Some(last) = results.last() {
            current = last.oid.clone();
        }

        if stop || !progressed {
            break;
        }
    }

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::oid::Oid;
    use crate::types::value::SnmpValue;
    use crate::types::varbind::VarBind;
    use std::sync::Arc;

    fn oid(arcs: &[u32]) -> Oid {
        Oid::from_arcs(arcs).unwrap()
    }

    fn vb(arcs: &[u32], value: SnmpValue) -> VarBind {
        VarBind::new(oid(arcs), value)
    }

    fn response(varbinds: Vec<VarBind>) -> Response {
        Response {
            request_id: 1,
            error_status: ErrorStatus::NoError,
            error_index: 0,
            varbinds,
        }
    }

    #[tokio::test]
    async fn walks_entire_subtree_in_lexicographic_order() {
        let root = oid(&[1, 3, 6, 1, 2, 1, 2, 2]);
        let table: &'static [(Oid, SnmpValue)] = Box::leak(
            vec![
                (oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 1]), SnmpValue::Integer(1)),
                (
                    oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2]),
                    SnmpValue::OctetString(b"eth0".to_vec()),
                ),
                (
                    oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 3]),
                    SnmpValue::Integer(1500),
                ),
                (oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 8]), SnmpValue::Integer(1)),
            ]
            .into_boxed_slice(),
        );
        let request_fn = move |current: &Oid, _max: Option<u32>| {
            let current = current.clone();
            async move {
                let next = table
                    .iter()
                    .find(|(oid, _)| oid > &current)
                    .map(|(oid, value)| vb(oid.arcs(), value.clone()))
                    .unwrap_or_else(|| vb(current.arcs(), SnmpValue::EndOfMibView));
                Ok(response(vec![next]))
            }
        };
        let results = walk_subtree(request_fn, &root, false, 10, false)
            .await
            .unwrap();
        assert_eq!(results.len(), 4);
        assert_eq!(results[0].oid, oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 1]));
        assert_eq!(results[3].oid, oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 8]));
    }

    #[tokio::test]
    async fn stops_at_first_out_of_subtree_oid() {
        let root = oid(&[1, 3, 6, 1, 2, 1, 1]);
        let table: &'static [(Oid, SnmpValue)] = Box::leak(
            vec![
                (oid(&[1, 3, 6, 1, 2, 1, 1, 3, 0]), SnmpValue::TimeTicks(1)),
                (oid(&[1, 3, 6, 1, 2, 1, 2, 1, 0]), SnmpValue::Integer(1)),
            ]
            .into_boxed_slice(),
        );
        let request_fn = move |current: &Oid, _max: Option<u32>| {
            let current = current.clone();
            async move {
                let next = table
                    .iter()
                    .find(|(oid, _)| oid > &current)
                    .map(|(oid, value)| vb(oid.arcs(), value.clone()))
                    .unwrap_or_else(|| vb(current.arcs(), SnmpValue::EndOfMibView));
                Ok(response(vec![next]))
            }
        };
        let results = walk_subtree(request_fn, &root, false, 10, false)
            .await
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].oid, oid(&[1, 3, 6, 1, 2, 1, 1, 3, 0]));
    }

    #[tokio::test]
    async fn skips_echo_varbind_inside_a_progressing_response() {
        let root = oid(&[1, 3, 6, 1, 2, 1, 1, 3]);
        let successor = oid(&[1, 3, 6, 1, 2, 1, 1, 3, 0]);
        let responses = vec![
            response(vec![
                vb(&[1, 3, 6, 1, 2, 1, 1, 3], SnmpValue::Null),
                vb(&[1, 3, 6, 1, 2, 1, 1, 3, 0], SnmpValue::Integer(1)),
            ]),
            response(vec![vb(
                &[1, 3, 6, 1, 2, 1, 1, 3, 0],
                SnmpValue::EndOfMibView,
            )]),
        ];
        let responses = Arc::new(responses);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let request_fn = move |_current: &Oid, _max: Option<u32>| {
            let responses = Arc::clone(&responses);
            let calls = Arc::clone(&calls);
            async move {
                let index = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(responses[index].clone())
            }
        };
        let results = walk_subtree(request_fn, &root, false, 10, false)
            .await
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].oid, successor);
    }

    #[tokio::test]
    async fn terminates_on_zero_progress_echo() {
        let root = oid(&[1, 3, 6, 1, 2, 1, 1, 3]);
        let request_fn = |_current: &Oid, _max: Option<u32>| async move {
            Ok(response(vec![vb(
                &[1, 3, 6, 1, 2, 1, 1, 3],
                SnmpValue::Null,
            )]))
        };
        let results = walk_subtree(request_fn, &root, false, 10, false)
            .await
            .unwrap();
        assert!(results.is_empty());
    }

    #[tokio::test]
    async fn continues_after_agent_skips_ahead() {
        let root = oid(&[1, 3, 6, 1, 2, 1, 1, 3]);
        let c = oid(&[1, 3, 6, 1, 2, 1, 1, 3, 9]);
        let responses = vec![
            response(vec![vb(
                &[1, 3, 6, 1, 2, 1, 1, 3, 9],
                SnmpValue::Integer(1),
            )]),
            response(vec![vb(
                &[1, 3, 6, 1, 2, 1, 1, 3, 9],
                SnmpValue::EndOfMibView,
            )]),
        ];
        let responses = Arc::new(responses);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let request_fn = move |_current: &Oid, _max: Option<u32>| {
            let responses = Arc::clone(&responses);
            let calls = Arc::clone(&calls);
            async move {
                let index = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(responses[index].clone())
            }
        };
        let results = walk_subtree(request_fn, &root, false, 10, false)
            .await
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].oid, c);
    }

    #[tokio::test]
    async fn v1_no_such_name_ends_walk_cleanly() {
        let root = oid(&[1, 3, 6, 1, 2, 1, 99]);
        let request_fn = |_current: &Oid, _max: Option<u32>| async move {
            Ok(Response {
                request_id: 1,
                error_status: ErrorStatus::NoSuchName,
                error_index: 1,
                varbinds: Vec::new(),
            })
        };
        let results = walk_subtree(request_fn, &root, false, 10, true)
            .await
            .unwrap();
        assert!(results.is_empty());
    }

    #[tokio::test]
    async fn non_v1_error_aborts_with_walk_error() {
        let root = oid(&[1, 3, 6, 1, 2, 1, 99]);
        let request_fn = |_current: &Oid, _max: Option<u32>| async move {
            Ok(Response {
                request_id: 1,
                error_status: ErrorStatus::TooBig,
                error_index: 3,
                varbinds: Vec::new(),
            })
        };
        let err = walk_subtree(request_fn, &root, false, 10, false)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            Error::WalkAborted {
                status: ErrorStatus::TooBig,
                index: 3
            }
        ));
    }

    #[tokio::test]
    async fn stops_on_no_progress_after_two_rounds() {
        let root = oid(&[1, 3, 6, 1, 2, 1, 1, 3, 0]);
        let request_fn = |_current: &Oid, _max: Option<u32>| async move {
            Ok(response(vec![vb(
                &[1, 3, 6, 1, 2, 1, 1, 3, 0],
                SnmpValue::TimeTicks(1),
            )]))
        };
        let results = walk_subtree(request_fn, &root, false, 10, false)
            .await
            .unwrap();
        assert!(results.is_empty());
    }
}
