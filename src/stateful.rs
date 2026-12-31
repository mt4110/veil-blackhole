//! Bounded-memory stateful L2 DNS anomaly tracker (`Lv 42`, pure Rust, zero extra dependencies).
//!
//! Complements single-packet stateless heuristics (`crate::anomaly`) by tracking per-apex
//! sliding time windows inside a fixed-capacity O(1) LRU cache:
//! - Unique subdomain bursts (catches low-alphabet / short-label split tunnels such as Base-11)
//! - Unique subdomain byte budgets (ignores repeated queries to the same benign hostname so
//!   high-volume API endpoints produce 0.000% false positives)
//! - Ultra-low-rate periodic beacons (constant-cadence unique subdomain queries, ignoring
//!   repeated health checks to a static hostname)
//! - High-rate multi-subdomain query bursts
//!
//! Memory is strictly bounded (`max_apex_domains` slots, fixed sliding-window buckets, fixed
//! per-domain unique-hash ring, and fixed beacon timestamp ring) to resist memory-exhaustion DoS
//! from random-domain floods.

use crate::anomaly::normalize_ip;
use crate::dns::{DnsQuery, RCODE_NXDOMAIN};
use std::collections::HashMap;
use std::net::IpAddr;

const MAX_DOMAIN_CAPACITY_HARD_LIMIT: usize = 16_384;
const MAX_SOURCES_CAPACITY_HARD_LIMIT: usize = 16_384;
const MAX_BUCKETS_HARD_LIMIT: usize = 120;
const BEACON_RING_CAPACITY: usize = 16;

/// Default EDNS0 safe UDP DNS response payload size (DNS Flag Day 2020: 1232 bytes).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1232;

/// Policy governing sliding-window stateful DNS anomaly detection.
#[derive(Clone, Debug, PartialEq)]
pub struct StatefulDnsPolicy {
    pub window_secs: u64,
    pub bucket_secs: u64,
    pub max_apex_domains: usize,
    pub max_unique_hashes_per_domain: usize,
    pub max_unique_subdomains_per_window: usize,
    pub max_subdomain_bytes_per_window: u64,
    pub max_queries_per_window: u64,
    pub rate_burst_min_unique_subdomains: usize,
    pub beacon_min_unique_queries: usize,
    pub beacon_min_interval_ms: u64,
    pub beacon_max_cv: f64,
}

impl Default for StatefulDnsPolicy {
    fn default() -> Self {
        Self {
            window_secs: 300,
            bucket_secs: 10,
            max_apex_domains: 1024,
            max_unique_hashes_per_domain: 128,
            max_unique_subdomains_per_window: 24,
            max_subdomain_bytes_per_window: 512,
            max_queries_per_window: 200,
            rate_burst_min_unique_subdomains: 6,
            beacon_min_unique_queries: 8,
            beacon_min_interval_ms: 1_000,
            beacon_max_cv: 0.25,
        }
    }
}

impl StatefulDnsPolicy {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(10..=3600).contains(&self.window_secs) {
            return Err("window_secsは10〜3600秒で指定してください");
        }
        if self.bucket_secs == 0 || self.bucket_secs > self.window_secs {
            return Err("bucket_secsが不正です");
        }
        let buckets = self.window_secs.div_ceil(self.bucket_secs) as usize;
        if !(1..=MAX_BUCKETS_HARD_LIMIT).contains(&buckets) {
            return Err("時間窓バケット数が上限を超えています");
        }
        if !(1..=MAX_DOMAIN_CAPACITY_HARD_LIMIT).contains(&self.max_apex_domains) {
            return Err("max_apex_domainsは1〜16384で指定してください");
        }
        if self.max_unique_subdomains_per_window == 0 {
            return Err("max_unique_subdomains_per_windowは1以上で指定してください");
        }
        if self.max_subdomain_bytes_per_window == 0 {
            return Err("max_subdomain_bytes_per_windowは1以上で指定してください");
        }
        if self.max_queries_per_window == 0 || self.rate_burst_min_unique_subdomains == 0 {
            return Err("rate_burst閾値は1以上で指定してください");
        }
        if !(8..=1024).contains(&self.max_unique_hashes_per_domain)
            || self.max_unique_hashes_per_domain < self.max_unique_subdomains_per_window
        {
            return Err("max_unique_hashes_per_domainが不正です");
        }
        if self.beacon_min_unique_queries < 4
            || self.beacon_min_unique_queries > BEACON_RING_CAPACITY
        {
            return Err("beacon_min_unique_queriesが不正です");
        }
        if !(0.0..=1.0).contains(&self.beacon_max_cv) {
            return Err("beacon_max_cvは0.0〜1.0で指定してください");
        }
        Ok(())
    }

    fn bucket_count(&self) -> usize {
        self.window_secs
            .div_ceil(self.bucket_secs)
            .clamp(1, MAX_BUCKETS_HARD_LIMIT as u64) as usize
    }
}

/// Stateful anomaly reasons emitted across a sliding time window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StatefulReason {
    UniqueSubdomainBurst {
        unique_count: usize,
        max: usize,
    },
    SubdomainByteBudget {
        total_bytes: u64,
        max: u64,
    },
    PeriodicBeacon {
        unique_count: usize,
        mean_interval_ms: u64,
        cv_milli: u32,
    },
    QueryRateBurst {
        query_count: u64,
        unique_count: usize,
        max: u64,
    },
    NxdomainStorm {
        nxdomain_count: u64,
        max: u64,
        window_responses: u64,
    },
    OversizedDnsResponse {
        response_bytes: usize,
        max: usize,
        window_oversized: u64,
    },
}

impl StatefulReason {
    pub fn format_display(&self) -> String {
        format!("{self:?}")
    }
}

/// Summary produced for every observed DNS query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatefulObservation {
    pub anomalous: bool,
    pub reasons: Vec<StatefulReason>,
    pub domain_hash: u64,
    pub apex_hash: u64,
    pub unique_subdomains: usize,
    pub subdomain_bytes: u64,
    pub window_queries: u64,
}

/// Deterministic 64-bit FNV-1a hash used for privacy-preserving domain digests and deduplication.
pub fn fnv1a_64_lowercase(bytes: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for &b in bytes {
        hash ^= u64::from(b.to_ascii_lowercase());
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

pub fn hash_labels_lowercase(labels: &[Vec<u8>]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for (idx, label) in labels.iter().enumerate() {
        if idx > 0 {
            hash ^= u64::from(b'.');
            hash = hash.wrapping_mul(PRIME);
        }
        for &b in label {
            hash ^= u64::from(b.to_ascii_lowercase());
            hash = hash.wrapping_mul(PRIME);
        }
    }
    hash
}

fn is_reverse_ptr(labels: &[Vec<u8>]) -> bool {
    crate::anomaly::is_strict_reverse_ptr_name(labels)
}

fn is_two_label_public_suffix(second_last: &[u8], last: &[u8]) -> bool {
    let s = second_last.to_ascii_lowercase();
    let t = last.to_ascii_lowercase();
    matches!(
        (s.as_slice(), t.as_slice()),
        (b"co" | b"ne" | b"or" | b"ac" | b"go", b"jp")
            | (b"co" | b"org" | b"ac" | b"gov", b"uk")
            | (b"com" | b"net" | b"org" | b"edu", b"au")
            | (b"com" | b"net" | b"org", b"br")
            | (b"co" | b"or" | b"go", b"kr")
            | (b"com" | b"net" | b"org", b"cn")
            | (b"com" | b"net" | b"org", b"tw")
            | (b"com" | b"net" | b"org", b"sg")
            | (b"co" | b"org" | b"ac", b"nz")
            | (b"co" | b"org" | b"ac", b"in")
    )
}

fn effective_apex_label_count(labels: &[Vec<u8>]) -> usize {
    let n = labels.len();
    // Aggregate all Kubernetes service queries (`<svc>.svc.cluster.local`,
    // `<svc>.<ns>.svc.cluster.local`, SRV records) at the 3-label `svc.cluster.local` apex so
    // 4-label `<payload>.svc.cluster.local` is never skipped and `<payload>.<rand>.svc.cluster.local`
    // can never evade budgets by sharding across arbitrary 4-label namespace apexes (R1-04).
    if n >= 3
        && labels[n - 3].eq_ignore_ascii_case(b"svc")
        && labels[n - 2].eq_ignore_ascii_case(b"cluster")
        && labels[n - 1].eq_ignore_ascii_case(b"local")
    {
        return 3;
    }
    if n >= 4
        && (labels[n - 3].eq_ignore_ascii_case(b"elb") || labels[n - 3].eq_ignore_ascii_case(b"s3"))
        && labels[n - 2].eq_ignore_ascii_case(b"amazonaws")
        && labels[n - 1].eq_ignore_ascii_case(b"com")
    {
        return 3;
    }
    // For mDNS/DNS-SD `*._tcp.local` and `*._udp.local`, only elevate apex count to 3 when the
    // 3rd-from-last service label is a known RFC underscore attribute (`_airdrop._tcp.local`,
    // `_adisk._tcp.local`, `_hap._tcp.local`, etc.); arbitrary `<payload>._tcp.local` stays at
    // 2-label apex (`_tcp.local` / `_udp.local`) so covert mDNS payloads are always tracked (R1-04).
    if n >= 3
        && (labels[n - 2].eq_ignore_ascii_case(b"_tcp")
            || labels[n - 2].eq_ignore_ascii_case(b"_udp"))
        && labels[n - 1].eq_ignore_ascii_case(b"local")
    {
        return if crate::anomaly::is_known_rfc_underscore_label(&labels[n - 3]) {
            3
        } else {
            2
        };
    }
    if is_two_label_public_suffix(&labels[n - 2], &labels[n - 1]) {
        3
    } else {
        2
    }
}

/// Extract `(apex_key, subdomain_hash, subdomain_byte_len)` for a decoded query.
/// Returns `None` for genuine PTR (`query_type == 12`) reverse lookups or bare apex domains.
fn extract_apex_and_subdomain(query: &DnsQuery) -> Option<(String, u64, u64)> {
    let mut labels = query.labels.as_slice();
    while labels.last().is_some_and(Vec::is_empty) {
        labels = &labels[..labels.len() - 1];
    }
    // Explicitly track 2-label `*.local` mDNS queries under the `local` apex so `<payload>.local`
    // covert channels are subject to unique-subdomain / byte-budget / beacon detection while
    // repeated benign hostnames (`macbook.local`) remain 0 FP (`R2A-05`).
    if labels.len() == 2 && labels[1].eq_ignore_ascii_case(b"local") {
        return Some((
            "local".to_owned(),
            hash_labels_lowercase(&labels[..1]),
            labels[0].len() as u64,
        ));
    }
    if labels.len() < 3 {
        return None;
    }
    // Only exempt genuine PTR (type 12) queries on reverse arpa zones (R1-17).
    if query.query_type == 12 && is_reverse_ptr(labels) {
        return None;
    }
    // Determine effective apex label count BEFORE subdomain presence check so bare
    // two-label public-suffix domains (`company.co.jp`, `_airdrop._tcp.local`) never collapse
    // into `co.jp` or `_tcp.local` (R1-17).
    let apex_label_count = effective_apex_label_count(labels);
    if labels.len() <= apex_label_count {
        return None;
    }
    let split_at = labels.len() - apex_label_count;
    let sub_labels = &labels[..split_at];
    let apex_labels = &labels[split_at..];

    let mut apex_key = String::new();
    for (idx, l) in apex_labels.iter().enumerate() {
        if idx > 0 {
            apex_key.push('.');
        }
        for &b in l {
            apex_key.push(char::from(b.to_ascii_lowercase()));
        }
    }
    let sub_hash = hash_labels_lowercase(sub_labels);
    let sub_bytes: u64 = sub_labels.iter().map(|l| l.len() as u64).sum();
    Some((apex_key, sub_hash, sub_bytes))
}

#[derive(Clone, Copy, Debug, Default)]
struct WindowBucket {
    queries: u64,
    unique_new: usize,
    unique_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct SeenSubdomain {
    hash: u64,
    bucket_id: u64,
    occupied: bool,
}

#[derive(Clone, Debug)]
struct DomainWindowState {
    buckets: Vec<WindowBucket>,
    current_bucket_id: u64,
    total_queries: u64,
    total_unique_new: usize,
    total_unique_bytes: u64,
    seen_ring: Vec<SeenSubdomain>,
    seen_cursor: usize,
    beacon_timestamps: [u64; BEACON_RING_CAPACITY],
    beacon_len: usize,
    beacon_cursor: usize,
    last_domain_ts_ms: u64,
}

impl DomainWindowState {
    fn new(bucket_count: usize, unique_ring_cap: usize, initial_bucket_id: u64) -> Self {
        Self {
            buckets: vec![WindowBucket::default(); bucket_count],
            current_bucket_id: initial_bucket_id,
            total_queries: 0,
            total_unique_new: 0,
            total_unique_bytes: 0,
            seen_ring: vec![SeenSubdomain::default(); unique_ring_cap],
            seen_cursor: 0,
            beacon_timestamps: [0; BEACON_RING_CAPACITY],
            beacon_len: 0,
            beacon_cursor: 0,
            last_domain_ts_ms: 0,
        }
    }

    fn advance_to(&mut self, bucket_id: u64) {
        if bucket_id <= self.current_bucket_id {
            return;
        }
        let delta = bucket_id - self.current_bucket_id;
        let n = self.buckets.len() as u64;
        if delta >= n {
            for b in &mut self.buckets {
                *b = WindowBucket::default();
            }
            self.total_queries = 0;
            self.total_unique_new = 0;
            self.total_unique_bytes = 0;
            self.current_bucket_id = bucket_id;
            return;
        }
        for step in 1..=delta {
            let idx = ((self.current_bucket_id + step) % n) as usize;
            let expired = self.buckets[idx];
            self.total_queries = self.total_queries.saturating_sub(expired.queries);
            self.total_unique_new = self.total_unique_new.saturating_sub(expired.unique_new);
            self.total_unique_bytes = self.total_unique_bytes.saturating_sub(expired.unique_bytes);
            self.buckets[idx] = WindowBucket::default();
        }
        self.current_bucket_id = bucket_id;
    }

    fn record_query(
        &mut self,
        sub_hash: u64,
        sub_bytes: u64,
        timestamp_ms: u64,
        policy: &StatefulDnsPolicy,
    ) -> Vec<StatefulReason> {
        let now_ms = timestamp_ms.max(self.last_domain_ts_ms);
        self.last_domain_ts_ms = now_ms;
        let bucket_ms = policy.bucket_secs.saturating_mul(1_000);
        let bucket_id = now_ms / bucket_ms;
        let clamped_bucket = bucket_id.max(self.current_bucket_id);
        self.advance_to(clamped_bucket);

        let n = self.buckets.len() as u64;
        let min_active_bucket = self.current_bucket_id.saturating_sub(n.saturating_sub(1));

        let mut already_seen = false;
        for entry in &mut self.seen_ring {
            if entry.occupied && entry.bucket_id >= min_active_bucket && entry.hash == sub_hash {
                entry.bucket_id = self.current_bucket_id;
                already_seen = true;
                break;
            }
        }

        let slot = (self.current_bucket_id % n) as usize;
        self.buckets[slot].queries = self.buckets[slot].queries.saturating_add(1);
        self.total_queries = self.total_queries.saturating_add(1);

        if !already_seen {
            self.seen_ring[self.seen_cursor] = SeenSubdomain {
                hash: sub_hash,
                bucket_id: self.current_bucket_id,
                occupied: true,
            };
            self.seen_cursor = (self.seen_cursor + 1) % self.seen_ring.len();
            self.buckets[slot].unique_new = self.buckets[slot].unique_new.saturating_add(1);
            self.buckets[slot].unique_bytes =
                self.buckets[slot].unique_bytes.saturating_add(sub_bytes);
            self.total_unique_new = self.total_unique_new.saturating_add(1);
            self.total_unique_bytes = self.total_unique_bytes.saturating_add(sub_bytes);

            self.beacon_timestamps[self.beacon_cursor] = now_ms;
            self.beacon_cursor = (self.beacon_cursor + 1) % BEACON_RING_CAPACITY;
            if self.beacon_len < BEACON_RING_CAPACITY {
                self.beacon_len += 1;
            }
        }

        let mut reasons = Vec::new();
        if self.total_unique_new >= policy.max_unique_subdomains_per_window {
            reasons.push(StatefulReason::UniqueSubdomainBurst {
                unique_count: self.total_unique_new,
                max: policy.max_unique_subdomains_per_window,
            });
        }
        if self.total_unique_bytes >= policy.max_subdomain_bytes_per_window {
            reasons.push(StatefulReason::SubdomainByteBudget {
                total_bytes: self.total_unique_bytes,
                max: policy.max_subdomain_bytes_per_window,
            });
        }
        if self.total_queries >= policy.max_queries_per_window
            && self.total_unique_new >= policy.rate_burst_min_unique_subdomains
        {
            reasons.push(StatefulReason::QueryRateBurst {
                query_count: self.total_queries,
                unique_count: self.total_unique_new,
                max: policy.max_queries_per_window,
            });
        }
        if let Some(beacon) = self.detect_periodic_beacon(now_ms, policy) {
            reasons.push(beacon);
        }
        reasons
    }

    fn detect_periodic_beacon(
        &self,
        now_ms: u64,
        policy: &StatefulDnsPolicy,
    ) -> Option<StatefulReason> {
        if self.beacon_len < policy.beacon_min_unique_queries {
            return None;
        }
        let window_ms = policy.window_secs.saturating_mul(1_000);
        let cutoff = now_ms.saturating_sub(window_ms);

        let mut active = [0u64; BEACON_RING_CAPACITY];
        let mut count = 0usize;
        let start = if self.beacon_len == BEACON_RING_CAPACITY {
            self.beacon_cursor
        } else {
            0
        };
        for offset in 0..self.beacon_len {
            let ts = self.beacon_timestamps[(start + offset) % BEACON_RING_CAPACITY];
            if ts >= cutoff {
                active[count] = ts;
                count += 1;
            }
        }
        if count < policy.beacon_min_unique_queries {
            return None;
        }
        let intervals = count - 1;
        let mut sum = 0.0f64;
        for i in 1..count {
            let delta = active[i].saturating_sub(active[i - 1]) as f64;
            sum += delta;
        }
        let mean = sum / (intervals as f64);
        if mean < policy.beacon_min_interval_ms as f64 {
            return None;
        }
        let mut sq_diff_sum = 0.0f64;
        for i in 1..count {
            let delta = active[i].saturating_sub(active[i - 1]) as f64;
            let diff = delta - mean;
            sq_diff_sum += diff * diff;
        }
        let stddev = (sq_diff_sum / (intervals as f64)).sqrt();
        let cv = stddev / mean;
        if cv <= policy.beacon_max_cv {
            Some(StatefulReason::PeriodicBeacon {
                unique_count: count,
                mean_interval_ms: mean.round() as u64,
                cv_milli: (cv * 1000.0).round() as u32,
            })
        } else {
            None
        }
    }
}

struct LruNode {
    key: String,
    state: DomainWindowState,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Fixed-capacity O(1) LRU tracker of per-apex DNS sliding windows.
pub struct StatefulDnsTracker {
    policy: StatefulDnsPolicy,
    bucket_count: usize,
    nodes: Vec<Option<LruNode>>,
    free_slots: Vec<usize>,
    index: HashMap<String, usize>,
    head: Option<usize>,
    tail: Option<usize>,
    evictions: u64,
}

impl StatefulDnsTracker {
    pub fn new(policy: StatefulDnsPolicy) -> Result<Self, &'static str> {
        policy.validate()?;
        let bucket_count = policy.bucket_count();
        let cap = policy.max_apex_domains;
        Ok(Self {
            policy,
            bucket_count,
            nodes: Vec::with_capacity(cap.min(256)),
            free_slots: Vec::new(),
            index: HashMap::with_capacity(cap.min(256)),
            head: None,
            tail: None,
            evictions: 0,
        })
    }

    pub fn policy(&self) -> &StatefulDnsPolicy {
        &self.policy
    }

    pub fn tracked_domains(&self) -> usize {
        self.index.len()
    }

    pub fn eviction_count(&self) -> u64 {
        self.evictions
    }

    /// Observe a DNS query at `timestamp_ms` (monotonically clamped per-domain so a rogue
    /// future timestamp on one domain cannot poison unrelated domains, R1-19).
    pub fn observe(&mut self, query: &DnsQuery, timestamp_ms: u64) -> StatefulObservation {
        let domain_hash = hash_labels_lowercase(&query.labels);
        let Some((apex_key, sub_hash, sub_bytes)) = extract_apex_and_subdomain(query) else {
            return StatefulObservation {
                anomalous: false,
                reasons: Vec::new(),
                domain_hash,
                apex_hash: domain_hash,
                unique_subdomains: 0,
                subdomain_bytes: 0,
                window_queries: 0,
            };
        };

        let apex_hash = fnv1a_64_lowercase(apex_key.as_bytes());
        let bucket_ms = self.policy.bucket_secs.saturating_mul(1_000);
        let bucket_id = timestamp_ms / bucket_ms;

        let idx = if let Some(&existing) = self.index.get(&apex_key) {
            self.move_to_front(existing);
            existing
        } else {
            self.insert_front(apex_key, bucket_id)
        };

        let policy = self.policy.clone();
        let node = self.nodes[idx].as_mut().expect("active LRU slot");
        let reasons = node
            .state
            .record_query(sub_hash, sub_bytes, timestamp_ms, &policy);
        StatefulObservation {
            anomalous: !reasons.is_empty(),
            reasons,
            domain_hash,
            apex_hash,
            unique_subdomains: node.state.total_unique_new,
            subdomain_bytes: node.state.total_unique_bytes,
            window_queries: node.state.total_queries,
        }
    }

    fn detach(&mut self, idx: usize) {
        let (prev, next) = {
            let node = self.nodes[idx].as_ref().expect("active LRU slot");
            (node.prev, node.next)
        };
        if let Some(p) = prev {
            self.nodes[p].as_mut().expect("prev slot").next = next;
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            self.nodes[n].as_mut().expect("next slot").prev = prev;
        } else {
            self.tail = prev;
        }
        let node = self.nodes[idx].as_mut().expect("active LRU slot");
        node.prev = None;
        node.next = None;
    }

    fn push_front_existing(&mut self, idx: usize) {
        let old_head = self.head;
        {
            let node = self.nodes[idx].as_mut().expect("active LRU slot");
            node.prev = None;
            node.next = old_head;
        }
        if let Some(h) = old_head {
            self.nodes[h].as_mut().expect("head slot").prev = Some(idx);
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.detach(idx);
        self.push_front_existing(idx);
    }

    fn insert_front(&mut self, key: String, bucket_id: u64) -> usize {
        if self.index.len() >= self.policy.max_apex_domains {
            let evicted_idx = self.tail.expect("non-empty LRU has tail");
            self.detach(evicted_idx);
            let old = self.nodes[evicted_idx].take().expect("evicted slot");
            self.index.remove(&old.key);
            self.free_slots.push(evicted_idx);
            self.evictions = self.evictions.saturating_add(1);
        }

        let state = DomainWindowState::new(
            self.bucket_count,
            self.policy.max_unique_hashes_per_domain,
            bucket_id,
        );
        let node = LruNode {
            key: key.clone(),
            state,
            prev: None,
            next: None,
        };
        let idx = if let Some(slot) = self.free_slots.pop() {
            self.nodes[slot] = Some(node);
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(Some(node));
            slot
        };
        self.index.insert(key, idx);
        self.push_front_existing(idx);
        idx
    }
}

/// Policy governing bounded-memory stateful DNS response observation (NXDOMAIN storms and
/// oversized DNS responses).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseObservationPolicy {
    pub window_secs: u64,
    pub bucket_secs: u64,
    pub max_tracked_sources: usize,
    pub max_nxdomain_per_window: u64,
    pub max_response_bytes: usize,
}

impl Default for ResponseObservationPolicy {
    fn default() -> Self {
        Self {
            window_secs: 60,
            bucket_secs: 5,
            max_tracked_sources: 1024,
            max_nxdomain_per_window: 20,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

impl ResponseObservationPolicy {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(10..=3600).contains(&self.window_secs) {
            return Err("response window_secsは10〜3600秒で指定してください");
        }
        if self.bucket_secs == 0 || self.bucket_secs > self.window_secs {
            return Err("response bucket_secsが不正です");
        }
        let buckets = self.window_secs.div_ceil(self.bucket_secs) as usize;
        if !(1..=MAX_BUCKETS_HARD_LIMIT).contains(&buckets) {
            return Err("response時間窓バケット数が上限を超えています");
        }
        if !(1..=MAX_SOURCES_CAPACITY_HARD_LIMIT).contains(&self.max_tracked_sources) {
            return Err("max_tracked_sourcesは1〜16384で指定してください");
        }
        if self.max_nxdomain_per_window == 0 {
            return Err("max_nxdomain_per_windowは1以上で指定してください");
        }
        if !(64..=65535).contains(&self.max_response_bytes) {
            return Err("max_response_bytesは64〜65535で指定してください");
        }
        Ok(())
    }

    fn bucket_count(&self) -> usize {
        self.window_secs
            .div_ceil(self.bucket_secs)
            .clamp(1, MAX_BUCKETS_HARD_LIMIT as u64) as usize
    }
}

/// Observation input for a DNS response event (from decoded packet or replay feed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsResponseEvent {
    pub client_ip: IpAddr,
    pub resolver_ip: Option<IpAddr>,
    pub rcode: u16,
    pub response_bytes: usize,
    pub domain_hash: u64,
    pub timestamp_ms: u64,
}

/// Summary produced for every observed DNS response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseObservation {
    pub anomalous: bool,
    pub reasons: Vec<StatefulReason>,
    pub window_responses: u64,
    pub window_nxdomains: u64,
    pub window_oversized: u64,
    pub response_bytes: usize,
}

#[derive(Clone, Copy, Debug, Default)]
struct ResponseBucket {
    responses: u64,
    nxdomains: u64,
    oversized: u64,
}

#[derive(Clone, Debug)]
struct SourceResponseWindow {
    buckets: Vec<ResponseBucket>,
    current_bucket_id: u64,
    total_responses: u64,
    total_nxdomains: u64,
    total_oversized: u64,
    last_ts_ms: u64,
}

impl SourceResponseWindow {
    fn new(bucket_count: usize, initial_bucket_id: u64) -> Self {
        Self {
            buckets: vec![ResponseBucket::default(); bucket_count],
            current_bucket_id: initial_bucket_id,
            total_responses: 0,
            total_nxdomains: 0,
            total_oversized: 0,
            last_ts_ms: 0,
        }
    }

    fn advance_to(&mut self, bucket_id: u64) {
        if bucket_id <= self.current_bucket_id {
            return;
        }
        let delta = bucket_id - self.current_bucket_id;
        let n = self.buckets.len() as u64;
        if delta >= n {
            for b in &mut self.buckets {
                *b = ResponseBucket::default();
            }
            self.total_responses = 0;
            self.total_nxdomains = 0;
            self.total_oversized = 0;
            self.current_bucket_id = bucket_id;
            return;
        }
        for step in 1..=delta {
            let idx = ((self.current_bucket_id + step) % n) as usize;
            let expired = self.buckets[idx];
            self.total_responses = self.total_responses.saturating_sub(expired.responses);
            self.total_nxdomains = self.total_nxdomains.saturating_sub(expired.nxdomains);
            self.total_oversized = self.total_oversized.saturating_sub(expired.oversized);
            self.buckets[idx] = ResponseBucket::default();
        }
        self.current_bucket_id = bucket_id;
    }

    fn record(
        &mut self,
        rcode: u16,
        response_bytes: usize,
        timestamp_ms: u64,
        policy: &ResponseObservationPolicy,
    ) -> Vec<StatefulReason> {
        let now_ms = timestamp_ms.max(self.last_ts_ms);
        self.last_ts_ms = now_ms;
        let bucket_ms = policy.bucket_secs.saturating_mul(1_000);
        let bucket_id = (now_ms / bucket_ms).max(self.current_bucket_id);
        self.advance_to(bucket_id);

        let slot = (self.current_bucket_id % (self.buckets.len() as u64)) as usize;
        self.buckets[slot].responses = self.buckets[slot].responses.saturating_add(1);
        self.total_responses = self.total_responses.saturating_add(1);

        let mut reasons = Vec::new();
        if rcode == RCODE_NXDOMAIN {
            self.buckets[slot].nxdomains = self.buckets[slot].nxdomains.saturating_add(1);
            self.total_nxdomains = self.total_nxdomains.saturating_add(1);
            if self.total_nxdomains >= policy.max_nxdomain_per_window {
                reasons.push(StatefulReason::NxdomainStorm {
                    nxdomain_count: self.total_nxdomains,
                    max: policy.max_nxdomain_per_window,
                    window_responses: self.total_responses,
                });
            }
        }
        if response_bytes > policy.max_response_bytes {
            self.buckets[slot].oversized = self.buckets[slot].oversized.saturating_add(1);
            self.total_oversized = self.total_oversized.saturating_add(1);
            reasons.push(StatefulReason::OversizedDnsResponse {
                response_bytes,
                max: policy.max_response_bytes,
                window_oversized: self.total_oversized,
            });
        }
        reasons
    }
}

struct ResponseLruNode {
    key: IpAddr,
    state: SourceResponseWindow,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Fixed-capacity O(1) LRU tracker of per-source DNS response sliding windows.
///
/// Tracks NXDOMAIN storms (`rcode == 3`) and oversized DNS responses (`response_bytes >
/// max_response_bytes`) with strictly bounded memory (`max_tracked_sources` slots and fixed
/// sliding buckets).
pub struct StatefulResponseTracker {
    policy: ResponseObservationPolicy,
    bucket_count: usize,
    nodes: Vec<Option<ResponseLruNode>>,
    free_slots: Vec<usize>,
    index: HashMap<IpAddr, usize>,
    head: Option<usize>,
    tail: Option<usize>,
    evictions: u64,
}

impl StatefulResponseTracker {
    pub fn new(policy: ResponseObservationPolicy) -> Result<Self, &'static str> {
        policy.validate()?;
        let bucket_count = policy.bucket_count();
        let cap = policy.max_tracked_sources;
        Ok(Self {
            policy,
            bucket_count,
            nodes: Vec::with_capacity(cap.min(256)),
            free_slots: Vec::new(),
            index: HashMap::with_capacity(cap.min(256)),
            head: None,
            tail: None,
            evictions: 0,
        })
    }

    pub fn policy(&self) -> &ResponseObservationPolicy {
        &self.policy
    }

    pub fn tracked_sources(&self) -> usize {
        self.index.len()
    }

    pub fn slot_capacity_used(&self) -> usize {
        self.nodes.len()
    }

    pub fn eviction_count(&self) -> u64 {
        self.evictions
    }

    /// Observe a DNS response event for its normalized client source IP.
    pub fn observe_response(&mut self, event: &DnsResponseEvent) -> ResponseObservation {
        let key = normalize_ip(event.client_ip);
        let bucket_ms = self.policy.bucket_secs.saturating_mul(1_000);
        let bucket_id = event.timestamp_ms / bucket_ms;

        let idx = if let Some(&existing) = self.index.get(&key) {
            self.move_to_front(existing);
            existing
        } else {
            self.insert_front(key, bucket_id)
        };

        let policy = self.policy.clone();
        let node = self.nodes[idx].as_mut().expect("active response LRU slot");
        let reasons = node.state.record(
            event.rcode,
            event.response_bytes,
            event.timestamp_ms,
            &policy,
        );
        ResponseObservation {
            anomalous: !reasons.is_empty(),
            reasons,
            window_responses: node.state.total_responses,
            window_nxdomains: node.state.total_nxdomains,
            window_oversized: node.state.total_oversized,
            response_bytes: event.response_bytes,
        }
    }

    fn detach(&mut self, idx: usize) {
        let (prev, next) = {
            let node = self.nodes[idx].as_ref().expect("active response LRU slot");
            (node.prev, node.next)
        };
        if let Some(p) = prev {
            self.nodes[p].as_mut().expect("prev slot").next = next;
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            self.nodes[n].as_mut().expect("next slot").prev = prev;
        } else {
            self.tail = prev;
        }
        let node = self.nodes[idx].as_mut().expect("active response LRU slot");
        node.prev = None;
        node.next = None;
    }

    fn push_front_existing(&mut self, idx: usize) {
        let old_head = self.head;
        {
            let node = self.nodes[idx].as_mut().expect("active response LRU slot");
            node.prev = None;
            node.next = old_head;
        }
        if let Some(h) = old_head {
            self.nodes[h].as_mut().expect("head slot").prev = Some(idx);
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.detach(idx);
        self.push_front_existing(idx);
    }

    fn insert_front(&mut self, key: IpAddr, bucket_id: u64) -> usize {
        if self.index.len() >= self.policy.max_tracked_sources {
            let evicted_idx = self.tail.expect("non-empty response LRU has tail");
            self.detach(evicted_idx);
            let old = self.nodes[evicted_idx].take().expect("evicted slot");
            self.index.remove(&old.key);
            self.free_slots.push(evicted_idx);
            self.evictions = self.evictions.saturating_add(1);
        }

        let state = SourceResponseWindow::new(self.bucket_count, bucket_id);
        let node = ResponseLruNode {
            key,
            state,
            prev: None,
            next: None,
        };
        let idx = if let Some(slot) = self.free_slots.pop() {
            self.nodes[slot] = Some(node);
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(Some(node));
            slot
        };
        self.index.insert(key, idx);
        self.push_front_existing(idx);
        idx
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_query(domain: &str) -> DnsQuery {
        DnsQuery {
            id: 1,
            flags: 0x0100,
            labels: domain
                .split('.')
                .filter(|s| !s.is_empty())
                .map(|s| s.as_bytes().to_vec())
                .collect(),
            query_type: 1,
            query_class: 1,
        }
    }

    #[test]
    fn detects_low_alphabet_base11_split_tunnel_missed_by_stateless() {
        let mut tracker = StatefulDnsTracker::new(StatefulDnsPolicy::default()).unwrap();
        let mut detected = false;
        for i in 0..30u64 {
            let label = format!("{:08}a", i * 17 + 101);
            let q = make_query(&format!("{label}.cov.example.test"));
            let obs = tracker.observe(&q, 1_000_000 + i * 250);
            if obs
                .reasons
                .iter()
                .any(|r| matches!(r, StatefulReason::UniqueSubdomainBurst { .. }))
            {
                detected = true;
            }
        }
        assert!(
            detected,
            "low-alphabet split tunnel must trigger stateful burst"
        );
    }

    #[test]
    fn detects_sub_threshold_byte_budget_tunnel() {
        let mut tracker = StatefulDnsTracker::new(StatefulDnsPolicy::default()).unwrap();
        let mut detected = false;
        for i in 0..22u64 {
            let q = make_query(&format!("aaa{i:05}bbb{i:05}ccc{i:05}.ex.test"));
            let obs = tracker.observe(&q, 2_000_000 + i * 700);
            if obs
                .reasons
                .iter()
                .any(|r| matches!(r, StatefulReason::SubdomainByteBudget { .. }))
            {
                detected = true;
            }
        }
        assert!(
            detected,
            "sub-threshold byte budget exfiltration must be caught"
        );
    }

    #[test]
    fn detects_ultra_low_rate_periodic_beacon() {
        let mut tracker = StatefulDnsTracker::new(StatefulDnsPolicy::default()).unwrap();
        let mut detected = false;
        for i in 0..8u64 {
            let jitter = if i % 2 == 0 { 100 } else { 0 };
            let q = make_query(&format!("ck{i:04}.bcn.example.test"));
            let obs = tracker.observe(&q, 10_000_000 + i * 25_000 + jitter);
            if obs
                .reasons
                .iter()
                .any(|r| matches!(r, StatefulReason::PeriodicBeacon { .. }))
            {
                detected = true;
            }
        }
        assert!(detected, "ultra-low-rate periodic beacon must be detected");
    }

    #[test]
    fn benign_high_volume_api_healthcheck_cloud_ptr_and_bare_co_jp_have_zero_fp() {
        let mut tracker = StatefulDnsTracker::new(StatefulDnsPolicy::default()).unwrap();
        let mut ts = 1_000_000u64;

        for _ in 0..500 {
            let obs = tracker.observe(&make_query("api.github.com"), ts);
            assert!(!obs.anomalous, "FP on api.github.com: {:?}", obs.reasons);
            ts += 50;
        }
        for _ in 0..20 {
            let obs = tracker.observe(&make_query("health.prod.example.com"), ts);
            assert!(
                !obs.anomalous,
                "FP on static healthcheck: {:?}",
                obs.reasons
            );
            ts += 5_000;
        }
        let benign_hosts = [
            "www.example.co.jp",
            "api.example.co.jp",
            "cdn.example.co.jp",
            "auth.example.co.jp",
            "docs.example.co.jp",
            "status.example.co.jp",
            "assets.example.co.jp",
        ];
        for (idx, host) in benign_hosts.iter().enumerate() {
            ts += ((idx as u64) * 137 + 41) * 10;
            let obs = tracker.observe(&make_query(host), ts);
            assert!(!obs.anomalous, "FP on {host}: {:?}", obs.reasons);
        }
        // Genuine PTR (type=12) lookups on canonical .in-addr.arpa / .ip6.arpa -> 0 FP
        for ptr_host in [
            "1.113.0.203.in-addr.arpa",
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
        ] {
            let mut q = make_query(ptr_host);
            q.query_type = 12;
            let obs = tracker.observe(&q, ts);
            assert!(!obs.anomalous, "FP on PTR {ptr_host}: {:?}", obs.reasons);
        }
        // R2A-10: QTYPE=PTR tunneling with arbitrary payload labels under .in-addr.arpa MUST be caught.
        let mut arpa_ptr_tunnel_detected = false;
        for i in 0..26u64 {
            let mut q = make_query(&format!("exfil{i:03}.1.113.0.203.in-addr.arpa"));
            q.query_type = 12;
            let obs = tracker.observe(&q, ts + 25_000 + i * 200);
            if obs.anomalous {
                arpa_ptr_tunnel_detected = true;
            }
        }
        assert!(
            arpa_ptr_tunnel_detected,
            "QTYPE=PTR tunneling with arbitrary payload under in-addr.arpa must be caught"
        );
        // R1-17: 30 distinct bare `.co.jp` companies MUST NOT collapse into `co.jp` (0 FP).
        for i in 0..30u64 {
            let obs = tracker.observe(&make_query(&format!("company{i}.co.jp")), ts + i * 200);
            assert!(
                !obs.anomalous,
                "FP on bare .co.jp company{i}: {:?}",
                obs.reasons
            );
        }
        // R1-17: Non-PTR (A=1) tunneling under `.in-addr.arpa` MUST be detected.
        let mut arpa_a_detected = false;
        for i in 0..26u64 {
            let mut q = make_query(&format!("chunk{i:03}.1.113.0.203.in-addr.arpa"));
            q.query_type = 1;
            let obs = tracker.observe(&q, ts + 50_000 + i * 200);
            if obs.anomalous {
                arpa_a_detected = true;
            }
        }
        assert!(
            arpa_a_detected,
            "non-PTR A query tunneling under in-addr.arpa must be caught"
        );
    }

    #[test]
    fn rogue_future_timestamp_on_one_domain_does_not_poison_other_domains() {
        let mut tracker = StatefulDnsTracker::new(StatefulDnsPolicy::default()).unwrap();
        let _ = tracker.observe(&make_query("a.rogue.test"), 9_000_000_000_000);
        let mut detected = false;
        for i in 0..8u64 {
            let obs = tracker.observe(
                &make_query(&format!("b{i:04}.victim.test")),
                1_000_000 + i * 10_000,
            );
            if obs
                .reasons
                .iter()
                .any(|r| matches!(r, StatefulReason::PeriodicBeacon { .. }))
            {
                detected = true;
            }
        }
        assert!(
            detected,
            "per-domain timestamps must isolate rogue future timestamps"
        );
    }

    #[test]
    fn sliding_window_expires_old_queries() {
        let mut tracker = StatefulDnsTracker::new(StatefulDnsPolicy::default()).unwrap();
        for i in 0..20u64 {
            let obs = tracker.observe(&make_query(&format!("s{i:02}.win.test")), i * 100);
            assert!(!obs.anomalous);
        }
        let obs = tracker.observe(&make_query("fresh.win.test"), 400_000);
        assert!(!obs.anomalous);
        assert_eq!(obs.unique_subdomains, 1);
        assert_eq!(obs.window_queries, 1);
    }

    #[test]
    fn bounded_lru_enforces_strict_o1_memory_cap_under_random_domain_flood() {
        let policy = StatefulDnsPolicy {
            max_apex_domains: 64,
            ..Default::default()
        };
        let mut tracker = StatefulDnsTracker::new(policy).unwrap();
        for i in 0..10_000u64 {
            let q = make_query(&format!("sub.dom{i}.test"));
            let _ = tracker.observe(&q, i * 10);
            assert!(
                tracker.tracked_domains() <= 64,
                "LRU exceeded cap: {}",
                tracker.tracked_domains()
            );
        }
        assert_eq!(tracker.tracked_domains(), 64);
        assert_eq!(tracker.eviction_count(), 10_000 - 64);
    }

    #[test]
    fn response_tracker_detects_nxdomain_storm_and_oversized_response_with_zero_fp() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let mut tracker =
            StatefulResponseTracker::new(ResponseObservationPolicy::default()).unwrap();
        let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

        // Benign responses (NOERROR + occasional 3 NXDOMAINs + <= 1232 B) -> 0 FP
        for i in 0..50u64 {
            let rcode = if i < 3 { RCODE_NXDOMAIN } else { 0 };
            let obs = tracker.observe_response(&DnsResponseEvent {
                client_ip: client,
                resolver_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53))),
                rcode,
                response_bytes: if i == 10 { 1232 } else { 128 },
                domain_hash: i,
                timestamp_ms: 1_000 + i * 200,
            });
            assert!(
                !obs.anomalous,
                "unexpected FP on benign response: {:?}",
                obs.reasons
            );
        }

        // Oversized response (> 1232 B) -> detected immediately
        let big = tracker.observe_response(&DnsResponseEvent {
            client_ip: client,
            resolver_ip: None,
            rcode: 0,
            response_bytes: 1233,
            domain_hash: 99,
            timestamp_ms: 20_000,
        });
        assert!(big.anomalous);
        assert!(big.reasons.iter().any(|r| matches!(
            r,
            StatefulReason::OversizedDnsResponse {
                response_bytes: 1233,
                max: 1232,
                window_oversized: 1
            }
        )));

        // NXDOMAIN storm (20 NXDOMAINs in sliding window, using IPv4-mapped IPv6 normalization)
        let mapped_client = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 20).to_ipv6_mapped());
        let plain_client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20));
        let mut storm_hit = false;
        for i in 0..20u64 {
            let ip = if i % 2 == 0 {
                mapped_client
            } else {
                plain_client
            };
            let obs = tracker.observe_response(&DnsResponseEvent {
                client_ip: ip,
                resolver_ip: None,
                rcode: RCODE_NXDOMAIN,
                response_bytes: 96,
                domain_hash: i,
                timestamp_ms: 50_000 + i * 100,
            });
            if obs
                .reasons
                .iter()
                .any(|r| matches!(r, StatefulReason::NxdomainStorm { .. }))
            {
                storm_hit = true;
            }
        }
        assert!(
            storm_hit,
            "NXDOMAIN storm across mapped/plain IPv4 must trigger"
        );
        assert_eq!(tracker.tracked_sources(), 2);

        // Window expiration resets NXDOMAIN counter
        let after_window = tracker.observe_response(&DnsResponseEvent {
            client_ip: plain_client,
            resolver_ip: None,
            rcode: RCODE_NXDOMAIN,
            response_bytes: 96,
            domain_hash: 500,
            timestamp_ms: 200_000,
        });
        assert!(!after_window.anomalous);
        assert_eq!(after_window.window_nxdomains, 1);

        // Extended EDNS0 RCODE 259 (low nibble 3) must NOT be counted as NXDOMAIN.
        for i in 0..25u64 {
            let obs = tracker.observe_response(&DnsResponseEvent {
                client_ip: client,
                resolver_ip: None,
                rcode: 259,
                response_bytes: 128,
                domain_hash: 700 + i,
                timestamp_ms: 210_000 + i * 100,
            });
            assert!(
                !obs.anomalous,
                "extended RCODE 259 must not trigger NXDOMAIN storm: {:?}",
                obs.reasons
            );
        }

        // IPv6 client source works cleanly
        let v6_obs = tracker.observe_response(&DnsResponseEvent {
            client_ip: IpAddr::V6("2001:db8::99".parse::<Ipv6Addr>().unwrap()),
            resolver_ip: None,
            rcode: 0,
            response_bytes: 2048,
            domain_hash: 600,
            timestamp_ms: 200_100,
        });
        assert!(v6_obs.anomalous);
    }

    #[test]
    fn response_tracker_enforces_strict_o1_memory_cap_under_source_flood() {
        use std::net::Ipv4Addr;
        let policy = ResponseObservationPolicy {
            max_tracked_sources: 64,
            ..Default::default()
        };
        let mut tracker = StatefulResponseTracker::new(policy).unwrap();
        for i in 0..10_000u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32.wrapping_add(i)));
            let _ = tracker.observe_response(&DnsResponseEvent {
                client_ip: ip,
                resolver_ip: None,
                rcode: RCODE_NXDOMAIN,
                response_bytes: 96,
                domain_hash: u64::from(i),
                timestamp_ms: u64::from(i) * 5,
            });
            assert!(tracker.tracked_sources() <= 64);
            assert!(tracker.slot_capacity_used() <= 64);
        }
        assert_eq!(tracker.tracked_sources(), 64);
        assert_eq!(tracker.slot_capacity_used(), 64);
        assert_eq!(tracker.eviction_count(), 10_000 - 64);
    }

    #[test]
    fn r1_04_catches_4label_and_sharded_k8s_svc_cluster_local_and_arbitrary_mdns_tcp_local() {
        let mut k8s_4label = StatefulDnsTracker::new(StatefulDnsPolicy::default()).unwrap();
        let mut caught_4label = false;
        for i in 0..25u64 {
            let q = make_query(&format!("payload{i:04}chunk{i:04}.svc.cluster.local"));
            let obs = k8s_4label.observe(&q, 1_000_000 + i * 100);
            if obs.anomalous {
                caught_4label = true;
            }
        }
        assert!(
            caught_4label,
            "4-label <payload>.svc.cluster.local tunnel must be caught at svc.cluster.local apex"
        );

        let mut k8s_sharded = StatefulDnsTracker::new(StatefulDnsPolicy::default()).unwrap();
        let mut caught_sharded = false;
        for i in 0..25u64 {
            let q = make_query(&format!("chunk{i:04}.ns{i:04}.svc.cluster.local"));
            let obs = k8s_sharded.observe(&q, 2_000_000 + i * 100);
            if obs.anomalous {
                caught_sharded = true;
            }
        }
        assert!(
            caught_sharded,
            "namespace-sharded <payload>.<rand>.svc.cluster.local tunnel must aggregate at svc.cluster.local"
        );
        assert_eq!(k8s_sharded.tracked_domains(), 1);

        let mut mdns_tracker = StatefulDnsTracker::new(StatefulDnsPolicy::default()).unwrap();
        let mut caught_mdns_tcp = false;
        for i in 0..25u64 {
            let q = make_query(&format!("exfil{i:04}chunk{i:04}._tcp.local"));
            let obs = mdns_tracker.observe(&q, 3_000_000 + i * 100);
            if obs.anomalous {
                caught_mdns_tcp = true;
            }
        }
        assert!(
            caught_mdns_tcp,
            "arbitrary <payload>._tcp.local tunnel must never be invisible to stateful tracking"
        );
    }

    #[test]
    fn r2a_05_catches_two_label_local_mdns_tunnel_with_zero_fp_on_benign_local_hosts() {
        // Repeated benign 2-label `.local` hostnames -> 0 FP
        let mut benign_tracker = StatefulDnsTracker::new(StatefulDnsPolicy::default()).unwrap();
        let mut ts = 4_000_000u64;
        for i in 0..40u64 {
            let host = match i % 3 {
                0 => "macbook.local",
                1 => "homepod-livingroom.local",
                _ => "nas.local",
            };
            ts += 1_500 + (i % 5) * 310;
            let obs = benign_tracker.observe(&make_query(host), ts);
            assert!(
                !obs.anomalous,
                "unexpected FP on benign 2-label .local host {host}: {:?}",
                obs.reasons
            );
        }

        // 2-label `<17B-base32>.local` covert mDNS tunnel -> 100% caught
        let mut tunnel_tracker = StatefulDnsTracker::new(StatefulDnsPolicy::default()).unwrap();
        let mut caught_local_tunnel = false;
        for i in 0..26u64 {
            let label = format!("mzxw6ytboi2dq{:04}", i);
            assert_eq!(label.len(), 17);
            let q = make_query(&format!("{label}.local"));
            let obs = tunnel_tracker.observe(&q, 5_000_000 + i * 100);
            if obs.anomalous {
                caught_local_tunnel = true;
            }
        }
        assert!(
            caught_local_tunnel,
            "2-label <17B-base32>.local mDNS tunnel must be caught under the local apex"
        );
    }
}
