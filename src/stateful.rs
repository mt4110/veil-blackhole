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

use crate::dns::DnsQuery;
use std::collections::HashMap;

const MAX_DOMAIN_CAPACITY_HARD_LIMIT: usize = 16_384;
const MAX_BUCKETS_HARD_LIMIT: usize = 120;
const BEACON_RING_CAPACITY: usize = 16;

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

/// Extract `(apex_key, subdomain_hash, subdomain_byte_len)` for a decoded query.
/// Returns `None` for genuine PTR (`query_type == 12`) reverse lookups or bare apex domains.
fn extract_apex_and_subdomain(query: &DnsQuery) -> Option<(String, u64, u64)> {
    let mut labels = query.labels.as_slice();
    while labels.last().is_some_and(Vec::is_empty) {
        labels = &labels[..labels.len() - 1];
    }
    if labels.len() < 3 {
        return None;
    }
    // Only exempt genuine PTR (type 12) queries on reverse arpa zones (R1-17).
    if query.query_type == 12 && is_reverse_ptr(labels) {
        return None;
    }
    // Determine effective apex label count BEFORE subdomain presence check so bare
    // two-label public-suffix domains (`company.co.jp`) never collapse into `co.jp` (R1-17).
    let apex_label_count =
        if is_two_label_public_suffix(&labels[labels.len() - 2], &labels[labels.len() - 1]) {
            3
        } else {
            2
        };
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
}
