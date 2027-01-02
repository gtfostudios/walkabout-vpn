// Policy-Based Routing (PBR) nftables compiler, DNS resolver with 15-min grace cache,
// atomic `routing-rules.json` store, and mockable `PbrBackend` / `DnsResolver` traits.
// CRITICAL INVARIANTS:
// - NEVER invokes `sh -c`; applies nftables atomically via stdin (`nft -f -`).
// - Isolated exclusively inside `table inet walkabout_vpn_pbr`.
// - When an enabled upstream is NOT running and `kill_switch == true`, matching traffic
//   is dropped in both `prerouting` and `forward` to prevent ISP leaks.

use crate::config::{LanPbrConfig, write_file_atomic_0600};
use crate::upstream::{UpstreamConfig, UpstreamRuntimeStatus, detect_unix_binary};
use crate::validate::{
    validate_domain, validate_interface_name, validate_ip_or_cidr_list, validate_rule_id,
    validate_scope, validate_upstream_slug,
};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

pub const NFT_TABLE_NAME: &str = "walkabout_vpn_pbr";
/// 15-minute grace retention window for resolved domain IPs to survive CDN rotation / DNS blips.
pub const DNS_GRACE_TTL_SECS: u64 = 15 * 60;
/// Background DNS refresh interval (5 minutes).
pub const DNS_REFRESH_INTERVAL_SECS: u64 = 300;

fn default_scope() -> String {
    "global".to_string()
}

fn default_true() -> bool {
    true
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_rule_id<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StrOrInt {
        Str(String),
        U64(u64),
        I64(i64),
    }

    match StrOrInt::deserialize(deserializer)? {
        StrOrInt::Str(s) => Ok(s),
        StrOrInt::U64(n) => Ok(n.to_string()),
        StrOrInt::I64(n) => Ok(n.to_string()),
    }
}

/// Persisted and API-synced policy routing rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoutingRule {
    #[serde(deserialize_with = "deserialize_rule_id")]
    pub id: String,
    pub upstream_slug: String,
    #[serde(default = "default_scope")]
    pub scope: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub source_ips: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub domains: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub cidrs: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl RoutingRule {
    /// Validate and normalize all rule fields fail-closed.
    pub fn validate_and_normalize(&self) -> Result<RoutingRule, String> {
        validate_rule_id(&self.id).map_err(|e| e.to_string())?;
        validate_upstream_slug(&self.upstream_slug).map_err(|e| e.to_string())?;
        let scope = if self.scope.trim().is_empty() {
            "global".to_string()
        } else {
            self.scope.clone()
        };
        validate_scope(&scope).map_err(|e| e.to_string())?;

        let source_nets = validate_ip_or_cidr_list("source_ips", &self.source_ips, 1024)
            .map_err(|e| e.to_string())?;
        let cidr_nets = validate_ip_or_cidr_list("cidrs", &self.cidrs, 4096)
            .map_err(|e| e.to_string())?;

        if self.domains.len() > 1024 {
            return Err("invalid domains: too many entries (max 1024)".into());
        }
        let mut clean_domains = Vec::with_capacity(self.domains.len());
        let mut seen_domains = BTreeSet::new();
        for d in &self.domains {
            let norm = validate_domain(d).map_err(|e| e.to_string())?;
            if seen_domains.insert(norm.clone()) {
                clean_domains.push(norm);
            }
        }

        Ok(RoutingRule {
            id: self.id.clone(),
            upstream_slug: self.upstream_slug.clone(),
            scope,
            source_ips: source_nets.into_iter().map(|n| n.to_string()).collect(),
            domains: clean_domains,
            cidrs: cidr_nets.into_iter().map(|n| n.to_string()).collect(),
            enabled: self.enabled,
        })
    }
}

/// Atomic 0600 JSON store for routing rules (`<state_dir>/routing-rules.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RoutingRuleStore {
    #[serde(default)]
    pub rules: Vec<RoutingRule>,
}

impl RoutingRuleStore {
    pub fn load(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read routing rules '{}': {}", path.display(), e))?;
        if raw.trim().is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_str(&raw)
            .map_err(|e| format!("failed to parse routing rules '{}': {}", path.display(), e))
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("failed to serialize routing rules: {}", e))?;
        write_file_atomic_0600(path, &json)
    }
}

/// Public routing status embedded inside `GET /v1/upstreams`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoutingStatusSummary {
    pub rule_count: usize,
    pub resolved_v4_count: usize,
    pub resolved_v6_count: usize,
    pub last_refresh_at: Option<u64>,
    pub nft_table: String,
}

impl RoutingStatusSummary {
    pub fn empty() -> Self {
        Self {
            rule_count: 0,
            resolved_v4_count: 0,
            resolved_v6_count: 0,
            last_refresh_at: None,
            nft_table: NFT_TABLE_NAME.to_string(),
        }
    }
}

/// Abstract DNS resolver (`RealDnsResolver` in production, `MockDnsResolver` in tests).
pub trait DnsResolver: Send + Sync {
    fn resolve(&self, domain: &str) -> Result<Vec<IpAddr>, String>;
}

/// Production DNS resolver using OS `getaddrinfo` (resolves IPv4 + IPv6 A/AAAA records).
#[derive(Debug, Default, Clone)]
pub struct RealDnsResolver;

impl DnsResolver for RealDnsResolver {
    fn resolve(&self, domain: &str) -> Result<Vec<IpAddr>, String> {
        let addrs = (domain, 0u16)
            .to_socket_addrs()
            .map_err(|e| format!("DNS lookup failed: {}", e))?;
        let mut unique = BTreeSet::new();
        for sock in addrs {
            unique.insert(sock.ip());
        }
        Ok(unique.into_iter().collect())
    }
}

/// Deterministic mock DNS resolver for unit and integration tests.
#[derive(Debug, Default)]
pub struct MockDnsResolver {
    records: Mutex<HashMap<String, Result<Vec<IpAddr>, String>>>,
    lookups: Mutex<Vec<String>>,
}

impl MockDnsResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_records(&self, domain: &str, ips: Vec<IpAddr>) {
        self.records
            .lock()
            .unwrap()
            .insert(domain.to_ascii_lowercase(), Ok(ips));
    }

    pub fn set_error(&self, domain: &str, err: impl Into<String>) {
        self.records
            .lock()
            .unwrap()
            .insert(domain.to_ascii_lowercase(), Err(err.into()));
    }

    pub fn recorded_lookups(&self) -> Vec<String> {
        self.lookups.lock().unwrap().clone()
    }
}

impl DnsResolver for MockDnsResolver {
    fn resolve(&self, domain: &str) -> Result<Vec<IpAddr>, String> {
        let key = domain.to_ascii_lowercase();
        self.lookups.lock().unwrap().push(key.clone());
        match self.records.lock().unwrap().get(&key) {
            Some(Ok(ips)) => Ok(ips.clone()),
            Some(Err(e)) => Err(e.clone()),
            None => Err(format!("no mock DNS record for '{}'", domain)),
        }
    }
}

/// 15-minute grace cache retaining previously resolved domain IPs across CDN rotations and DNS failures.
#[derive(Debug, Default)]
pub struct DnsGraceCache {
    /// domain -> (ip -> last_seen_epoch_secs)
    entries: HashMap<String, HashMap<IpAddr, u64>>,
}

impl DnsGraceCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Resolve a domain, update grace timestamps, prune expired entries (>15 min), and return active IPs.
    pub fn resolve_with_grace(
        &mut self,
        domain: &str,
        resolver: &dyn DnsResolver,
        now_epoch: u64,
        warnings: &mut Vec<String>,
    ) -> Vec<IpAddr> {
        let key = domain.to_ascii_lowercase();
        let entry = self.entries.entry(key.clone()).or_default();

        match resolver.resolve(&key) {
            Ok(ips) => {
                if ips.is_empty() {
                    warnings.push(format!("domain '{}' resolved to no IP addresses", key));
                } else {
                    for ip in ips {
                        entry.insert(ip, now_epoch);
                    }
                }
            }
            Err(err) => {
                warnings.push(format!("DNS lookup failed for '{}': {}", key, err));
            }
        }

        // Retain any IP seen within the 15-minute grace window.
        entry.retain(|_, last_seen| now_epoch.saturating_sub(*last_seen) <= DNS_GRACE_TTL_SECS);
        let mut out: Vec<IpAddr> = entry.keys().copied().collect();
        out.sort();
        out
    }

    /// Prune expired entries for domains no longer referenced by any rule.
    pub fn prune_stale(&mut self, now_epoch: u64) {
        self.entries.retain(|_, map| {
            map.retain(|_, last_seen| now_epoch.saturating_sub(*last_seen) <= DNS_GRACE_TTL_SECS);
            !map.is_empty()
        });
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PbrError {
    BinaryNotFound(String),
    CommandFailed(String),
    Io(String),
}

impl fmt::Display for PbrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PbrError::BinaryNotFound(bin) => write!(f, "required binary '{}' not found", bin),
            PbrError::CommandFailed(msg) => write!(f, "nftables apply failed: {}", msg),
            PbrError::Io(msg) => write!(f, "io error: {}", msg),
        }
    }
}

impl std::error::Error for PbrError {}

/// Abstract nftables policy-based routing backend (`RealPbrBackend` in production, `MockPbrBackend` in tests).
pub trait PbrBackend: Send + Sync {
    fn apply_nft_script(&self, script: &str) -> Result<(), PbrError>;
}

/// Auto-detect `nft` binary in PATH and standard Linux locations.
pub fn detect_nft_binary() -> Option<PathBuf> {
    detect_unix_binary(
        "nft",
        &["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"],
    )
}

/// Real nftables backend piping atomic scripts via stdin to `nft -f -` (zero shell).
#[derive(Debug, Clone)]
pub struct RealPbrBackend {
    nft_bin: Option<PathBuf>,
}

impl RealPbrBackend {
    pub fn new(nft_bin: Option<PathBuf>) -> Self {
        Self { nft_bin }
    }
}

impl PbrBackend for RealPbrBackend {
    fn apply_nft_script(&self, script: &str) -> Result<(), PbrError> {
        let bin = self
            .nft_bin
            .as_deref()
            .ok_or_else(|| PbrError::BinaryNotFound("nft".into()))?;

        let mut child = Command::new(bin)
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| PbrError::Io(format!("failed to spawn '{}': {}", bin.display(), e)))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(script.as_bytes())
                .map_err(|e| PbrError::Io(format!("failed to write nft script to stdin: {}", e)))?;
        }

        let output = child
            .wait_with_output()
            .map_err(|e| PbrError::Io(format!("failed to wait on nft: {}", e)))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(PbrError::CommandFailed(if stderr.is_empty() {
                format!("nft -f - exited with {}", output.status)
            } else {
                stderr
            }));
        }
        Ok(())
    }
}

/// Deterministic mock nftables backend for unit and integration tests.
#[derive(Debug, Default)]
pub struct MockPbrBackend {
    scripts: Mutex<Vec<String>>,
    fail_with: Mutex<Option<String>>,
}

impl MockPbrBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn last_script(&self) -> Option<String> {
        self.scripts.lock().unwrap().last().cloned()
    }

    pub fn all_scripts(&self) -> Vec<String> {
        self.scripts.lock().unwrap().clone()
    }

    pub fn applied_count(&self) -> usize {
        self.scripts.lock().unwrap().len()
    }

    pub fn set_failure(&self, err: Option<String>) {
        *self.fail_with.lock().unwrap() = err;
    }
}

impl PbrBackend for MockPbrBackend {
    fn apply_nft_script(&self, script: &str) -> Result<(), PbrError> {
        if let Some(err) = self.fail_with.lock().unwrap().clone() {
            return Err(PbrError::CommandFailed(err));
        }
        self.scripts.lock().unwrap().push(script.to_string());
        Ok(())
    }
}

/// Compiled PBR nftables output and resolution metrics.
#[derive(Debug, Clone)]
pub struct CompiledPbr {
    pub script: String,
    pub applied_rules: usize,
    pub resolved_v4_count: usize,
    pub resolved_v6_count: usize,
    pub warnings: Vec<String>,
}

/// Grouping key combining rules that share the same target upstream and source selector.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RuleGroupKey {
    upstream_slug: String,
    is_global: bool,
    source_v4: Vec<Ipv4Net>,
    source_v6: Vec<Ipv6Net>,
}

#[derive(Debug, Default)]
struct RuleGroupDestinations {
    dest_v4: Vec<Ipv4Net>,
    dest_v6: Vec<Ipv6Net>,
}

/// Resolve rule domains (using 15-minute grace cache), merge static CIDRs, and compile
/// an atomic `nft -f -` script for `table inet walkabout_vpn_pbr`.
#[allow(clippy::too_many_arguments)]
pub fn compile_pbr_script(
    wg_interface: &str,
    lan_pbr: &LanPbrConfig,
    upstreams: &[UpstreamConfig],
    upstream_statuses: &HashMap<String, UpstreamRuntimeStatus>,
    rules: &[RoutingRule],
    dns_resolver: &dyn DnsResolver,
    grace_cache: &mut DnsGraceCache,
    now_epoch: u64,
) -> Result<CompiledPbr, String> {
    validate_interface_name(wg_interface).map_err(|e| e.to_string())?;
    let lan_iface: Option<&str> = if lan_pbr.enabled {
        let trimmed = lan_pbr.interface.trim();
        if trimmed.is_empty() {
            return Err("lan_pbr.interface must be set when lan_pbr.enabled = true".to_string());
        }
        validate_interface_name(trimmed).map_err(|e| e.to_string())?;
        Some(trimmed)
    } else {
        None
    };

    let upstream_map: HashMap<&str, &UpstreamConfig> =
        upstreams.iter().map(|u| (u.slug.as_str(), u)).collect();

    let mut warnings: Vec<String> = Vec::new();
    let mut groups: BTreeMap<RuleGroupKey, RuleGroupDestinations> = BTreeMap::new();
    let mut applied_rules = 0usize;

    // 1. Resolve unique domains once per compile pass so duplicate domains across rules don't repeat lookups.
    let mut unique_domains: BTreeSet<String> = BTreeSet::new();
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        if !upstream_map.contains_key(rule.upstream_slug.as_str()) {
            continue;
        }
        for d in &rule.domains {
            unique_domains.insert(d.to_ascii_lowercase());
        }
    }

    let mut resolved_domain_ips: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for domain in unique_domains {
        let ips = grace_cache.resolve_with_grace(&domain, dns_resolver, now_epoch, &mut warnings);
        resolved_domain_ips.insert(domain, ips);
    }
    grace_cache.prune_stale(now_epoch);

    // 2. Partition enabled rules into deterministic rule groups and collect destination CIDRs.
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        let Some(upstream) = upstream_map.get(rule.upstream_slug.as_str()) else {
            warnings.push(format!(
                "rule '{}' references unknown upstream '{}'",
                rule.id, rule.upstream_slug
            ));
            continue;
        };

        let is_global = rule.scope.eq_ignore_ascii_case("global");
        let (source_v4, source_v6) = if is_global {
            (Vec::new(), Vec::new())
        } else {
            let parsed_sources =
                validate_ip_or_cidr_list("source_ips", &rule.source_ips, 1024)
                    .map_err(|e| e.to_string())?;
            let mut s4 = Vec::new();
            let mut s6 = Vec::new();
            for net in parsed_sources {
                match net {
                    IpNet::V4(v4) => s4.push(v4),
                    IpNet::V6(v6) => s6.push(v6),
                }
            }
            let s4 = Ipv4Net::aggregate(&s4);
            let s6 = Ipv6Net::aggregate(&s6);
            if s4.is_empty() && s6.is_empty() {
                // Non-global rule with no active peer source IPs must never fall back to global.
                warnings.push(format!(
                    "rule '{}' has scope '{}' with no active source_ips; skipped",
                    rule.id, rule.scope
                ));
                continue;
            }
            (s4, s6)
        };

        let mut dest_v4: Vec<Ipv4Net> = Vec::new();
        let mut dest_v6: Vec<Ipv6Net> = Vec::new();

        for raw_cidr in &rule.cidrs {
            let net = if let Ok(n) = raw_cidr.parse::<IpNet>() {
                n.trunc()
            } else if let Ok(ip) = raw_cidr.parse::<IpAddr>() {
                IpNet::from(ip)
            } else {
                warnings.push(format!(
                    "rule '{}' skipped invalid CIDR '{}'",
                    rule.id, raw_cidr
                ));
                continue;
            };
            match net {
                IpNet::V4(v4) => dest_v4.push(v4),
                IpNet::V6(v6) => dest_v6.push(v6),
            }
        }

        for domain in &rule.domains {
            let key = domain.to_ascii_lowercase();
            if let Some(ips) = resolved_domain_ips.get(&key) {
                for ip in ips {
                    match ip {
                        IpAddr::V4(v4) => dest_v4.push(Ipv4Net::from(*v4)),
                        IpAddr::V6(v6) => dest_v6.push(Ipv6Net::from(*v6)),
                    }
                }
            }
        }

        applied_rules += 1;

        // Only emit nftables sets/rules if the target upstream is enabled.
        if !upstream.enabled {
            continue;
        }

        let group_key = RuleGroupKey {
            upstream_slug: upstream.slug.clone(),
            is_global,
            source_v4,
            source_v6,
        };
        let entry = groups.entry(group_key).or_default();
        entry.dest_v4.extend(dest_v4);
        entry.dest_v6.extend(dest_v6);
    }

    // 3. Emit atomic nftables script (`table inet walkabout_vpn_pbr`).
    let mut script = String::new();
    script.push_str(&format!("table inet {}\n", NFT_TABLE_NAME));
    script.push_str(&format!("delete table inet {}\n", NFT_TABLE_NAME));
    script.push_str(&format!("table inet {} {{\n", NFT_TABLE_NAME));

    let mut prerouting_rules: Vec<String> = Vec::new();
    let mut forward_rules: Vec<String> = Vec::new();
    let mut all_v4_dests: BTreeSet<Ipv4Net> = BTreeSet::new();
    let mut all_v6_dests: BTreeSet<Ipv6Net> = BTreeSet::new();

    for (idx, (group, dests)) in groups.into_iter().enumerate() {
        let Some(upstream) = upstream_map.get(group.upstream_slug.as_str()) else {
            continue;
        };
        let is_running = upstream_statuses
            .get(&upstream.slug)
            .is_some_and(|s| s.running);

        // Determine action: mark if running, kill-switch drop if enabled & down & kill_switch, else skip.
        let action = if upstream.enabled && is_running {
            Some(RuleAction::Mark(upstream.fwmark))
        } else if upstream.enabled && !is_running && upstream.kill_switch {
            Some(RuleAction::KillSwitchDrop)
        } else {
            None
        };

        let agg_v4 = Ipv4Net::aggregate(&dests.dest_v4);
        let agg_v6 = Ipv6Net::aggregate(&dests.dest_v6);

        for net in &agg_v4 {
            all_v4_dests.insert(*net);
        }
        for net in &agg_v6 {
            all_v6_dests.insert(*net);
        }

        let Some(action) = action else {
            continue;
        };

        if !agg_v4.is_empty() && (group.is_global || !group.source_v4.is_empty()) {
            let set_name = format!("pbr_v4_{}", idx);
            let elements = agg_v4
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            script.push_str(&format!(
                "    set {} {{\n        type ipv4_addr\n        flags interval\n        auto-merge\n        elements = {{ {} }}\n    }}\n",
                set_name, elements
            ));

            let saddr_clause = if group.is_global {
                String::new()
            } else {
                let s_elems = group
                    .source_v4
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("ip saddr {{ {} }} ", s_elems)
            };

            match action {
                RuleAction::Mark(fwmark) => {
                    prerouting_rules.push(format!(
                        "        iifname \"{}\" {}ip daddr @{} meta mark set 0x{:x}",
                        wg_interface, saddr_clause, set_name, fwmark
                    ));
                    if group.is_global
                        && let Some(lan) = lan_iface
                    {
                        prerouting_rules.push(format!(
                            "        iifname \"{}\" ip daddr @{} meta mark set 0x{:x}",
                            lan, set_name, fwmark
                        ));
                    }
                }
                RuleAction::KillSwitchDrop => {
                    let drop_line = format!(
                        "        iifname \"{}\" {}ip daddr @{} drop",
                        wg_interface, saddr_clause, set_name
                    );
                    prerouting_rules.push(drop_line.clone());
                    forward_rules.push(drop_line);
                    if group.is_global
                        && let Some(lan) = lan_iface
                    {
                        let lan_drop = format!(
                            "        iifname \"{}\" ip daddr @{} drop",
                            lan, set_name
                        );
                        prerouting_rules.push(lan_drop.clone());
                        forward_rules.push(lan_drop);
                    }
                }
            }
        }

        if !agg_v6.is_empty() && (group.is_global || !group.source_v6.is_empty()) {
            let set_name = format!("pbr_v6_{}", idx);
            let elements = agg_v6
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            script.push_str(&format!(
                "    set {} {{\n        type ipv6_addr\n        flags interval\n        auto-merge\n        elements = {{ {} }}\n    }}\n",
                set_name, elements
            ));

            let saddr_clause = if group.is_global {
                String::new()
            } else {
                let s_elems = group
                    .source_v6
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("ip6 saddr {{ {} }} ", s_elems)
            };

            match action {
                RuleAction::Mark(fwmark) => {
                    prerouting_rules.push(format!(
                        "        iifname \"{}\" {}ip6 daddr @{} meta mark set 0x{:x}",
                        wg_interface, saddr_clause, set_name, fwmark
                    ));
                    if group.is_global
                        && let Some(lan) = lan_iface
                    {
                        prerouting_rules.push(format!(
                            "        iifname \"{}\" ip6 daddr @{} meta mark set 0x{:x}",
                            lan, set_name, fwmark
                        ));
                    }
                }
                RuleAction::KillSwitchDrop => {
                    let drop_line = format!(
                        "        iifname \"{}\" {}ip6 daddr @{} drop",
                        wg_interface, saddr_clause, set_name
                    );
                    prerouting_rules.push(drop_line.clone());
                    forward_rules.push(drop_line);
                    if group.is_global
                        && let Some(lan) = lan_iface
                    {
                        let lan_drop = format!(
                            "        iifname \"{}\" ip6 daddr @{} drop",
                            lan, set_name
                        );
                        prerouting_rules.push(lan_drop.clone());
                        forward_rules.push(lan_drop);
                    }
                }
            }
        }
    }

    // Prerouting chain (mangle priority -150 so policy routing sees fwmark).
    script.push_str("    chain prerouting {\n");
    script.push_str("        type filter hook prerouting priority mangle; policy accept;\n");
    for line in &prerouting_rules {
        script.push_str(line);
        script.push('\n');
    }
    script.push_str("    }\n");

    // Forward chain (defense-in-depth kill-switch drops).
    script.push_str("    chain forward {\n");
    script.push_str("        type filter hook forward priority filter; policy accept;\n");
    for line in &forward_rules {
        script.push_str(line);
        script.push('\n');
    }
    script.push_str("    }\n");

    // Postrouting NAT masquerade for all enabled and running upstreams (sorted deterministically).
    let mut active_ifaces: Vec<&str> = upstreams
        .iter()
        .filter(|u| {
            u.enabled
                && upstream_statuses
                    .get(&u.slug)
                    .is_some_and(|s| s.running)
        })
        .map(|u| u.interface.as_str())
        .collect();
    active_ifaces.sort_unstable();
    active_ifaces.dedup();

    script.push_str("    chain postrouting {\n");
    script.push_str("        type nat hook postrouting priority srcnat; policy accept;\n");
    for iface in active_ifaces {
        script.push_str(&format!("        oifname \"{}\" masquerade\n", iface));
    }
    if let Some(lan) = lan_iface {
        // Hairpin masquerade so non-VPN LAN traffic routed via this gateway returns symmetrically.
        script.push_str(&format!(
            "        iifname \"{}\" oifname \"{}\" masquerade\n",
            lan, lan
        ));
    }
    script.push_str("    }\n");

    if let Some(lan) = lan_iface
        && lan_pbr.redirect_dns_port > 0
    {
        // Redirect hardcoded external DNS (e.g. Chromecast 8.8.8.8:53) to local DNS so TVs
        // get ad-blocking and resolve identical CDN IPs to the PBR destination sets.
        script.push_str("    chain dns_prerouting {\n");
        script.push_str("        type nat hook prerouting priority dstnat; policy accept;\n");
        script.push_str(&format!(
            "        iifname \"{}\" fib daddr type != local udp dport 53 redirect to :{}\n",
            lan, lan_pbr.redirect_dns_port
        ));
        script.push_str(&format!(
            "        iifname \"{}\" fib daddr type != local tcp dport 53 redirect to :{}\n",
            lan, lan_pbr.redirect_dns_port
        ));
        script.push_str("    }\n");
    }

    // Per-upstream local DNS alias (`10.254.0.<table_id>:53` -> tunnel `dns_servers[0]:53`).
    // Lets local split-horizon DNS forwarders (e.g. `server=/example.com/10.254.0.202`) query
    // each upstream tunnel's internal DNS even when multiple tunnels share the same DNS IP
    // (such as `10.2.0.1`), preventing CDN geo-mismatch between DNS resolution and tunnel egress.
    let mut dns_aliases: Vec<(u32, u32, std::net::Ipv4Addr, std::net::Ipv4Addr)> = upstreams
        .iter()
        .filter(|u| {
            u.enabled
                && upstream_statuses
                    .get(&u.slug)
                    .is_some_and(|s| s.running)
        })
        .filter_map(|u| {
            let alias = upstream_dns_alias_v4(u.table_id)?;
            let target_v4 = u
                .dns_servers
                .iter()
                .find_map(|s| s.trim().parse::<std::net::Ipv4Addr>().ok())?;
            Some((u.table_id, u.fwmark, alias, target_v4))
        })
        .collect();
    dns_aliases.sort_by_key(|(tid, _, _, _)| *tid);
    dns_aliases.dedup_by_key(|(tid, _, _, _)| *tid);

    if !dns_aliases.is_empty() {
        script.push_str("    chain dns_output_mark {\n");
        script.push_str("        type route hook output priority mangle; policy accept;\n");
        for &(_, fwmark, alias, _) in &dns_aliases {
            script.push_str(&format!(
                "        ip daddr {} udp dport 53 meta mark set 0x{:x}\n",
                alias, fwmark
            ));
            script.push_str(&format!(
                "        ip daddr {} tcp dport 53 meta mark set 0x{:x}\n",
                alias, fwmark
            ));
        }
        script.push_str("    }\n");

        script.push_str("    chain dns_output_nat {\n");
        script.push_str("        type nat hook output priority dstnat; policy accept;\n");
        for &(_, _, alias, target_v4) in &dns_aliases {
            script.push_str(&format!(
                "        ip daddr {} udp dport 53 dnat ip to {}:53\n",
                alias, target_v4
            ));
            script.push_str(&format!(
                "        ip daddr {} tcp dport 53 dnat ip to {}:53\n",
                alias, target_v4
            ));
        }
        script.push_str("    }\n");
    }
    script.push_str("}\n");

    Ok(CompiledPbr {
        script,
        applied_rules,
        resolved_v4_count: all_v4_dests.len(),
        resolved_v6_count: all_v6_dests.len(),
        warnings,
    })
}

/// Deterministic local IPv4 DNS alias for an upstream table (`10.254.0.<table_id>`).
pub fn upstream_dns_alias_v4(table_id: u32) -> Option<std::net::Ipv4Addr> {
    if (crate::upstream::UPSTREAM_TABLE_MIN..=crate::upstream::UPSTREAM_TABLE_MAX)
        .contains(&table_id)
    {
        Some(std::net::Ipv4Addr::new(10, 254, 0, table_id as u8))
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy)]
enum RuleAction {
    Mark(u32),
    KillSwitchDrop,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::{default_interface_for_table, fwmark_for_table};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn key(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    fn mk_upstream(slug: &str, tid: u32, enabled: bool, kill_switch: bool) -> UpstreamConfig {
        UpstreamConfig {
            slug: slug.into(),
            interface: default_interface_for_table(tid),
            table_id: tid,
            fwmark: fwmark_for_table(tid),
            private_key: key(1),
            address_cidr: "10.200.0.2/32".into(),
            peer_public_key: key(2),
            preshared_key: None,
            endpoint: "198.51.100.10:1337".into(),
            dns_servers: vec![],
            mtu: 1420,
            persistent_keepalive: Some(25),
            kill_switch,
            enabled,
        }
    }

    #[test]
    fn dns_grace_cache_survives_cdn_rotation_and_expires_after_15_mins() {
        let resolver = MockDnsResolver::new();
        let ip1 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let ip2 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20));
        let ip6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));

        let mut cache = DnsGraceCache::new();
        let mut warnings = Vec::new();

        // t = 1000: resolves ip1 + ip6
        resolver.set_records("netflix.com", vec![ip1, ip6]);
        let r1 = cache.resolve_with_grace("netflix.com", &resolver, 1000, &mut warnings);
        assert!(warnings.is_empty());
        assert_eq!(r1, vec![ip1, ip6]);

        // t = 1300 (5m later): CDN rotates to ip2 -> grace cache keeps ip1 + ip2 + ip6
        resolver.set_records("netflix.com", vec![ip2]);
        let r2 = cache.resolve_with_grace("netflix.com", &resolver, 1300, &mut warnings);
        assert!(warnings.is_empty());
        assert_eq!(r2, vec![ip1, ip2, ip6]);

        // t = 1600 (10m after t=1000): DNS lookup errors -> warning emitted, all IPs still retained
        resolver.set_error("netflix.com", "temporary failure");
        let r3 = cache.resolve_with_grace("netflix.com", &resolver, 1600, &mut warnings);
        assert_eq!(warnings.len(), 1);
        assert_eq!(r3, vec![ip1, ip2, ip6]);

        // t = 1901 (>15m after t=1000, <15m after t=1300): ip1 & ip6 expire, ip2 survives
        resolver.set_records("netflix.com", vec![ip2]);
        let r4 = cache.resolve_with_grace("netflix.com", &resolver, 1901, &mut warnings);
        assert_eq!(r4, vec![ip2]);
    }

    #[test]
    fn compile_pbr_emits_mark_rules_per_source_and_masquerade() {
        let up = mk_upstream("pia-uk", 201, true, true);
        let mut statuses = HashMap::new();
        statuses.insert(
            "pia-uk".into(),
            UpstreamRuntimeStatus {
                running: true,
                online: true,
                latest_handshake: 1000,
                rx_bytes: 0,
                tx_bytes: 0,
            },
        );

        let resolver = MockDnsResolver::new();
        resolver.set_records(
            "bbc.co.uk",
            vec![
                IpAddr::V4(Ipv4Addr::new(151, 101, 0, 81)),
                IpAddr::V6(Ipv6Addr::new(0x2a04, 0x4e42, 0, 0, 0, 0, 0, 0x81)),
            ],
        );

        let rules = vec![
            RoutingRule {
                id: "1".into(),
                upstream_slug: "pia-uk".into(),
                scope: "global".into(),
                source_ips: vec![],
                domains: vec!["bbc.co.uk".into()],
                cidrs: vec!["198.51.100.0/24".into()],
                enabled: true,
            },
            RoutingRule {
                id: "2".into(),
                upstream_slug: "pia-uk".into(),
                scope: "user".into(),
                source_ips: vec!["10.99.0.5/32".into()],
                domains: vec![],
                cidrs: vec!["203.0.113.0/24".into()],
                enabled: true,
            },
        ];

        let mut cache = DnsGraceCache::new();
        let compiled = compile_pbr_script(
            "wg0",
            &LanPbrConfig::default(),
            &[up],
            &statuses,
            &rules,
            &resolver,
            &mut cache,
            1000,
        )
        .unwrap();

        assert_eq!(compiled.applied_rules, 2);
        assert_eq!(compiled.resolved_v4_count, 3);
        assert_eq!(compiled.resolved_v6_count, 1);
        assert!(compiled.warnings.is_empty());

        let s = &compiled.script;
        assert!(s.contains("table inet walkabout_vpn_pbr\ndelete table inet walkabout_vpn_pbr"));
        assert!(s.contains("iifname \"wg0\" ip daddr @pbr_v4_"));
        assert!(s.contains("meta mark set 0x201"));
        assert!(s.contains("iifname \"wg0\" ip6 daddr @pbr_v6_"));
        assert!(s.contains("ip saddr { 10.99.0.5/32 }"));
        assert!(s.contains("oifname \"wgu201\" masquerade"));
        assert!(!s.contains(" drop\n"));
    }

    #[test]
    fn compile_pbr_kill_switch_drops_when_enabled_upstream_is_down() {
        let up = mk_upstream("pia-uk", 201, true, true);
        let statuses = HashMap::new(); // not running!

        let resolver = MockDnsResolver::new();
        resolver.set_records("ipleak.net", vec![IpAddr::V4(Ipv4Addr::new(95, 85, 16, 212))]);

        let rules = vec![RoutingRule {
            id: "ks-1".into(),
            upstream_slug: "pia-uk".into(),
            scope: "global".into(),
            source_ips: vec![],
            domains: vec!["ipleak.net".into()],
            cidrs: vec![],
            enabled: true,
        }];

        let mut cache = DnsGraceCache::new();
        let compiled = compile_pbr_script(
            "wg0",
            &LanPbrConfig::default(),
            &[up],
            &statuses,
            &rules,
            &resolver,
            &mut cache,
            1000,
        )
        .unwrap();

        let s = &compiled.script;
        assert!(s.contains("iifname \"wg0\" ip daddr @pbr_v4_0 drop"));
        assert!(!s.contains("meta mark set 0x201"));
        assert!(!s.contains("masquerade"));
    }

    #[test]
    fn non_global_rule_with_empty_source_ips_never_becomes_global() {
        let up = mk_upstream("pia-uk", 201, true, true);
        let mut statuses = HashMap::new();
        statuses.insert(
            "pia-uk".into(),
            UpstreamRuntimeStatus {
                running: true,
                online: true,
                latest_handshake: 1000,
                rx_bytes: 0,
                tx_bytes: 0,
            },
        );
        let resolver = MockDnsResolver::new();
        let rules = vec![RoutingRule {
            id: "user-empty".into(),
            upstream_slug: "pia-uk".into(),
            scope: "user".into(),
            source_ips: vec![],
            domains: vec![],
            cidrs: vec!["203.0.113.0/24".into()],
            enabled: true,
        }];

        let mut cache = DnsGraceCache::new();
        let compiled = compile_pbr_script(
            "wg0",
            &LanPbrConfig::default(),
            &[up],
            &statuses,
            &rules,
            &resolver,
            &mut cache,
            1000,
        )
        .unwrap();

        assert_eq!(compiled.applied_rules, 0);
        assert_eq!(compiled.warnings.len(), 1);
        assert!(!compiled.script.contains("meta mark set"));
    }

    #[test]
    fn rule_deserializes_integer_or_string_id_and_null_arrays() {
        let raw = r#"{
            "id": 42,
            "upstream_slug": "pia-uk",
            "scope": "global",
            "source_ips": null,
            "domains": ["Netflix.COM"],
            "cidrs": null,
            "enabled": true
        }"#;
        let parsed: RoutingRule = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.id, "42");
        assert!(parsed.source_ips.is_empty());
        assert!(parsed.cidrs.is_empty());
        let norm = parsed.validate_and_normalize().unwrap();
        assert_eq!(norm.domains, vec!["netflix.com"]);
    }

    #[test]
    fn compile_pbr_emits_opt_in_lan_rules_hairpin_and_dns_redirect() {
        let up = mk_upstream("proton-uk", 202, true, true);
        let mut statuses = HashMap::new();
        statuses.insert(
            "proton-uk".into(),
            UpstreamRuntimeStatus {
                running: true,
                online: true,
                latest_handshake: 1000,
                rx_bytes: 0,
                tx_bytes: 0,
            },
        );
        let resolver = MockDnsResolver::new();
        resolver.set_records("bbc.co.uk", vec![IpAddr::V4(Ipv4Addr::new(151, 101, 0, 81))]);

        let rules = vec![
            RoutingRule {
                id: "global-uk".into(),
                upstream_slug: "proton-uk".into(),
                scope: "global".into(),
                source_ips: vec![],
                domains: vec!["bbc.co.uk".into()],
                cidrs: vec![],
                enabled: true,
            },
            RoutingRule {
                id: "personal-only".into(),
                upstream_slug: "proton-uk".into(),
                scope: "user".into(),
                source_ips: vec!["10.66.66.5/32".into()],
                domains: vec![],
                cidrs: vec!["203.0.113.0/24".into()],
                enabled: true,
            },
        ];

        let lan = LanPbrConfig {
            enabled: true,
            interface: "enp1s0".into(),
            redirect_dns_port: 53,
        };
        let mut cache = DnsGraceCache::new();
        let compiled = compile_pbr_script(
            "wg0",
            &lan,
            &[up],
            &statuses,
            &rules,
            &resolver,
            &mut cache,
            1000,
        )
        .unwrap();

        let s = &compiled.script;
        // BTreeMap sorts `is_global: false` (idx 0, personal) before `is_global: true` (idx 1, global).
        assert!(s.contains("iifname \"wg0\" ip saddr { 10.66.66.5/32 } ip daddr @pbr_v4_0 meta mark set 0x202"));
        assert!(s.contains("iifname \"wg0\" ip daddr @pbr_v4_1 meta mark set 0x202"));
        assert!(s.contains("iifname \"enp1s0\" ip daddr @pbr_v4_1 meta mark set 0x202"));
        // Personal WG-only rule must NOT leak onto LAN ingress.
        assert!(!s.contains("iifname \"enp1s0\" ip daddr @pbr_v4_0"));
        assert!(s.contains("iifname \"enp1s0\" oifname \"enp1s0\" masquerade"));
        assert!(s.contains("iifname \"enp1s0\" fib daddr type != local udp dport 53 redirect to :53"));
        assert!(s.contains("iifname \"enp1s0\" fib daddr type != local tcp dport 53 redirect to :53"));
    }

    #[test]
    fn compile_pbr_emits_upstream_dns_alias_chains_for_active_tunnel_dns() {
        let mut up_au = mk_upstream("up-au", 201, true, true);
        up_au.dns_servers = vec!["10.2.0.1".into(), "2a07:b944::2:1".into()];
        let mut up_uk = mk_upstream("up-uk", 202, true, true);
        up_uk.dns_servers = vec!["10.2.0.1".into()];
        let mut up_stopped = mk_upstream("up-stopped", 203, true, true);
        up_stopped.dns_servers = vec!["10.2.0.1".into()];
        let up_no_dns = mk_upstream("up-nodns", 204, true, true);

        let mut statuses = HashMap::new();
        for slug in ["up-au", "up-uk", "up-nodns"] {
            statuses.insert(
                slug.into(),
                UpstreamRuntimeStatus {
                    running: true,
                    online: true,
                    latest_handshake: 1000,
                    rx_bytes: 0,
                    tx_bytes: 0,
                },
            );
        }
        statuses.insert(
            "up-stopped".into(),
            UpstreamRuntimeStatus {
                running: false,
                online: false,
                latest_handshake: 0,
                rx_bytes: 0,
                tx_bytes: 0,
            },
        );

        let resolver = MockDnsResolver::new();
        let mut cache = DnsGraceCache::new();
        let compiled = compile_pbr_script(
            "wg0",
            &LanPbrConfig::default(),
            &[up_uk, up_au, up_stopped, up_no_dns],
            &statuses,
            &[],
            &resolver,
            &mut cache,
            1000,
        )
        .unwrap();

        let s = &compiled.script;
        assert!(s.contains("chain dns_output_mark"));
        assert!(s.contains("type route hook output priority mangle; policy accept;"));
        assert!(s.contains("ip daddr 10.254.0.201 udp dport 53 meta mark set 0x201"));
        assert!(s.contains("ip daddr 10.254.0.201 tcp dport 53 meta mark set 0x201"));
        assert!(s.contains("ip daddr 10.254.0.202 udp dport 53 meta mark set 0x202"));
        assert!(s.contains("ip daddr 10.254.0.202 tcp dport 53 meta mark set 0x202"));
        assert!(s.contains("chain dns_output_nat"));
        assert!(s.contains("ip daddr 10.254.0.201 udp dport 53 dnat ip to 10.2.0.1:53"));
        assert!(s.contains("ip daddr 10.254.0.202 tcp dport 53 dnat ip to 10.2.0.1:53"));
        assert!(!s.contains("10.254.0.203"));
        assert!(!s.contains("10.254.0.204"));
        assert_eq!(upstream_dns_alias_v4(201), Some(Ipv4Addr::new(10, 254, 0, 201)));
        assert_eq!(upstream_dns_alias_v4(199), None);
        assert_eq!(upstream_dns_alias_v4(251), None);
    }
}
