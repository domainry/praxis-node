use super::collector::{DependencyKind, DependencyRecord, SloOperation};
use super::{
    CAPACITY_KEYS, CONTRACT_VERSION, DEPENDENCY_FRESHNESS_MILLIS, DEPENDENCY_KEYS, MODULE,
    OBSERVATION_WINDOW_SECONDS, OWNER, PROTOCOL_VERSION, SLO_KEYS, timestamp,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Serialize)]
pub struct ProtocolDescriptor {
    protocol_version: &'static str,
    mode: &'static str,
    capabilities: [&'static str; 1],
}

impl ProtocolDescriptor {
    pub(super) const fn new() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            mode: "saas",
            capabilities: ["snapshot"],
        }
    }
}

#[derive(Clone, Serialize)]
pub(super) struct OwnerDescriptor {
    contract_version: &'static str,
    schema_hash: String,
    owner: &'static str,
    module: &'static str,
    service: &'static str,
    topology: &'static str,
    freshness_seconds: i64,
    capacity_keys: [&'static str; 5],
    queue_keys: [&'static str; 0],
    dependency_keys: [&'static str; 4],
    slo_keys: [&'static str; 5],
    control_keys: [&'static str; 0],
}

#[derive(Serialize)]
struct DescriptorSchema<'a> {
    contract_version: &'static str,
    owner: &'static str,
    module: &'static str,
    service: &'static str,
    topology: &'static str,
    freshness_seconds: i64,
    capacity_keys: &'a [&'static str; 5],
    queue_keys: &'a [&'static str; 0],
    dependency_keys: &'a [&'static str; 4],
    slo_keys: &'a [&'static str; 5],
    control_keys: &'a [&'static str; 0],
}

impl OwnerDescriptor {
    pub(super) fn for_node() -> Self {
        let mut descriptor = Self {
            contract_version: CONTRACT_VERSION,
            schema_hash: String::new(),
            owner: OWNER,
            module: MODULE,
            service: MODULE,
            topology: "saas",
            freshness_seconds: 30,
            capacity_keys: CAPACITY_KEYS,
            queue_keys: [],
            dependency_keys: DEPENDENCY_KEYS,
            slo_keys: SLO_KEYS,
            control_keys: [],
        };
        let schema = DescriptorSchema {
            contract_version: descriptor.contract_version,
            owner: descriptor.owner,
            module: descriptor.module,
            service: descriptor.service,
            topology: descriptor.topology,
            freshness_seconds: descriptor.freshness_seconds,
            capacity_keys: &descriptor.capacity_keys,
            queue_keys: &descriptor.queue_keys,
            dependency_keys: &descriptor.dependency_keys,
            slo_keys: &descriptor.slo_keys,
            control_keys: &descriptor.control_keys,
        };
        let payload = serde_json::to_vec(&schema).expect("Monitoring descriptor is serializable");
        descriptor.schema_hash = format!("{:x}", Sha256::digest(payload));
        descriptor
    }

    #[cfg(test)]
    pub(super) fn schema_hash(&self) -> &str {
        &self.schema_hash
    }
}

#[derive(Serialize)]
pub struct ObservationEnvelope {
    contract_version: &'static str,
    observed_at: String,
    runtime_id: &'static str,
    identity: Identity,
    owners: [OwnerObservation; 1],
    collection_errors: [CollectionError; 0],
}

impl ObservationEnvelope {
    pub(super) fn new(
        observed_at: i64,
        capacities: [CapacityObservation; 5],
        dependencies: [DependencyObservation; 4],
        slo_inputs: [SloInput; 5],
    ) -> Self {
        let status = owner_status(&capacities, &dependencies, &slo_inputs);
        let observed_at = timestamp(observed_at);
        Self {
            contract_version: CONTRACT_VERSION,
            observed_at: observed_at.clone(),
            runtime_id: "praxis_node_local",
            identity: Identity {
                service_name: "praxis_node",
                service_version: env!("CARGO_PKG_VERSION"),
            },
            owners: [OwnerObservation {
                descriptor: OwnerDescriptor::for_node(),
                observed_at,
                status,
                capacities,
                queues: [],
                dependencies,
                slo_inputs,
                controls: [],
            }],
            collection_errors: [],
        }
    }

    pub(super) fn primary_owner(&self) -> &OwnerObservation {
        &self.owners[0]
    }
}

#[derive(Serialize)]
struct Identity {
    service_name: &'static str,
    service_version: &'static str,
}

#[derive(Serialize)]
struct CollectionError {
    owner: &'static str,
    code: &'static str,
}

#[derive(Serialize)]
pub(super) struct OwnerObservation {
    descriptor: OwnerDescriptor,
    observed_at: String,
    status: OwnerStatus,
    capacities: [CapacityObservation; 5],
    queues: [QueueObservation; 0],
    dependencies: [DependencyObservation; 4],
    slo_inputs: [SloInput; 5],
    controls: [ControlDescriptor; 0],
}

impl OwnerObservation {
    pub(super) fn status(&self) -> OwnerStatus {
        self.status
    }

    pub(super) fn capacities(&self) -> &[CapacityObservation; 5] {
        &self.capacities
    }

    pub(super) fn dependencies(&self) -> &[DependencyObservation; 4] {
        &self.dependencies
    }

    pub(super) fn slo_inputs(&self) -> &[SloInput; 5] {
        &self.slo_inputs
    }
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum OwnerStatus {
    Healthy,
    Degraded,
    Unavailable,
}

impl OwnerStatus {
    pub(super) const fn as_metric_value(self) -> f64 {
        match self {
            Self::Healthy => 0.0,
            Self::Degraded => 1.0,
            Self::Unavailable => 2.0,
        }
    }
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Availability {
    Available,
    Unknown,
    Stale,
    NotConfigured,
}

impl Availability {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Unknown => "unknown",
            Self::Stale => "stale",
            Self::NotConfigured => "not_configured",
        }
    }
}

#[derive(Serialize)]
pub(super) struct SignalMeta {
    availability: Availability,
    known: bool,
    stale: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    observed_at: Option<String>,
    source: &'static str,
    unit: &'static str,
    #[serde(skip_serializing_if = "is_zero")]
    window_seconds: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'static str>,
}

impl SignalMeta {
    fn available(observed_at: i64, source: &'static str, unit: &'static str, window: i64) -> Self {
        Self {
            availability: Availability::Available,
            known: true,
            stale: false,
            observed_at: Some(timestamp(observed_at)),
            source,
            unit,
            window_seconds: window,
            error_code: None,
        }
    }

    fn stale(observed_at: i64, source: &'static str, unit: &'static str) -> Self {
        Self {
            availability: Availability::Stale,
            known: true,
            stale: true,
            observed_at: Some(timestamp(observed_at)),
            source,
            unit,
            window_seconds: 0,
            error_code: None,
        }
    }

    const fn unknown(source: &'static str, unit: &'static str, error_code: &'static str) -> Self {
        Self {
            availability: Availability::Unknown,
            known: false,
            stale: false,
            observed_at: None,
            source,
            unit,
            window_seconds: 0,
            error_code: Some(error_code),
        }
    }

    const fn not_configured(source: &'static str, unit: &'static str) -> Self {
        Self {
            availability: Availability::NotConfigured,
            known: false,
            stale: false,
            observed_at: None,
            source,
            unit,
            window_seconds: 0,
            error_code: None,
        }
    }

    pub(super) fn availability(&self) -> Availability {
        self.availability
    }

    pub(super) fn unit(&self) -> &'static str {
        self.unit
    }
}

#[derive(Serialize)]
pub(super) struct CapacityObservation {
    key: &'static str,
    owner: &'static str,
    resource_kind: &'static str,
    meta: SignalMeta,
    #[serde(skip_serializing_if = "Option::is_none")]
    current: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    configured_limit: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    effective_limit: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reserved: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    headroom: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    utilization_ratio: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    arrival_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    completion_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    net_growth_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backlog: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    oldest_age_seconds: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wait_count_total: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wait_duration_seconds_total: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    drain_eta_seconds: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exhaustion_eta_seconds: Option<f64>,
    state: CapacityState,
    threshold_profile: &'static str,
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum CapacityState {
    Normal,
    Warning,
    Critical,
    Exhausted,
    Unknown,
}

impl CapacityState {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Warning => "warning",
            Self::Critical => "critical",
            Self::Exhausted => "exhausted",
            Self::Unknown => "unknown",
        }
    }
}

impl CapacityObservation {
    pub(super) fn with_limit(
        key: &'static str,
        resource_kind: &'static str,
        unit: &'static str,
        current: f64,
        configured_limit: f64,
        observed_at: i64,
        threshold_profile: &'static str,
    ) -> Self {
        if configured_limit <= 0.0 {
            return Self {
                key,
                owner: OWNER,
                resource_kind,
                meta: SignalMeta::unknown("node_local", unit, "capacity_not_observed"),
                current: None,
                configured_limit: None,
                effective_limit: None,
                reserved: None,
                headroom: None,
                utilization_ratio: None,
                arrival_rate: None,
                completion_rate: None,
                net_growth_rate: None,
                backlog: None,
                oldest_age_seconds: None,
                wait_count_total: None,
                wait_duration_seconds_total: None,
                drain_eta_seconds: None,
                exhaustion_eta_seconds: None,
                state: CapacityState::Unknown,
                threshold_profile,
            };
        }
        let effective_limit = configured_limit;
        let headroom = (effective_limit - current).max(0.0);
        let utilization_ratio = if effective_limit > 0.0 {
            Some(current / effective_limit)
        } else {
            None
        };
        let state = match utilization_ratio {
            _ if current >= effective_limit => CapacityState::Exhausted,
            Some(ratio) if ratio >= 0.9 => CapacityState::Critical,
            Some(ratio) if ratio >= 0.8 => CapacityState::Warning,
            _ => CapacityState::Normal,
        };
        Self {
            key,
            owner: OWNER,
            resource_kind,
            meta: SignalMeta::available(observed_at, "node_local", unit, 0),
            current: Some(current),
            configured_limit: Some(configured_limit),
            effective_limit: Some(effective_limit),
            reserved: None,
            headroom: Some(headroom),
            utilization_ratio,
            arrival_rate: None,
            completion_rate: None,
            net_growth_rate: None,
            backlog: None,
            oldest_age_seconds: None,
            wait_count_total: None,
            wait_duration_seconds_total: None,
            drain_eta_seconds: None,
            exhaustion_eta_seconds: None,
            state,
            threshold_profile,
        }
    }

    pub(super) fn without_limit(
        key: &'static str,
        resource_kind: &'static str,
        unit: &'static str,
        current: f64,
        observed_at: i64,
        threshold_profile: &'static str,
    ) -> Self {
        Self {
            key,
            owner: OWNER,
            resource_kind,
            meta: SignalMeta::available(observed_at, "node_local", unit, 0),
            current: Some(current),
            configured_limit: None,
            effective_limit: None,
            reserved: None,
            headroom: None,
            utilization_ratio: None,
            arrival_rate: None,
            completion_rate: None,
            net_growth_rate: None,
            backlog: None,
            oldest_age_seconds: None,
            wait_count_total: None,
            wait_duration_seconds_total: None,
            drain_eta_seconds: None,
            exhaustion_eta_seconds: None,
            state: CapacityState::Normal,
            threshold_profile,
        }
    }

    pub(super) fn with_observed_growth(mut self, net_growth_rate: Option<f64>) -> Self {
        if !self.meta.known {
            return self;
        }
        let Some(rate) = net_growth_rate.filter(|value| value.is_finite()) else {
            return self;
        };
        self.net_growth_rate = Some(rate);
        if let Some(headroom) = self.headroom
            && rate > 0.0
        {
            let eta = headroom / rate;
            if eta.is_finite() && eta >= 0.0 {
                self.exhaustion_eta_seconds = Some(eta);
            }
        }
        self
    }

    pub(super) fn key(&self) -> &'static str {
        self.key
    }

    pub(super) fn meta(&self) -> &SignalMeta {
        &self.meta
    }

    pub(super) fn current(&self) -> Option<f64> {
        self.current
    }

    pub(super) fn configured_limit(&self) -> Option<f64> {
        self.configured_limit
    }

    pub(super) fn effective_limit(&self) -> Option<f64> {
        self.effective_limit
    }

    pub(super) fn headroom(&self) -> Option<f64> {
        self.headroom
    }

    pub(super) fn utilization_ratio(&self) -> Option<f64> {
        self.utilization_ratio
    }

    pub(super) fn arrival_rate(&self) -> Option<f64> {
        self.arrival_rate
    }

    pub(super) fn completion_rate(&self) -> Option<f64> {
        self.completion_rate
    }

    pub(super) fn net_growth_rate(&self) -> Option<f64> {
        self.net_growth_rate
    }

    pub(super) fn drain_eta_seconds(&self) -> Option<f64> {
        self.drain_eta_seconds
    }

    pub(super) fn exhaustion_eta_seconds(&self) -> Option<f64> {
        self.exhaustion_eta_seconds
    }

    pub(super) fn state(&self) -> CapacityState {
        self.state
    }
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)]
pub(super) enum QueueState {
    Converging,
    Stable,
    Growing,
    NotConverging,
    Unknown,
}

#[derive(Serialize)]
pub(super) struct QueueObservation {
    key: &'static str,
    owner: &'static str,
    meta: SignalMeta,
    #[serde(skip_serializing_if = "Option::is_none")]
    depth: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    oldest_age_seconds: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    arrival_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    completion_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    drain_eta_seconds: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    worker_capacity: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dead_letter_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capacity_key: Option<&'static str>,
    state: QueueState,
}

#[cfg(test)]
impl QueueObservation {
    pub(super) const fn not_configured(
        key: &'static str,
        source: &'static str,
        unit: &'static str,
    ) -> Self {
        Self {
            key,
            owner: OWNER,
            meta: SignalMeta::not_configured(source, unit),
            depth: None,
            oldest_age_seconds: None,
            arrival_rate: None,
            completion_rate: None,
            drain_eta_seconds: None,
            worker_capacity: None,
            retry_count: None,
            dead_letter_count: None,
            capacity_key: None,
            state: QueueState::Unknown,
        }
    }

    pub(super) const fn unknown(
        key: &'static str,
        source: &'static str,
        unit: &'static str,
        error_code: &'static str,
    ) -> Self {
        Self {
            key,
            owner: OWNER,
            meta: SignalMeta::unknown(source, unit, error_code),
            depth: None,
            oldest_age_seconds: None,
            arrival_rate: None,
            completion_rate: None,
            drain_eta_seconds: None,
            worker_capacity: None,
            retry_count: None,
            dead_letter_count: None,
            capacity_key: None,
            state: QueueState::Unknown,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn observed(
        key: &'static str,
        source: &'static str,
        unit: &'static str,
        observed_at: i64,
        window_seconds: i64,
        depth: f64,
        oldest_age_seconds: Option<f64>,
        arrival_rate: Option<f64>,
        completion_rate: Option<f64>,
        worker_capacity: Option<f64>,
        retry_count: Option<u64>,
        dead_letter_count: Option<u64>,
        capacity_key: Option<&'static str>,
    ) -> Self {
        let state = match (arrival_rate, completion_rate) {
            _ if depth == 0.0 => QueueState::Stable,
            (Some(arrivals), Some(completions)) if completions > arrivals => QueueState::Converging,
            (Some(arrivals), Some(completions)) if arrivals > completions => QueueState::Growing,
            (_, Some(0.0)) => QueueState::NotConverging,
            (Some(_), Some(_)) => QueueState::Stable,
            _ => QueueState::Unknown,
        };
        let drain_eta_seconds = match (arrival_rate, completion_rate) {
            (Some(arrivals), Some(completions)) if depth > 0.0 && completions > arrivals => {
                let eta = depth / (completions - arrivals);
                (eta.is_finite() && eta >= 0.0).then_some(eta)
            }
            _ => None,
        };
        Self {
            key,
            owner: OWNER,
            meta: SignalMeta::available(observed_at, source, unit, window_seconds),
            depth: Some(depth),
            oldest_age_seconds,
            arrival_rate,
            completion_rate,
            drain_eta_seconds,
            worker_capacity,
            retry_count,
            dead_letter_count,
            capacity_key,
            state,
        }
    }
}

#[derive(Serialize)]
pub(super) struct DependencyObservation {
    key: &'static str,
    owner: &'static str,
    kind: &'static str,
    required: bool,
    meta: SignalMeta,
    state: DependencyState,
    #[serde(skip_serializing_if = "Option::is_none")]
    latency_seconds: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_ratio: Option<f64>,
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum DependencyState {
    Available,
    Degraded,
    Unavailable,
    Unknown,
    NotConfigured,
}

impl DependencyState {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Degraded => "degraded",
            Self::Unavailable => "unavailable",
            Self::Unknown => "unknown",
            Self::NotConfigured => "not_configured",
        }
    }
}

impl DependencyObservation {
    pub(super) fn from_record(kind: DependencyKind, record: DependencyRecord, now: i64) -> Self {
        let base = |meta, state, latency_seconds, error_ratio| Self {
            key: kind.key(),
            owner: OWNER,
            kind: kind.kind(),
            required: kind.required() && record.is_configured(),
            meta,
            state,
            latency_seconds,
            error_ratio,
        };
        if !record.is_configured() {
            return base(
                SignalMeta::not_configured("node_local", "attempts"),
                DependencyState::NotConfigured,
                None,
                None,
            );
        }
        let Some(observed_at) = record.observed_at() else {
            return base(
                SignalMeta::unknown("node_local", "attempts", "dependency_not_observed"),
                DependencyState::Unknown,
                None,
                None,
            );
        };
        let error_ratio = if record.is_success() { 0.0 } else { 1.0 };
        if !matches!(kind, DependencyKind::Relay)
            && now.saturating_sub(observed_at) > DEPENDENCY_FRESHNESS_MILLIS
        {
            return base(
                SignalMeta::stale(observed_at, "node_local", "attempts"),
                DependencyState::Degraded,
                Some(record.latency_seconds()),
                Some(error_ratio),
            );
        }
        base(
            SignalMeta::available(observed_at, "node_local", "attempts", 0),
            if record.is_success() {
                DependencyState::Available
            } else {
                DependencyState::Unavailable
            },
            Some(record.latency_seconds()),
            Some(error_ratio),
        )
    }

    pub(super) fn key(&self) -> &'static str {
        self.key
    }

    pub(super) fn kind(&self) -> &'static str {
        self.kind
    }

    pub(super) fn is_required(&self) -> bool {
        self.required
    }

    pub(super) fn meta(&self) -> &SignalMeta {
        &self.meta
    }

    pub(super) fn state(&self) -> DependencyState {
        self.state
    }

    pub(super) fn latency_seconds(&self) -> Option<f64> {
        self.latency_seconds
    }

    pub(super) fn error_ratio(&self) -> Option<f64> {
        self.error_ratio
    }
}

#[derive(Serialize)]
pub(super) struct SloInput {
    key: &'static str,
    owner: &'static str,
    meta: SignalMeta,
    objective: f64,
    total: f64,
    good: f64,
    bad: f64,
}

impl SloInput {
    pub(super) fn new(operation: SloOperation, good: u64, bad: u64, observed_at: i64) -> Self {
        Self {
            key: operation.key(),
            owner: OWNER,
            meta: SignalMeta::available(
                observed_at,
                "node_operation_recorder",
                "attempts",
                OBSERVATION_WINDOW_SECONDS,
            ),
            objective: operation.objective(),
            total: (good + bad) as f64,
            good: good as f64,
            bad: bad as f64,
        }
    }

    pub(super) fn key(&self) -> &'static str {
        self.key
    }

    pub(super) fn meta(&self) -> &SignalMeta {
        &self.meta
    }

    pub(super) fn objective(&self) -> f64 {
        self.objective
    }

    pub(super) fn total(&self) -> f64 {
        self.total
    }

    pub(super) fn good(&self) -> f64 {
        self.good
    }

    pub(super) fn bad(&self) -> f64 {
        self.bad
    }
}

#[derive(Serialize)]
struct ControlDescriptor {
    key: &'static str,
}

fn owner_status(
    capacities: &[CapacityObservation; 5],
    dependencies: &[DependencyObservation; 4],
    slo_inputs: &[SloInput; 5],
) -> OwnerStatus {
    if dependencies
        .iter()
        .any(|dependency| dependency.required && dependency.state == DependencyState::Unavailable)
    {
        return OwnerStatus::Unavailable;
    }
    if dependencies.iter().any(|dependency| {
        matches!(
            dependency.state,
            DependencyState::Degraded | DependencyState::Unavailable | DependencyState::Unknown
        )
    }) || capacities
        .iter()
        .any(|capacity| capacity.state != CapacityState::Normal)
        || slo_inputs
            .iter()
            .any(|slo| slo.key == "node.security_template_validation" && slo.bad > 0.0)
    {
        return OwnerStatus::Degraded;
    }
    OwnerStatus::Healthy
}

const fn is_zero(value: &i64) -> bool {
    *value == 0
}
