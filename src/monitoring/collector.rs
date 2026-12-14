use super::contract::{
    CapacityObservation, DependencyObservation, ObservationEnvelope, ProtocolDescriptor, SloInput,
};
use super::{CAPACITY_KEYS, MAX_OPERATION_EVENTS, OBSERVATION_WINDOW_MILLIS, now_millis};
use crate::capabilities;
use crate::docker::RuntimeVolumeConfig;
use crate::state::NodeStateRepository;
use anyhow::Result;
use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

#[derive(Clone, Copy)]
pub enum DependencyKind {
    Control,
    Docker,
    HostFirewall,
    Relay,
}

impl DependencyKind {
    const ALL: [Self; 4] = [Self::Control, Self::Docker, Self::HostFirewall, Self::Relay];

    pub(super) const fn key(self) -> &'static str {
        match self {
            Self::Control => "node.control",
            Self::Docker => "node.docker",
            Self::HostFirewall => "node.host_firewall",
            Self::Relay => "node.relay",
        }
    }

    pub(super) const fn kind(self) -> &'static str {
        match self {
            Self::Control => "control_plane",
            Self::Docker => "container_runtime",
            Self::HostFirewall => "host_firewall",
            Self::Relay => "relay_tunnel",
        }
    }

    pub(super) const fn required(self) -> bool {
        !matches!(self, Self::Relay)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SloOperation {
    ArtifactUpload,
    EnsureRuntime,
    ImagePull,
    SecurityTemplateValidation,
    Snapshot,
}

impl SloOperation {
    const ALL: [Self; 5] = [
        Self::ArtifactUpload,
        Self::EnsureRuntime,
        Self::ImagePull,
        Self::SecurityTemplateValidation,
        Self::Snapshot,
    ];

    pub(super) const fn key(self) -> &'static str {
        match self {
            Self::ArtifactUpload => "node.artifact_upload",
            Self::EnsureRuntime => "node.ensure_runtime",
            Self::ImagePull => "node.image_pull",
            Self::SecurityTemplateValidation => "node.security_template_validation",
            Self::Snapshot => "node.snapshot",
        }
    }

    pub(super) const fn objective(self) -> f64 {
        match self {
            Self::SecurityTemplateValidation => 1.0,
            _ => 0.99,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct DependencyRecord {
    configured: bool,
    observed_at: Option<i64>,
    success: bool,
    latency_seconds: f64,
}

impl DependencyRecord {
    const fn configured(configured: bool) -> Self {
        Self {
            configured,
            observed_at: None,
            success: false,
            latency_seconds: 0.0,
        }
    }

    fn record(&mut self, observed_at: i64, success: bool, latency_seconds: f64) {
        self.configured = true;
        self.observed_at = Some(observed_at);
        self.success = success;
        self.latency_seconds = latency_seconds;
    }

    pub(super) fn is_configured(self) -> bool {
        self.configured
    }

    pub(super) fn observed_at(self) -> Option<i64> {
        self.observed_at
    }

    pub(super) fn is_success(self) -> bool {
        self.success
    }

    pub(super) fn latency_seconds(self) -> f64 {
        self.latency_seconds
    }
}

#[derive(Clone, Copy)]
struct OperationEvent {
    operation: SloOperation,
    observed_at: i64,
    good: bool,
}

#[derive(Clone, Copy)]
struct CapacitySample {
    observed_at: i64,
    current: f64,
}

struct MonitoringState {
    control: DependencyRecord,
    docker: DependencyRecord,
    host_firewall: DependencyRecord,
    relay: DependencyRecord,
    operations: VecDeque<OperationEvent>,
    previous_capacities: [Option<CapacitySample>; 5],
}

impl MonitoringState {
    fn dependency_mut(&mut self, kind: DependencyKind) -> &mut DependencyRecord {
        match kind {
            DependencyKind::Control => &mut self.control,
            DependencyKind::Docker => &mut self.docker,
            DependencyKind::HostFirewall => &mut self.host_firewall,
            DependencyKind::Relay => &mut self.relay,
        }
    }

    fn dependency(&self, kind: DependencyKind) -> DependencyRecord {
        match kind {
            DependencyKind::Control => self.control,
            DependencyKind::Docker => self.docker,
            DependencyKind::HostFirewall => self.host_firewall,
            DependencyKind::Relay => self.relay,
        }
    }

    fn retain_current_operations(&mut self, now: i64) {
        let oldest = now.saturating_sub(OBSERVATION_WINDOW_MILLIS);
        while self
            .operations
            .front()
            .is_some_and(|event| event.observed_at < oldest)
        {
            self.operations.pop_front();
        }
    }

    fn observe_capacity_growth(
        &mut self,
        index: usize,
        observed_at: i64,
        current: f64,
    ) -> Option<f64> {
        let previous = self.previous_capacities[index];
        self.previous_capacities[index] = Some(CapacitySample {
            observed_at,
            current,
        });
        let previous = previous?;
        let elapsed_millis = observed_at.checked_sub(previous.observed_at)?;
        if elapsed_millis <= 0 {
            return None;
        }
        let elapsed_seconds = elapsed_millis as f64 / 1_000.0;
        let rate = (current - previous.current) / elapsed_seconds;
        rate.is_finite().then_some(rate)
    }

    fn slo_observation(&self, operation: SloOperation, observed_at: i64) -> SloInput {
        let mut good = 0_u64;
        let mut bad = 0_u64;
        for event in self
            .operations
            .iter()
            .filter(|event| event.operation == operation)
        {
            if event.good {
                good += 1;
            } else {
                bad += 1;
            }
        }
        SloInput::new(operation, good, bad, observed_at)
    }
}

pub struct NodeMonitoring {
    state: Mutex<MonitoringState>,
}

impl NodeMonitoring {
    pub fn new(control_configured: bool) -> Self {
        Self {
            state: Mutex::new(MonitoringState {
                control: DependencyRecord::configured(control_configured),
                docker: DependencyRecord::configured(true),
                host_firewall: DependencyRecord::configured(true),
                relay: DependencyRecord::configured(false),
                operations: VecDeque::new(),
                previous_capacities: [None; 5],
            }),
        }
    }

    pub fn record_dependency(&self, kind: DependencyKind, success: bool, started_at: Instant) {
        let mut state = self.lock_state();
        state.dependency_mut(kind).record(
            now_millis(),
            success,
            started_at.elapsed().as_secs_f64(),
        );
    }

    pub fn record_operation(&self, operation: SloOperation, good: bool) {
        let now = now_millis();
        let mut state = self.lock_state();
        state.retain_current_operations(now);
        if state.operations.len() == MAX_OPERATION_EVENTS {
            state.operations.pop_front();
        }
        state.operations.push_back(OperationEvent {
            operation,
            observed_at: now,
            good,
        });
    }

    pub fn clear_dependency(&self, kind: DependencyKind) {
        *self.lock_state().dependency_mut(kind) = DependencyRecord::configured(false);
    }

    pub fn descriptor(&self) -> ProtocolDescriptor {
        ProtocolDescriptor::new()
    }

    pub async fn snapshot(
        &self,
        store: &dyn NodeStateRepository,
        data_dir: &Path,
        runtime_volume: Option<&RuntimeVolumeConfig>,
        signed_message_admission: bool,
    ) -> Result<ObservationEnvelope> {
        let observed_at = now_millis();
        self.snapshot_at(
            store,
            data_dir,
            runtime_volume,
            signed_message_admission,
            observed_at,
        )
        .await
    }

    pub(super) async fn snapshot_at(
        &self,
        store: &dyn NodeStateRepository,
        data_dir: &Path,
        runtime_volume: Option<&RuntimeVolumeConfig>,
        signed_message_admission: bool,
        observed_at: i64,
    ) -> Result<ObservationEnvelope> {
        let reservations = store.list_reservations().await?;
        let capabilities =
            capabilities::collect(data_dir, runtime_volume, signed_message_admission);
        let runtime_count = reservations.len() as f64;
        let cpu_reserved = reservations.iter().fold(0_u64, |total, reservation| {
            total.saturating_add(u64::from(reservation.cpu_millis))
        }) as f64;
        let memory_reserved = reservations.iter().fold(0_u64, |total, reservation| {
            total.saturating_add(reservation.memory_bytes)
        }) as f64;
        let volume_reserved = reservations.iter().fold(0_u64, |total, reservation| {
            total.saturating_add(reservation.volume_bytes)
        }) as f64;
        let disk_used = capabilities
            .resources
            .disk_total_bytes
            .saturating_sub(capabilities.resources.disk_available_bytes)
            as f64;

        let (dependencies, slo_inputs, growth_rates) = {
            let mut state = self.lock_state();
            state.retain_current_operations(observed_at);
            let growth_rates = [
                state.observe_capacity_growth(0, observed_at, cpu_reserved),
                state.observe_capacity_growth(1, observed_at, disk_used),
                state.observe_capacity_growth(2, observed_at, memory_reserved),
                state.observe_capacity_growth(3, observed_at, runtime_count),
                state.observe_capacity_growth(4, observed_at, volume_reserved),
            ];
            (
                DependencyKind::ALL.map(|kind| {
                    DependencyObservation::from_record(kind, state.dependency(kind), observed_at)
                }),
                SloOperation::ALL.map(|operation| state.slo_observation(operation, observed_at)),
                growth_rates,
            )
        };

        let capacities = [
            CapacityObservation::with_limit(
                CAPACITY_KEYS[0],
                "cpu",
                "millicores",
                cpu_reserved,
                capabilities.resources.cpu_total_millis as f64,
                observed_at,
                "node_cpu_reservation",
            )
            .with_observed_growth(growth_rates[0]),
            CapacityObservation::with_limit(
                CAPACITY_KEYS[1],
                "disk",
                "bytes",
                disk_used,
                capabilities.resources.disk_total_bytes as f64,
                observed_at,
                "node_disk_capacity",
            )
            .with_observed_growth(growth_rates[1]),
            CapacityObservation::with_limit(
                CAPACITY_KEYS[2],
                "memory",
                "bytes",
                memory_reserved,
                capabilities.resources.memory_total_bytes as f64,
                observed_at,
                "node_memory_reservation",
            )
            .with_observed_growth(growth_rates[2]),
            CapacityObservation::with_limit(
                CAPACITY_KEYS[3],
                "runtime_slot",
                "runtimes",
                runtime_count,
                f64::from(capabilities.max_active_runtimes),
                observed_at,
                "node_runtime_slots",
            )
            .with_observed_growth(growth_rates[3]),
            CapacityObservation::without_limit(
                CAPACITY_KEYS[4],
                "volume_reservation",
                "bytes",
                volume_reserved,
                observed_at,
                "node_volume_reservation",
            )
            .with_observed_growth(growth_rates[4]),
        ];

        Ok(ObservationEnvelope::new(
            observed_at,
            capacities,
            dependencies,
            slo_inputs,
        ))
    }

    fn lock_state(&self) -> MutexGuard<'_, MonitoringState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}
