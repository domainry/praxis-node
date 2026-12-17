use super::contract::{Availability, ObservationEnvelope};
use super::{MODULE, OWNER};
use std::fmt::Write;

struct OpenMetricsWriter {
    output: String,
}

impl OpenMetricsWriter {
    fn new() -> Self {
        Self {
            output: String::new(),
        }
    }

    fn write_help(&mut self, name: &str, help: &str) {
        let _ = writeln!(self.output, "# HELP {name} {help}");
        let _ = writeln!(self.output, "# TYPE {name} gauge");
    }

    fn write_availability(&mut self, kind: &str, key: &str, value: Availability) {
        self.write_metric(
            "domainry_owner_signal_availability",
            &[
                ("owner", OWNER),
                ("kind", kind),
                ("key", key),
                ("availability", value.as_str()),
            ],
            1.0,
        );
    }

    fn write_optional_metric(&mut self, name: &str, labels: &[(&str, &str)], value: Option<f64>) {
        if let Some(value) = value {
            self.write_metric(name, labels, value);
        }
    }

    fn write_metric(&mut self, name: &str, labels: &[(&str, &str)], value: f64) {
        self.output.push_str(name);
        if !labels.is_empty() {
            self.output.push('{');
            for (index, (key, value)) in labels.iter().enumerate() {
                if index > 0 {
                    self.output.push(',');
                }
                let _ = write!(self.output, "{key}=\"");
                self.escape_label(value);
                self.output.push('"');
            }
            self.output.push('}');
        }
        let _ = writeln!(self.output, " {value}");
    }

    fn escape_label(&mut self, value: &str) {
        for character in value.chars() {
            match character {
                '\\' => self.output.push_str("\\\\"),
                '"' => self.output.push_str("\\\""),
                '\n' => self.output.push_str("\\n"),
                character => self.output.push(character),
            }
        }
    }

    fn finish(mut self) -> String {
        self.output.push_str("# EOF\n");
        self.output
    }
}

pub fn write_openmetrics(snapshot: &ObservationEnvelope) -> String {
    let owner = snapshot.primary_owner();
    let mut writer = OpenMetricsWriter::new();
    writer.write_help("domainry_owner_status", "Domainry owner status.");
    writer.write_help(
        "domainry_owner_signal_availability",
        "Availability of one source-owned signal.",
    );
    writer.write_help(
        "domainry_owner_capacity_state",
        "Current bounded state of one source-owned capacity.",
    );
    for name in [
        "domainry_owner_capacity_current",
        "domainry_owner_capacity_limit",
        "domainry_owner_capacity_effective_limit",
        "domainry_owner_capacity_headroom",
        "domainry_owner_capacity_utilization_ratio",
        "domainry_owner_capacity_arrival_rate",
        "domainry_owner_capacity_completion_rate",
        "domainry_owner_capacity_net_growth_rate",
        "domainry_owner_capacity_drain_eta_seconds",
        "domainry_owner_capacity_exhaustion_eta_seconds",
        "domainry_owner_dependency_latency_seconds",
        "domainry_owner_dependency_error_ratio",
        "domainry_owner_slo_objective",
        "domainry_owner_slo_total",
        "domainry_owner_slo_good",
        "domainry_owner_slo_bad",
    ] {
        writer.write_help(name, "Source-owned monitoring value.");
    }
    writer.write_help(
        "domainry_owner_dependency_state",
        "Current bounded state of one source-owned dependency.",
    );
    writer.write_metric(
        "domainry_owner_status",
        &[("owner", OWNER), ("module", MODULE), ("topology", "saas")],
        owner.status().as_metric_value(),
    );
    for capacity in owner.capacities() {
        let key = signal_key(capacity.key());
        writer.write_availability("capacity", key, capacity.meta().availability());
        writer.write_metric(
            "domainry_owner_capacity_state",
            &[
                ("owner", OWNER),
                ("key", key),
                ("state", capacity.state().as_str()),
            ],
            1.0,
        );
        let labels = [
            ("owner", OWNER),
            ("key", key),
            ("unit", capacity.meta().unit()),
        ];
        writer.write_optional_metric(
            "domainry_owner_capacity_current",
            &labels,
            capacity.current(),
        );
        writer.write_optional_metric(
            "domainry_owner_capacity_limit",
            &labels,
            capacity.configured_limit(),
        );
        writer.write_optional_metric(
            "domainry_owner_capacity_effective_limit",
            &labels,
            capacity.effective_limit(),
        );
        writer.write_optional_metric(
            "domainry_owner_capacity_headroom",
            &labels,
            capacity.headroom(),
        );
        let base_labels = [("owner", OWNER), ("key", key)];
        writer.write_optional_metric(
            "domainry_owner_capacity_utilization_ratio",
            &base_labels,
            capacity.utilization_ratio(),
        );
        writer.write_optional_metric(
            "domainry_owner_capacity_arrival_rate",
            &base_labels,
            capacity.arrival_rate(),
        );
        writer.write_optional_metric(
            "domainry_owner_capacity_completion_rate",
            &base_labels,
            capacity.completion_rate(),
        );
        writer.write_optional_metric(
            "domainry_owner_capacity_net_growth_rate",
            &base_labels,
            capacity.net_growth_rate(),
        );
        writer.write_optional_metric(
            "domainry_owner_capacity_drain_eta_seconds",
            &base_labels,
            capacity.drain_eta_seconds(),
        );
        writer.write_optional_metric(
            "domainry_owner_capacity_exhaustion_eta_seconds",
            &base_labels,
            capacity.exhaustion_eta_seconds(),
        );
    }
    for dependency in owner.dependencies() {
        let key = signal_key(dependency.key());
        writer.write_availability("dependency", key, dependency.meta().availability());
        writer.write_metric(
            "domainry_owner_dependency_state",
            &[
                ("owner", OWNER),
                ("key", key),
                ("kind", dependency.kind()),
                (
                    "required",
                    if dependency.is_required() {
                        "true"
                    } else {
                        "false"
                    },
                ),
                ("state", dependency.state().as_str()),
            ],
            1.0,
        );
        let labels = [("owner", OWNER), ("key", key)];
        writer.write_optional_metric(
            "domainry_owner_dependency_latency_seconds",
            &labels,
            dependency.latency_seconds(),
        );
        writer.write_optional_metric(
            "domainry_owner_dependency_error_ratio",
            &labels,
            dependency.error_ratio(),
        );
    }
    for slo in owner.slo_inputs() {
        let key = signal_key(slo.key());
        writer.write_availability("slo", key, slo.meta().availability());
        let labels = [("owner", OWNER), ("key", key)];
        for (name, value) in [
            ("domainry_owner_slo_objective", slo.objective()),
            ("domainry_owner_slo_total", slo.total()),
            ("domainry_owner_slo_good", slo.good()),
            ("domainry_owner_slo_bad", slo.bad()),
        ] {
            writer.write_metric(name, &labels, value);
        }
    }
    writer.write_help(
        "praxis_node_otlp_spans_dropped_total",
        "Total OTLP spans dropped by praxis-node due to full exporter queue.",
    );
    writer.write_metric(
        "praxis_node_otlp_spans_dropped_total",
        &[("owner", OWNER)],
        crate::otlp_trace::dropped_span_count() as f64,
    );
    writer.write_help(
        "praxis_node_otlp_export_failed_total",
        "Total OTLP span export requests that failed or received non-2xx from collector.",
    );
    writer.write_metric(
        "praxis_node_otlp_export_failed_total",
        &[("owner", OWNER)],
        crate::otlp_trace::export_failed_span_count() as f64,
    );
    writer.finish()
}

fn signal_key(key: &str) -> &str {
    match key {
        "node.cpu_reservation" => "cpu_reservation",
        "node.disk" => "disk",
        "node.memory_reservation" => "memory_reservation",
        "node.runtime_slots" => "runtime_slots",
        "node.volume_reservation" => "volume_reservation",
        "node.control" => "control",
        "node.docker" => "docker",
        "node.host_firewall" => "host_firewall",
        "node.relay" => "relay",
        "node.artifact_upload" => "artifact_upload",
        "node.ensure_runtime" => "ensure_runtime",
        "node.image_pull" => "image_pull",
        "node.security_template_validation" => "security_template_validation",
        "node.snapshot" => "snapshot",
        _ => "unknown",
    }
}
