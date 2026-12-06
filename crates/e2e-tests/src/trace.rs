//! Canonical conformance trace schema v1.0.0 types, scenario bundle types,
//! and first-divergence reporting for bidirectional TLA+ conformance checking.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;

pub const SCHEMA_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Allow,
    Deny,
    Accept,
    Reject,
    Timeout,
    Cancel,
    Complete,
    Abort,
    Noop,
    Error,
    Reset,
}

impl Decision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Accept => "accept",
            Self::Reject => "reject",
            Self::Timeout => "timeout",
            Self::Cancel => "cancel",
            Self::Complete => "complete",
            Self::Abort => "abort",
            Self::Noop => "noop",
            Self::Error => "error",
            Self::Reset => "reset",
        }
    }
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TraceIds {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub req_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TraceEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<usize>,
    pub action: String,
    pub decision: Decision,
    pub logical_time: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ids: Option<TraceIds>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<BTreeMap<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_state: Option<BTreeMap<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, Value>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CanonicalTrace {
    pub schema_version: String,
    pub trace_id: String,
    pub model: String,
    pub feature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_state: Option<BTreeMap<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, Value>>,
    pub events: Vec<TraceEvent>,
}

impl CanonicalTrace {
    pub fn new(
        trace_id: impl Into<String>,
        model: impl Into<String>,
        feature: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION.to_string(),
            trace_id: trace_id.into(),
            model: model.into(),
            feature: feature.into(),
            initial_state: None,
            metadata: None,
            events: Vec::new(),
        }
    }

    pub fn push_event(&mut self, mut event: TraceEvent) {
        if event.step.is_none() {
            event.step = Some(self.events.len());
        }
        self.events.push(event);
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpectedOutcome {
    pub step: usize,
    pub action: String,
    pub expected_decision: Decision,
    #[serde(default)]
    pub expected_state: Option<BTreeMap<String, Value>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Scenario {
    pub scenario_id: String,
    pub category: String,
    pub description: String,
    #[serde(default)]
    pub tlc_states_generated: Option<u64>,
    pub trace: CanonicalTrace,
    pub expected_outcomes: Vec<ExpectedOutcome>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScenarioBundle {
    pub schema_version: String,
    pub model: String,
    pub feature: String,
    pub tlc_verified: bool,
    pub scenarios: Vec<Scenario>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunnerStepOutput {
    pub step: usize,
    pub action: String,
    pub decision: Decision,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub state: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunnerOutput {
    pub steps: Vec<RunnerStepOutput>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DivergenceReport {
    pub scenario_id: String,
    pub model: String,
    pub step_index: usize,
    pub action: String,
    pub expected: String,
    pub actual: String,
    pub reason: String,
}

impl fmt::Display for DivergenceReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Scenario '{}' ({}) diverged at step {} ({}): expected {}, got {} ({})",
            self.scenario_id,
            self.model,
            self.step_index,
            self.action,
            self.expected,
            self.actual,
            self.reason
        )
    }
}
