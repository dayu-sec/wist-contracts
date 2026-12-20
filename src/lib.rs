//! Versioned contract objects shared by edge and center components.

pub mod action_plan;
pub mod action_result;
pub mod agent_channel;
pub mod agent_state;
pub mod agent_uplink;
pub mod capability_report;
pub mod command_id;
pub mod credential;
pub mod discovery;
pub mod discovery_policy;
pub mod enrollment;
pub mod execution_state;
pub mod exporter;
pub mod extended_fact;
pub mod fact_summary;
pub mod flow_origin;
pub mod host_flow;
pub mod ingest;
pub mod internal_flow;
pub mod investigation;
pub mod key_service;
pub mod local_work;
pub mod nic_flow;
pub mod sensitivity;
pub mod sysmon_flow;
pub mod telemetry_record;
pub mod watch_flow_rule;
pub mod work;

pub const API_VERSION_V1: &str = "v1";
pub const SCHEMA_VERSION_V1: &str = "v1";
