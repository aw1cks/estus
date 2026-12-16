use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::compiled::Effect;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SiteConstraints {
    #[serde(default)]
    pub(crate) allowed_units: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) allowed_keys: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) allowed_interfaces: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) allowed_packages: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawBinding {
    pub(super) description: String,
    pub(super) revision: String,
    pub(super) targets: Option<Vec<String>>,
    /// Workstation tools without `targets`: the host must match one of these
    /// `[[groups]]`.
    pub(super) groups: Option<Vec<String>>,
    pub(super) authority: toml::Value,
    pub(super) effects: Vec<Effect>,
    pub(super) execution: RawExecution,
    pub(super) input_schema: Option<toml::Value>,
    pub(super) fixed_args: Option<toml::Value>,
    pub(super) input_map: Option<BTreeMap<String, String>>,
    pub(super) argument_types: Option<toml::Value>,
    pub(super) constraints: Option<SiteConstraints>,
    pub(super) result: RawResult,
    pub(super) limits: Option<RawLimits>,
    pub(super) preview: Option<RawPreview>,
}
/// How a tool takes part in `require_preview` gating, declared in its
/// definition. `lowering` names a built-in lowering of a native payload
/// binding's arguments into the shared change intent; `tool` names the
/// `native_argv` preview tool whose successful run authorizes a change tool.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawPreview {
    pub(super) lowering: Option<String>,
    pub(super) tool: Option<String>,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum RawExecution {
    NativeArgv {
        program: String,
        argv: Vec<RawSlot>,
        cwd: Option<String>,
    },
    ControllerScript {
        source: RawScriptSource,
        interpreter: RawInterpreter,
        environment: Option<BTreeMap<String, String>>,
        cwd: Option<String>,
    },
    NativePayload {
        /// Collector file; its directory supplies the shipped `manifest.json`
        /// unless the manifest sits beside the catalog definition.
        source: String,
        #[serde(default)]
        no_log: bool,
    },
    AnsibleModule {
        module: String,
        #[serde(default)]
        bundle: Option<String>,
        #[serde(default)]
        no_log: bool,
        #[serde(default)]
        check_mode: bool,
        #[serde(default)]
        diff: bool,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawScriptSource {
    pub(super) path: String,
    pub(super) content_sha256: String,
    pub(super) max_bytes: Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawInterpreter {
    pub(super) program: String,
    pub(super) argv: Vec<String>,
}
/// One argv element. Variants are tried in order; each table form rejects
/// unknown keys, so a table matches exactly one shape.
#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum RawSlot {
    Fixed(String),
    /// `{ flag = "-r", input = "role" }`: `[flag, value]`, or `flag=value`
    /// with `join = true`; nothing when the input is absent.
    Flag(FlagSlot),
    /// `{ flag = "--force", when = "force" }`: `[flag]` when the boolean is true.
    When(WhenSlot),
    /// `{ input = "mode", map = { delete = "-i" } }`: the literal mapped from
    /// the enum value.
    Map(MapSlot),
    Input(InputSlot),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InputSlot {
    pub(super) input: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FlagSlot {
    pub(super) flag: String,
    pub(super) input: String,
    #[serde(default)]
    pub(super) join: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WhenSlot {
    pub(super) flag: String,
    pub(super) when: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MapSlot {
    pub(super) input: String,
    pub(super) map: BTreeMap<String, String>,
}
#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum RawResult {
    // Empty struct variants keep unknown-option rejection for tagged records.
    Command {},
    ControllerCommand {},
    AnsibleSummary {},
    CapabilityProjection {
        fields: BTreeMap<String, Vec<String>>,
        schema: toml::Value,
        max_bytes: usize,
        max_items: usize,
        max_depth: usize,
    },
    AnsibleProjection {
        fields: BTreeMap<String, Vec<String>>,
        schema: toml::Value,
        max_bytes: usize,
        max_items: usize,
        max_depth: usize,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawLimits {
    pub(super) timeout_secs: Option<u64>,
    pub(super) max_output_bytes: Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawSchema {
    #[serde(rename = "type")]
    pub(super) kind: String,
    #[serde(rename = "additionalProperties")]
    pub(super) additional_properties: bool,
    pub(super) required: Vec<String>,
    pub(super) properties: BTreeMap<String, RawProperty>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawProperty {
    #[serde(rename = "type")]
    pub(super) kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) description: Option<String>,
    #[serde(rename = "minLength", skip_serializing_if = "Option::is_none")]
    pub(super) min_length: Option<u64>,
    #[serde(rename = "maxLength", skip_serializing_if = "Option::is_none")]
    pub(super) max_length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) minimum: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) maximum: Option<i64>,
    #[serde(rename = "enum", skip_serializing_if = "Option::is_none")]
    pub(super) choices: Option<Vec<Value>>,
}
