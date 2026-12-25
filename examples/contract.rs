use fault_proxy::{
    control::{CaptureReply, ChangeReply, CreateSession, FlowEvent, FlowExplained, HealthReply, FlowsReply, MarkReply, Problem, RulesReply, TargetsReply, SessionCreated, SessionEnded, SessionReply, SessionsReply, VerifyReply},
    runs::{DeletedRun, RunsReply, SavedRun},
    devices::DevicesReply,
    doctor::DoctorReply,
    fail::{Ask, FailReply},
    network::NetworkReply,
    rules::Rule,
    show::{ShowEvent, ShowReply},
    simulator::{SimulatorReply, Undone},
};
use schemars::{JsonSchema, generate::SchemaSettings};

/// A reply's schema. A field a reply may leave out is never sent as null, which schemars cannot tell.
fn output<T: JsonSchema>() -> serde_json::Value {
    let mut schema = SchemaSettings::default().for_serialize().into_generator().into_root_schema_for::<T>().to_value();
    absent_not_null(&mut schema);
    schema
}

fn absent_not_null(schema: &mut serde_json::Value) {
    let required = schema.get("required").cloned().unwrap_or_default();
    let required = required.as_array().cloned().unwrap_or_default();
    if let Some(properties) = schema.get_mut("properties").and_then(|p| p.as_object_mut()) {
        for (_, field) in properties.iter_mut().filter(|(name, _)| !required.iter().any(|r| r == name.as_str())) {
            if let Some(types) = field.get_mut("type").and_then(|t| t.as_array_mut()) {
                types.retain(|t| t != "null");
            }
        }
    }
    for child in schema.as_object_mut().into_iter().flat_map(|o| o.values_mut()) {
        absent_not_null(child);
    }
}

fn main() {
    println!(
        "{}",
        serde_json::json!({
            "rule": schemars::schema_for!(Rule),
            "createSession": schemars::schema_for!(CreateSession),
            "fail": schemars::schema_for!(Ask),
            "replies": {
                "FlowsReply": output::<FlowsReply>(), "ChangeReply": output::<ChangeReply>(), "CaptureReply": output::<CaptureReply>(),
                "FailReply": output::<FailReply>(),
                "NetworkReply": output::<NetworkReply>(),
                "SessionsReply": output::<SessionsReply>(), "SessionReply": output::<SessionReply>(),
                "RulesReply": output::<RulesReply>(), "TargetsReply": output::<TargetsReply>(), "MarkReply": output::<MarkReply>(),
                "Problem": output::<Problem>(),
                "HealthReply": output::<HealthReply>(),
                "FlowEvent": output::<FlowEvent>(), "FlowExplained": output::<FlowExplained>(),
                "SessionCreated": output::<SessionCreated>(), "SessionEnded": output::<SessionEnded>(), "VerifyReply": output::<VerifyReply>(),
                "DeletedRun": output::<DeletedRun>(), "RunsReply": output::<RunsReply>(), "SavedRun": output::<SavedRun>(),
                "DevicesReply": output::<DevicesReply>(),
                "ShowEvent": output::<ShowEvent>(), "ShowReply": output::<ShowReply>(),
                "DoctorReply": output::<DoctorReply>(),
                "SimulatorReply": output::<SimulatorReply>(),
                "SimulatorDetached": output::<Undone>(),
            },
        })
    );
}
