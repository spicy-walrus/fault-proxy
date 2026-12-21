use fault_proxy::{
    control::{FlowsReply, Problem},
    rules::Rule,
};
use schemars::{JsonSchema, generate::SchemaSettings};

fn output<T: JsonSchema>() -> schemars::Schema {
    SchemaSettings::default()
        .for_serialize()
        .into_generator()
        .into_root_schema_for::<T>()
}

fn main() {
    println!(
        "{}",
        serde_json::json!([
            schemars::schema_for!(Rule),
            output::<FlowsReply>(),
            output::<Problem>()
        ])
    );
}
