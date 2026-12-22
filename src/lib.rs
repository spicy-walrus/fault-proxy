//! fault-proxy: rules, engine, CA, flows and the explicit proxy; control API and MCP server to come.

#![deny(clippy::print_stdout, clippy::print_stderr)] // the daemon runs this: a print waits for its reader, `log` doesn't

pub mod body;
pub mod ca;
pub mod ca_page;
pub mod capture;
pub mod change;
pub mod client;
pub mod control;
pub mod device;
pub mod devices;
pub mod doctor;
pub mod engine;
pub mod fail;
pub mod flows;
pub mod follow;
pub mod har;
pub mod log;
pub mod mcp;
pub mod nocache;
pub mod private;
pub mod proxy;
pub mod rules;
pub mod runs;
pub mod sessions;
pub mod simulator;
pub mod show;
pub mod shown;
pub mod sniff;
pub mod upstream;
pub mod wireguard;
pub mod yaml;
