//! FCP Cron Connector - Main entrypoint
//!
//! A local meta-connector for scheduling and triggering timed jobs on the FCP mesh.
//! Manages schedules and execution history in memory or a local SQLite catalog.
//!
//! Uses the FCP3 execution model: `FcpConnector` trait dispatch over JSON-RPC stdio.

#![forbid(unsafe_code)]
#![allow(dead_code)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::derivable_impls,
    clippy::future_not_send,
    clippy::manual_unwrap_or_default,
    clippy::match_same_arms,
    clippy::option_if_let_else,
    clippy::or_fun_call,
    clippy::redundant_closure_for_method_calls,
    clippy::struct_field_names,
    clippy::too_many_lines,
    clippy::trivially_copy_pass_by_ref,
    clippy::unreadable_literal,
    clippy::unused_async
)]

use anyhow::Result;
use fcp_async_core::runtime::Builder;
use fcp_prelude::{FcpConnector, FcpError, FcpResult, ShutdownRequest};

use fcp_sdk::prelude::{JsonlConfig, serve_jsonl};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

use fcp_cron::connector::CronConnector;

fn main() -> Result<()> {
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .init();

    tracing::info!("FCP Cron Connector starting");
    run_fcp_loop()?;
    Ok(())
}

fn run_fcp_loop() -> Result<()> {
    let mut connector = CronConnector::new();
    let runtime = Builder::new_multi_thread().enable_all().build()?;
    serve_jsonl(
        std::io::stdin().lock(),
        std::io::stdout().lock(),
        JsonlConfig::default(),
        |method, params| runtime.block_on(dispatch_message(&mut connector, method, params)),
    )?;
    Ok(())
}

fn encode<T: serde::Serialize>(value: &T) -> FcpResult<serde_json::Value> {
    serde_json::to_value(value).map_err(|e| FcpError::Internal {
        message: format!("Failed to serialize response: {e}"),
    })
}

async fn dispatch_message(
    connector: &mut CronConnector,
    method: &str,
    params: serde_json::Value,
) -> FcpResult<serde_json::Value> {
    match method {
        "configure" => connector.handle_configure(params).await,
        "handshake" => connector.handle_handshake(params).await,
        "health" => encode(&connector.health().await),
        "doctor" => connector.handle_doctor().await,
        "self_check" => encode(&connector.self_check().await?),
        "introspect" => encode(&connector.introspect()),
        "invoke" => connector.handle_invoke(params).await,
        "simulate" => connector.handle_simulate(params).await,
        "checkpoint" => connector.handle_checkpoint(params).await,
        "restore" => connector.handle_restore(params).await,
        "shutdown" => {
            let request: ShutdownRequest =
                serde_json::from_value(params).map_err(|_| FcpError::InvalidRequest {
                    code: 1003,
                    message: "Invalid FCP shutdown request".into(),
                })?;
            if request.r#type != "shutdown" {
                return Err(FcpError::InvalidRequest {
                    code: 1003,
                    message: "Shutdown requires type shutdown".into(),
                });
            }
            connector.shutdown(request).await?;
            Ok(serde_json::json!({"status": "shutdown_accepted", "quiescent": true}))
        }
        _ => Err(FcpError::InvalidRequest {
            code: 1002,
            message: format!("Unknown method: {method}"),
        }),
    }
}
