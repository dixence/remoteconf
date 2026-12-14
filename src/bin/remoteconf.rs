// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The remoteconf command: plan, apply, schema push, status, probe and seed.

use clap::{Args, Parser, Subcommand};
use remoteconf::location::{Location, Scheme};
use remoteconf::s3::credentials::Provider;
use remoteconf::s3::http::ReqwestHttp;
use remoteconf::s3::sigv4::SystemClock;
use remoteconf::s3::{self, S3Store};
use remoteconf::store::Store;
use remoteconf::writer::{Source, WholeCheck, WriteError, Writer, WriterOptions, problems_text};
use serde_json::Value;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "remoteconf", about = "Typed remote configuration on an S3 store", subcommand_negates_reqs = true)]
struct Cli {
    /// Every command but the proxy reads one location, which these name.
    #[command(flatten)]
    store: Option<StoreArgs>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct StoreArgs {
    /// The configuration's location, `s3://bucket/root` or `h3://bucket/root`.
    #[arg(long, env = "REMOTECONF_LOCATION")]
    location: String,
    /// The S3 endpoint, `https://host[:port]`.
    #[arg(long, env = "REMOTECONF_ENDPOINT")]
    endpoint: String,
    #[arg(long, env = "REMOTECONF_REGION")]
    region: String,
}

#[derive(Args)]
struct WriteArgs {
    /// The writer's name in the schema.
    #[arg(long)]
    writer: String,
    /// The schema's KCL module, whose checks run on the whole configuration.
    #[arg(long)]
    kcl: PathBuf,
    /// The writer's parts as JSON: an object by mount path, a map mount as its entries by name.
    #[arg(long)]
    config: PathBuf,
    /// The environment variable holding the HMAC key of secrets, for a writer of secret mounts.
    #[arg(long)]
    hmac_key_env: Option<String>,
    #[arg(long, value_parser = humantime_secs)]
    lease_ttl: Duration,
    /// The writer holds the schema's role: a plan pushes the module's schema first when the store holds another.
    #[arg(long)]
    push_schema: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Prints the writes an apply would make, each with its phase.
    Plan {
        #[command(flatten)]
        write: WriteArgs,
        /// Prints the plan as JSON with its digest, which `apply --expect` takes.
        #[arg(long)]
        json: bool,
    },
    /// Applies the writer's parts.
    Apply {
        #[command(flatten)]
        write: WriteArgs,
        /// The digest of the plan its operator read: the apply refuses any other.
        #[arg(long)]
        expect: Option<String>,
    },
    /// Writes the schema of a KCL module, once every stored part validates under it.
    SchemaPush {
        #[arg(long)]
        kcl: PathBuf,
    },
    /// Reports each reader's drift from its acknowledgement.
    Status,
    /// Probes the store's conditional writes, versions and lifecycle.
    Probe,
    /// Writes a seed of the store's current configuration.
    Seed {
        #[arg(long)]
        out: PathBuf,
    },
    /// Serves a cluster's readers the states it confirmed, and forwards every other request.
    Proxy(ProxyArgs),
}

const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

fn humantime_secs(s: &str) -> Result<Duration, String> {
    let n = s.strip_suffix('s').ok_or("a duration in seconds, such as 60s")?;
    n.parse::<u64>().map(Duration::from_secs).map_err(|e| e.to_string())
}

fn store(args: &Option<StoreArgs>) -> Result<(Location, S3Store), String> {
    let args = args.as_ref().ok_or("the command reads a location: set --location, --endpoint and --region")?;
    let location = Location::parse(&args.location).map_err(|e| e.0)?;
    let s3_location = s3::Location {
        endpoint: args.endpoint.clone(),
        region: args.region.clone(),
        bucket: location.bucket.clone(),
        holds_listings: location.scheme == Scheme::H3,
    };
    let http = Arc::new(ReqwestHttp::new(HTTP_TIMEOUT).map_err(|e| e.to_string())?);
    let credentials = Provider::from_env().map_err(|e| e.to_string())?;
    let store = S3Store::direct(s3_location, credentials, http, Arc::new(SystemClock)).map_err(|e| e.to_string())?;
    Ok((location, store))
}

enum Mode {
    Plan { json: bool },
    Apply { expect: Option<String> },
}

async fn write(args: &Option<StoreArgs>, w: WriteArgs, mode: Mode) -> Result<String, String> {
    let (location, store) = store(args)?;
    let source = remoteconf::kcl::generate(&w.kcl).map_err(|p| problems_text(&p))?;
    let bytes = std::fs::read(&w.config).map_err(|e| format!("{}: {e}", w.config.display()))?;
    let config: Value = serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", w.config.display()))?;
    let desired = remoteconf::writer::desired(&source, &config)?;
    let source = if w.push_schema { Source::Pushed(&source) } else { Source::Compiled(&source) };
    let module = w.kcl.clone();
    let check: WholeCheck = Box::new(move |whole| remoteconf::kcl::check(&module, whole));
    let options = WriterOptions { name: w.writer, location, lease_ttl: w.lease_ttl, hmac_key_env: w.hmac_key_env };
    let writer = Writer::new(Arc::new(store), options).map_err(|e| e.to_string())?;
    let plan = remoteconf::writer::plan::plan(&writer, &desired, Some(source), Some(&check)).await.map_err(|e| e.to_string())?;
    let expect = match mode {
        Mode::Plan { json: false } => return Ok(plan.to_string()),
        Mode::Plan { json: true } => return Ok(format!("{}\n", plan_json(&plan))),
        Mode::Apply { expect } => expect.unwrap_or_else(|| plan.digest()),
    };
    // The plan is printed before it is applied; the apply plans again under its lease and makes that plan only.
    print!("{plan}");
    let report = writer.write_expected(&desired, Some(source), Some(&check), Some(&expect)).await.map_err(|e| e.to_string())?;
    let mut out = format!("applied {} writes\n", report.writes.len());
    for w in &report.writes {
        out.push_str(&format!("  {:<6} {}  {}\n", w.phase.to_string(), w.key, w.what));
    }
    for p in &report.warnings {
        out.push_str(&format!("warning {p}\n"));
    }
    for p in &report.invalid_after_schema {
        out.push_str(&format!("invalid under the schema written meanwhile: {p}\n"));
    }
    for name in &report.collected_packs {
        out.push_str(&format!("pack collected {name}\n"));
    }
    Ok(out)
}

fn plan_json(plan: &remoteconf::writer::plan::Plan) -> String {
    let out = serde_json::json!({"plan": plan.summary(), "digest": plan.digest()});
    serde_json::to_string_pretty(&out).expect("a plan serialises")
}

async fn run(cli: Cli) -> Result<String, String> {
    let text = |e: WriteError| e.to_string();
    match cli.command {
        Command::Plan { write: w, json } => write(&cli.store, w, Mode::Plan { json }).await,
        Command::Apply { write: w, expect } => write(&cli.store, w, Mode::Apply { expect }).await,
        Command::SchemaPush { kcl } => {
            let (location, store) = store(&cli.store)?;
            let form = remoteconf::kcl::generate(&kcl).map_err(|p| problems_text(&p))?;
            let pushed = remoteconf::writer::schema::push(&store, &location, &form).await.map_err(text)?;
            let mut out = format!("schema {} (previous {})\n", pushed.name, pushed.previous.as_deref().unwrap_or("none"));
            for p in &pushed.invalid_after {
                out.push_str(&format!("invalid under the new schema: {p}\n"));
            }
            Ok(out)
        }
        Command::Status => {
            let (location, store) = store(&cli.store)?;
            let status = remoteconf::writer::status::status(&store, &location).await.map_err(text)?;
            serde_json::to_string_pretty(&status).map_err(|e| e.to_string())
        }
        Command::Probe => {
            let (location, store) = store(&cli.store)?;
            remoteconf::writer::probe::conditions(&store, &location).await.map_err(text)?;
            let schema =
                store.get(&format!("{}_schema.json", location.conf()), remoteconf::store::Get::Current).await.map_err(|e| e.to_string())?;
            let form = remoteconf::form::SchemaObject::parse(&schema.body).map_err(|p| p.to_string())?.form;
            remoteconf::writer::probe::versions(&store, &location, &form).await.map_err(text)?;
            Ok("the store refuses stale conditions and keeps the versions the schema reads\n".into())
        }
        Command::Seed { out } => {
            let (location, store) = store(&cli.store)?;
            let bytes = remoteconf::reader::seed_from_store(&store, &location).await?;
            std::fs::write(&out, bytes).map_err(|e| format!("{}: {e}", out.display()))?;
            Ok(format!("seed written to {}\n", out.display()))
        }
        Command::Proxy(args) => proxy(args).await.map(|()| String::new()),
    }
}

/// `remoteconf proxy` names no location of its own: it serves every location its readers name.
#[derive(Args)]
struct ProxyArgs {
    /// The address it listens on, plain HTTP inside the cluster.
    #[arg(long, env = "REMOTECONF_PROXY_LISTEN")]
    listen: std::net::SocketAddr,
    /// A store it forwards to, `https://host[:port]`: requests naming another host are refused. Repeat for several.
    #[arg(long = "endpoint", env = "REMOTECONF_PROXY_ENDPOINTS", value_delimiter = ',', required = true)]
    endpoints: Vec<String>,
    /// Its volume, where it keeps the states it confirmed and its grants.
    #[arg(long, env = "REMOTECONF_PROXY_STATE_DIR")]
    state_dir: PathBuf,
}

async fn proxy(args: ProxyArgs) -> Result<(), String> {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
    let running =
        remoteconf::proxy::start(remoteconf::proxy::Options { listen: args.listen, endpoints: args.endpoints, state_dir: args.state_dir })
            .await?;
    running.task.await.map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("remoteconf: {e}");
            ExitCode::FAILURE
        }
    }
}
