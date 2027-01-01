//! Control-plane entrypoint: wiring only (configuration, logging and the commands).

mod agentgw;
mod auth;
mod blastradius;
mod blob;
mod commands;
mod enrichment;
mod evidence;
mod exports;
mod feeds;
mod graph;
mod health;
mod httpapi;
mod instance;
mod inventory;
mod keyring;
mod license;
mod postgres;
mod posture;
mod preferences;
mod print;
mod ranking;
mod reeval;
mod scan;
mod signing;
mod tools;
mod triage;

use std::{
    net::SocketAddr,
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, bail};
use tracing_subscriber::{EnvFilter, fmt::writer::BoxMakeWriter};

/// UI and API share one origin on this address unless `SUPPLY_CHAIN_LISTEN_ADDR` says otherwise.
const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:8080";
/// Where the control-plane image puts the web app build.
const DEFAULT_WEB_ROOT: &str = "/usr/share/supply-chain/web";
/// Worker slots of the inventory queue (enumeration).
const INVENTORY_WORKERS: usize = 2;
/// NOTE: must stay above every job timeout (SBOM and license 25 min, signatures and licence policy 20, enumeration 15, scan 12).
const RESCUE_AFTER: Duration = Duration::from_secs(26 * 60);
/// How long `supply-chain migrate` waits for the database to answer.
const DEFAULT_MIGRATE_TIMEOUT: Duration = Duration::from_secs(600);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    // `bundle scope` writes its manifest to stdout, so the bundle commands log to stderr.
    let bundle_command = args.get(1).is_some_and(|command| command == "bundle");
    tracing_subscriber::fmt()
        .json()
        .with_writer(if bundle_command {
            BoxMakeWriter::new(std::io::stderr)
        } else {
            BoxMakeWriter::new(std::io::stdout)
        })
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    // NOTE: rustls has two crypto providers in this binary (aws-lc-rs and ring); the kube client
    // takes the process default, so it must be set once before any client is built.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    match args.get(1).map(String::as_str) {
        None | Some("serve") => serve(&commands::database()?, commands::store()?).await,
        Some("bundle") => {
            if let Err(error) = commands::bundle(args.get(2..).unwrap_or_default()).await {
                // `anyhow` prints the sources of the error too.
                eprintln!("supply-chain bundle: {:#}", anyhow::Error::from(error));
                std::process::exit(1);
            }
            Ok(())
        }
        Some("ledger") => {
            if let Err(error) = commands::ledger(args.get(2..).unwrap_or_default())
                .await
                .map_err(anyhow::Error::from)
            {
                // One reason line: the operator and the tests read exactly one.
                eprintln!(
                    "supply-chain ledger: {}",
                    format!("{error:#}").replace('\n', " ")
                );
                std::process::exit(1);
            }
            Ok(())
        }
        Some("graph") => {
            if let Err(error) = commands::graph(args.get(2..).unwrap_or_default())
                .await
                .map_err(anyhow::Error::from)
            {
                eprintln!(
                    "supply-chain graph: {}",
                    format!("{error:#}").replace('\n', " ")
                );
                std::process::exit(1);
            }
            Ok(())
        }
        Some("migrate") => migrate(&commands::database()?, &commands::store()?).await,
        Some("maintain") => maintain(&commands::database()?).await,
        Some("store-check") => store_check(&commands::store()?).await,
        Some(other) => bail!(
            "unknown command {other:?}; use `supply-chain`, `supply-chain migrate`, `supply-chain maintain`, `supply-chain store-check`, `supply-chain bundle`, `supply-chain ledger` or `supply-chain graph`"
        ),
    }
}

/// The daily maintenance CronJob, as the owner login: month partitions 3 months ahead.
async fn maintain(database: &postgres::Config) -> anyhow::Result<()> {
    tracing::info!(host = %database.host, port = database.port, "maintaining the database");
    let created = postgres::maintain(database).await?;
    tracing::info!(created, "maintenance finished");
    Ok(())
}

/// Writes one content-addressed object and reads it back: proves S3 write and read access.
async fn store_check(store: &blob::Store) -> anyhow::Result<()> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let content = format!("supply-chain store-check {} {nanos}\n", std::process::id());
    let key = store.put_content(content.clone().into_bytes()).await?;
    let read = store.get_content(&key).await?;
    if read != content.as_bytes() {
        bail!("the object {key} holds other content than was written");
    }
    tracing::info!(key, bucket = store.bucket_name(), "store check passed");
    Ok(())
}

/// River, then sqlx migrations and grants (as the owner login), then the bucket.
async fn migrate(database: &postgres::Config, store: &blob::Store) -> anyhow::Result<()> {
    let timeout = match std::env::var("SUPPLY_CHAIN_MIGRATE_TIMEOUT") {
        Ok(value) => postgres::parse_timeout(&value).with_context(|| {
            format!("SUPPLY_CHAIN_MIGRATE_TIMEOUT {value:?} is not like 30s or 10m")
        })?,
        Err(_) => DEFAULT_MIGRATE_TIMEOUT,
    };
    tracing::info!(host = %database.host, port = database.port, ?timeout, "migrating the database");
    let deadline = Instant::now() + timeout;
    let version = postgres::migrate(database, timeout).await?;
    let created = store.ensure_bucket_until(deadline).await?;
    tracing::info!(
        version,
        bucket = store.bucket_name(),
        created,
        "migration finished"
    );
    Ok(())
}

async fn serve(database: &postgres::Config, store: blob::Store) -> anyhow::Result<()> {
    let listen: SocketAddr = std::env::var("SUPPLY_CHAIN_LISTEN_ADDR")
        .unwrap_or_else(|_| DEFAULT_LISTEN_ADDR.to_owned())
        .parse()
        .context("SUPPLY_CHAIN_LISTEN_ADDR")?;
    let agent_port = agentgw::Config::from_env().context("agent port settings")?;
    let web_root = std::env::var_os("SUPPLY_CHAIN_WEB_ROOT")
        .map_or_else(|| PathBuf::from(DEFAULT_WEB_ROOT), PathBuf::from);
    let auth_config =
        auth::Config::from_env().context("bootstrap admin, sign-in and OIDC settings")?;
    let sbom_setting = std::env::var("SUPPLY_CHAIN_SBOM_WORKERS").ok();
    let cpus = std::thread::available_parallelism().ok().map(usize::from);
    let sbom_workers = inventory::sbom_workers(sbom_setting.as_deref(), cpus)
        .map_err(anyhow::Error::msg)
        .context("SUPPLY_CHAIN_SBOM_WORKERS")?;
    let scan_setting = std::env::var("SUPPLY_CHAIN_SCAN_WORKERS").ok();
    let scan_workers = scan::workers(scan_setting.as_deref(), cpus)
        .map_err(anyhow::Error::msg)
        .context("SUPPLY_CHAIN_SCAN_WORKERS")?;
    let job_slots = INVENTORY_WORKERS
        + sbom_workers
        + scan_workers
        + inventory::SIGNATURE_WORKERS
        + license::WORKERS
        + license::apply::WORKERS;
    let pool = database.lazy_pool(job_slots);
    let storage = health::StorageConfig::from_env().context("storage health settings")?;
    let capacity = match (storage.volume_claim, storage.budget) {
        (Some(claim), _) => health::Capacity::Volume {
            claim,
            client: kube_client().await,
        },
        (None, Some(budget)) => health::Capacity::Budget(budget),
        (None, None) => health::Capacity::Unknown,
    };
    let checkpoint_interval =
        evidence::checkpoint::interval_from_env().map_err(anyhow::Error::msg)?;
    tools::sweep(&std::env::temp_dir(), signing::KEY_FOLDER);
    let (signing_key, seal) = commands::signing(store.clone()).await?;
    let checkpoint_failure = evidence::checkpoint::LastFailure::default();
    let checkpoints = evidence::checkpoint::Checkpoints::new(
        pool.clone(),
        seal.clone(),
        signing_key,
        checkpoint_failure.clone(),
    );
    tracing::info!(interval = ?checkpoint_interval, "ledger checkpoints configured");
    tokio::spawn(checkpoints.every(checkpoint_interval));
    let keys = keyring::MasterKeys::from_env().context("master key (SUPPLY_CHAIN_MASTER_KEY)")?;
    tracing::info!(master_key = ?keys, "master key loaded");
    tokio::spawn(keys.clone().rewrap_previous_until_done(pool.clone()));
    let agent_listen = agent_port.listen;
    // Posture and Software read each cluster's connection by the same thresholds.
    let agent_settings = agent_port.clone();
    let agents = agentgw::Gateway::new(pool.clone(), keys.clone(), agent_port);
    let agent_listener = agentgw::AgentPort::bind(&agents)
        .await
        .with_context(|| format!("binding the agent port {agent_listen}"))?;
    tracing::info!(addr = ?agent_listener.local_addr().ok(), "agent port listening");
    // One shutdown signal for both servers; a dropped sender stops the agent port too.
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let agent_port = tokio::spawn(agent_listener.serve(agents.clone(), stopping));
    let inventory = inventory::Inventory::new(
        inventory::Store::new(pool.clone()),
        keys,
        inventory::Endpoints::from_env().map_err(anyhow::Error::msg)?,
        store.clone(),
    );
    let syft = tools::program_from_env("syft", "SUPPLY_CHAIN_TEST_SYFT");
    let syft_timeout = std::env::var("SUPPLY_CHAIN_SBOM_TIMEOUT").ok();
    let syft_timeout = inventory::syft_timeout(syft_timeout.as_deref())
        .map_err(anyhow::Error::msg)
        .context("SUPPLY_CHAIN_SBOM_TIMEOUT")?;
    tracing::info!(sbom_workers, syft = %syft.display(), ?syft_timeout, "SBOM generation configured");
    let upload_limit = inventory::upload_limit_from_env().map_err(anyhow::Error::msg)?;
    tracing::info!(limit = upload_limit, "filesystem uploads configured");
    let cosign = tools::program_from_env("cosign", "SUPPLY_CHAIN_TEST_COSIGN");
    let signatures = inventory::Signatures::from_env(inventory.clone(), cosign).await;
    let signatures = signatures.map_err(anyhow::Error::msg)?;
    let air_gapped = instance::air_gapped_from_env()?;
    let feeds_dir = feeds::dir_from_env();
    let grype = tools::program_from_env("grype", "SUPPLY_CHAIN_TEST_GRYPE");
    let feeds = feeds::Feeds::open(&feeds_dir, grype.clone(), air_gapped, pool.clone())
        .with_context(|| {
            format!(
                "the feeds folder {} (SUPPLY_CHAIN_FEEDS_DIR)",
                feeds_dir.display()
            )
        })?;
    tracing::info!(
        feeds = %feeds_dir.display(),
        grype = %grype.display(),
        air_gapped,
        scan_workers,
        "scanning configured"
    );
    let grant = tools::program_from_env("grant", "SUPPLY_CHAIN_TEST_GRANT");
    tracing::info!(grant = %grant.display(), "license evaluation configured");
    let feeds_update = feeds::interval_from_env().map_err(anyhow::Error::msg)?;
    tracing::info!(interval = ?feeds_update, air_gapped, "vulnerability database updates configured");
    // Air-gapped: no schedule, so no request reaches the listing; only a bundle import adds a DB.
    let feeds_source = (!air_gapped)
        .then(feeds::Source::from_env)
        .transpose()
        .map_err(anyhow::Error::msg)?;
    let enrichment_update = enrichment::interval_from_env().map_err(anyhow::Error::msg)?;
    let osv = enrichment::osv_settings_from_env().map_err(anyhow::Error::msg)?;
    tracing::info!(interval = ?enrichment_update, air_gapped, osv_mode = osv.mode.name(), osv_excluded_prefixes = osv.exclude.len(), "KEV, EPSS, CVE List, OSV and end-of-life enrichment configured");
    // Air-gapped: no schedule, so no request reaches any enrichment source; only a bundle import adds a snapshot.
    let osv_mode = osv.mode;
    let enrichment_source = (!air_gapped)
        .then(|| enrichment::Source::from_env(osv))
        .transpose()
        .map_err(anyhow::Error::msg)?;
    let enrichment = enrichment::Enrichment::new(pool.clone());
    let reenumerate = inventory::interval_from_env().map_err(anyhow::Error::msg)?;
    tracing::info!(interval = ?reenumerate, "re-enumeration configured");
    let thresholds = posture::freshness::Thresholds::from_env().map_err(anyhow::Error::msg)?;
    tracing::info!(
        ?thresholds,
        air_gapped,
        "feed freshness thresholds configured"
    );
    let graph_check = graph::interval_from_env().map_err(anyhow::Error::msg)?;
    tracing::info!(interval = ?graph_check, "graph check configured");
    let mut workers = riverqueue::Workers::new();
    workers.add(inventory::Enumerator::new(inventory.clone()))?;
    workers.add(inventory::Reenumerator::new(inventory.store.clone()))?;
    workers.add(inventory::Generator::new(
        inventory.clone(),
        syft.clone(),
        syft_timeout,
    ))?;
    workers.add(inventory::SignatureChecker::new(signatures.clone()))?;
    workers.add(scan::Scanner::new(
        pool.clone(),
        store.clone(),
        feeds.clone(),
        grype,
        osv_mode,
    ))?;
    workers.add(license::Evaluator::new(inventory.clone(), grant.clone()))?;
    workers.add(license::apply::Applier::new(pool.clone()))?;
    let queue = riverqueue::Client::builder(postgres::queue_database(pool.clone())?)
        .workers(workers)
        .queue(
            inventory::QUEUE,
            riverqueue::QueueConfig::new(INVENTORY_WORKERS),
        )
        .queue(
            inventory::SBOM_QUEUE,
            riverqueue::QueueConfig::new(sbom_workers),
        )
        .queue(scan::QUEUE, riverqueue::QueueConfig::new(scan_workers))
        .queue(
            inventory::SIGNATURE_QUEUE,
            riverqueue::QueueConfig::new(inventory::SIGNATURE_WORKERS),
        )
        .queue(
            license::QUEUE,
            riverqueue::QueueConfig::new(license::WORKERS),
        )
        .queue(
            license::apply::QUEUE,
            riverqueue::QueueConfig::new(license::apply::WORKERS),
        )
        .periodic_job(inventory::periodic_job(reenumerate)?)
        .maintenance(riverqueue::MaintenanceConfig::default().with_rescue_after(RESCUE_AFTER))
        .build()
        .context("job queue")?;
    inventory::sweep_run_folders(&std::env::temp_dir());
    tools::sweep(&std::env::temp_dir(), inventory::UPLOAD_FOLDER);
    tools::sweep(&std::env::temp_dir(), scan::RUN_FOLDER);
    tools::sweep(&std::env::temp_dir(), license::RUN_FOLDER);
    inventory::sweep_signature_folders(&std::env::temp_dir());
    tools::sweep(&std::env::temp_dir(), enrichment::SCRATCH_PREFIX);
    tools::sweep(&std::env::temp_dir(), print::RUN_FOLDER);
    let mut jobs = queue.start().context("starting the job queue")?;
    tokio::spawn(signatures.clone().sync_helm(queue.clone()));
    tokio::spawn(scan::enqueue_missing(pool.clone(), queue.clone()));
    tokio::spawn(license::enqueue_missing(pool.clone(), queue.clone()));
    tokio::spawn(license::apply::enqueue_left(pool.clone(), queue.clone()));
    tokio::spawn(inventory::index_missing_keys(pool.clone(), store.clone()));
    let cgroup = tools::memory::Cgroup::from_env();
    tokio::spawn(feeds.clone().follow_github_ids(cgroup));
    if let Some(source) = feeds_source {
        tokio::spawn(feeds.clone().update_every(source, feeds_update));
    }
    if let Some(source) = enrichment_source {
        tokio::spawn(enrichment.clone().update_every(source, enrichment_update));
    }
    let reeval = reeval::Reeval::new(pool.clone(), feeds.clone(), queue.clone());
    tokio::spawn(reeval.follow());
    tokio::spawn(graph::Graph::new(pool.clone()).follow(graph_check));
    tokio::spawn(scan::follow_osv(pool.clone(), osv_mode));
    let posture = posture::Posture::new(
        pool.clone(),
        feeds.clone(),
        enrichment.clone(),
        reenumerate,
        agent_settings.clone(),
        thresholds,
        osv_mode,
    );
    let software = inventory::Software::new(
        pool.clone(),
        queue.clone(),
        feeds.clone(),
        enrichment.clone(),
        reenumerate,
        &agent_settings,
        &thresholds,
    );
    let latency = blastradius::Latency::default();
    let blast_radius = blastradius::BlastRadius::new(
        pool.clone(),
        posture.clone(),
        feeds.clone(),
        software.clone(),
        latency.clone(),
    );
    let uploads = inventory::Uploads::new(
        inventory.clone(),
        queue.clone(),
        (syft, syft_timeout),
        grant,
        upload_limit,
    );
    let typst = tools::program_from_env("typst", "SUPPLY_CHAIN_TEST_TYPST");
    let exports = exports::Exports::new(
        pool.clone(),
        store.clone(),
        blast_radius.clone(),
        posture.clone(),
        software.clone(),
        print::Printer::new(typst),
    );
    let api = httpapi::Api {
        readiness: health::Readiness::new(
            pool.clone(),
            store.clone(),
            format!("{}:{}", database.host, database.port),
            postgres::compiled_schema_version(),
        ),
        air_gapped,
        agent_address: instance::agent_address_from_env(),
        auth: auth::Auth::new(auth_config, pool.clone()).context("OIDC client")?,
        preferences: preferences::Store::new(pool.clone()),
        ledger: evidence::Ledger::new(pool.clone(), seal),
        bundles: feeds::bundle::Importer::from_env(feeds.clone(), enrichment)
            .map_err(anyhow::Error::msg)?,
        uploads,
        blast_radius,
        exports,
        posture,
        issues: posture::Issues::new(pool.clone()),
        triage: triage::Triage::new(pool.clone(), store.clone()),
        software,
        storage: health::Storage::new(
            pool,
            capacity,
            storage.warn_percent,
            checkpoint_failure,
            latency,
        ),
        agents,
        inventory,
        signatures,
        queue,
    };
    let policies = auth::rbac::Policies::generated().context("RBAC policy table")?;
    // TODO(Story 9.5): read the first `x-supply-chain-role-setting` from the settings.
    let role_settings = auth::rbac::RoleSettings::default();

    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding {listen}"))?;
    tracing::info!(addr = %listen, web_root = %web_root.display(), air_gapped = api.air_gapped, "control plane listening");
    let app = httpapi::router(&web_root, api, policies, role_settings)
        .into_make_service_with_connect_info::<SocketAddr>();
    let served = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            let _ = stop.send(true);
        })
        .await
        .context("serving HTTP");
    // Kubernetes kills the Pod 30 s after SIGTERM: running jobs stop now (Syft is killed) and resume
    // later, while the agent port drains within its own limit (DW-118).
    let (drained, stopped) = tokio::join!(agent_port, jobs.stop_and_cancel());
    if let Err(error) = drained {
        tracing::warn!(%error, "the agent port task ended abnormally");
    }
    stopped.context("stopping the job queue")?;
    served
}

/// The Kubernetes client that reads the database volume claim; none when no configuration exists
/// (the storage health then reports the volume size as not readable).
async fn kube_client() -> Option<kube::Client> {
    match kube::Client::try_default().await {
        Ok(client) => Some(client),
        Err(error) => {
            tracing::warn!(%error, "no Kubernetes client: the database volume size is not readable");
            None
        }
    }
}

/// Resolves on Ctrl-C or SIGTERM, so Kubernetes can stop the Pod cleanly.
async fn shutdown_signal() {
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::warn!(%error, "SIGTERM handler unavailable");
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = terminate => {}
    }
}
