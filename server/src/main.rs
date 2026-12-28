//! Collects alerts from PIDboss sensors and shows them in a web portal.

mod actions;
mod admin;
mod attack;
mod maker;
mod own;
mod rules;
mod store;
mod trial;
mod web;

use anyhow::{bail, Context, Result};
use axum_server::tls_rustls::RustlsConfig;
use axum_server::Handle;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use store::Store;

const USAGE: &str = "\
PIDboss server (alpha)

Usage: edr-server --data <folder> --agents <ip:port> --portal <ip:port>
                  [--address <host:port>] [--rules <folder>]

  --data      where the database, certificate and setup code are kept
  --agents    where machines report to. Encrypted.
  --portal    where people look. Not encrypted by itself, so only this machine
              or a Tailscale address is allowed.
  --address   how machines reach --agents, if that differs
  --rules     holds the folders rules and rules-trial. With it, the portal
              decides which rules machines run";

struct Options {
    data: PathBuf,
    agents: SocketAddr,
    portal: SocketAddr,
    address: String,
    rules: Option<PathBuf>,
}

fn options() -> Result<Options> {
    let (mut data, mut agents, mut portal, mut address, mut rules) = (None, None, None, None, None);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let slot = match arg.as_str() {
            "--data" => &mut data,
            "--agents" => &mut agents,
            "--portal" => &mut portal,
            "--address" => &mut address,
            "--rules" => &mut rules,
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other => bail!("unknown option {other}\n\n{USAGE}"),
        };
        *slot = Some(args.next().with_context(|| format!("{arg} needs a value"))?);
    }
    let agents = agents.context(USAGE)?;
    let portal: SocketAddr = portal.context(USAGE)?.parse().context("--portal must be ip:port")?;
    if !is_private_path(portal.ip()) {
        bail!("--portal must be this machine (127.0.0.1) or its Tailscale address, because passwords travel over it");
    }
    Ok(Options {
        data: data.context(USAGE)?.into(),
        address: address.unwrap_or_else(|| agents.clone()),
        agents: agents.parse().context("--agents must be ip:port")?,
        portal,
        rules: rules.map(PathBuf::from),
    })
}

/// Traffic to these addresses never crosses a network unencrypted.
fn is_private_path(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback() || (ip.octets()[0] == 100 && ip.octets()[1] & 0xC0 == 64),
        IpAddr::V6(ip) => ip.is_loopback() || ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

/// Creates a file that only we can read.
fn write_private(path: &Path, text: &str) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).with_context(|| format!("creating {}", path.display()))?;
    std::io::Write::write_all(&mut file, text.as_bytes())?;
    Ok(())
}

/// Our certificate and key as PEM, made on first use. Agents are given this
/// exact certificate when they join and accept no other.
fn identity(data: &Path, address: &str) -> Result<(String, String, Vec<u8>)> {
    let (cert_path, key_path) = (data.join("certificate.pem"), data.join("key.pem"));
    if !cert_path.exists() {
        let host = address.rsplit_once(':').context("--address must be host:port")?.0;
        let host = host.trim_matches(['[', ']']).to_string();
        let made = rcgen::generate_simple_self_signed(vec![host])?;
        write_private(&key_path, &made.signing_key.serialize_pem())?;
        write_private(&cert_path, &made.cert.pem())?;
    }
    let (cert, key) = (fs::read_to_string(&cert_path)?, fs::read_to_string(&key_path)?);
    let body: String = cert.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = base64::Engine::decode(&base64::prelude::BASE64_STANDARD, body)?;
    Ok((cert, key, der))
}

#[tokio::main]
async fn main() -> Result<()> {
    let options = options()?;
    rustls::crypto::aws_lc_rs::default_provider().install_default().ok();
    fs::create_dir_all(&options.data)?;
    #[cfg(unix)]
    fs::set_permissions(&options.data, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;

    let (cert, key, certificate) = identity(&options.data, &options.address)?;
    let store = Store::open(&options.data.join("edr.db"))?;
    let setup_code = options.data.join("setup-code");
    if !store.has_password()? {
        if !setup_code.exists() {
            write_private(&setup_code, &format!("{}\n", &store::secret()[..20]))?;
        }
        println!("No password yet. The setup code is in {}", setup_code.display());
    }
    let catalog = match &options.rules {
        Some(folder) => rules::Catalog::load(folder)?,
        None => rules::Catalog::default(),
    };
    let app = Arc::new(web::App {
        store,
        delivered: catalog,
        catalog: Default::default(),
        bundle: Default::default(),
        setup_code,
        address: options.address.clone(),
        certificate,
        failures: Default::default(),
        ordered: Default::default(),
    });
    app.reload_rules()?;
    println!("{} rules known", app.catalog().rules.len());

    let handle = Handle::new();
    let stopper = handle.clone();
    tokio::spawn(async move {
        stop_signal().await;
        stopper.graceful_shutdown(Some(Duration::from_secs(5)));
    });
    println!("Machines report to https://{}", options.address);
    println!("Portal: http://{}", options.portal);
    let tls = RustlsConfig::from_pem(cert.into_bytes(), key.into_bytes()).await?;
    let agents = axum_server::bind_rustls(options.agents, tls)
        .handle(handle.clone())
        .serve(web::agents(app.clone()).into_make_service());
    let portal = axum_server::bind(options.portal)
        .handle(handle)
        .serve(web::portal(app).into_make_service());
    tokio::try_join!(agents, portal).context("serving")?;
    Ok(())
}

async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    tokio::signal::ctrl_c().await.ok();
}

#[cfg(test)]
mod tests {
    use super::is_private_path;

    #[test]
    fn portal_is_limited_to_safe_addresses() {
        for ip in ["127.0.0.1", "::1", "100.84.2.1", "100.64.0.1", "100.127.255.1"] {
            assert!(is_private_path(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["0.0.0.0", "192.168.1.2", "100.128.0.1", "100.63.0.1", "8.8.8.8", "::"] {
            assert!(!is_private_path(ip.parse().unwrap()), "{ip}");
        }
    }
}
