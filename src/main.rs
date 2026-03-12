
// SPDX-License-Identifier: MIT
// Copyright © 2026 Jacek Błaszczyński

// CLI entry point for the DTLS MiTM proxy.
//
// Parses command-line arguments and starts the proxy with the appropriate
// certificate identity and target verification mode.

mod certs;
mod dtls_client;
mod dtls_server;
mod intercept;
mod proxy;
mod udp_stream;

use crate::certs::{generate_ca, generate_leaf_cert, load_ca_from_files, load_identity_from_files, save_ca_to_files};
use crate::dtls_client::TargetVerifyMode;
use crate::dtls_server::DtlsServer;
use crate::intercept::LoggingInterceptor;
use crate::proxy::{DtlsProxy, ProxyConfig};
use anyhow::{bail, Result};
use clap::Parser;
use std::path::{Path, PathBuf};

/// DTLS Man-in-the-Middle Proxy
///
/// Terminates incoming DTLS connections, inspects the plaintext traffic,
/// and re-encrypts/forwards to the real target server.
#[derive(Parser, Debug)]
#[command(name = "dtls-proxy", version, about)]
struct Cli {
    /// Local address to listen for incoming DTLS connections
    #[arg(short, long, default_value = "0.0.0.0:5684")]
    listen: String,

    /// Target DTLS server address (host:port) to forward traffic to
    #[arg(short, long)]
    target: String,

    // --- Certificate supply (mutually exclusive) ---

    /// Generate a fresh CA at startup and derive a leaf cert from it.
    /// The CA cert/key are saved to ./ca.crt and ./ca.key.
    #[arg(long, group = "cert_mode")]
    generate_ca: bool,

    /// Path to an existing CA certificate (PEM) for generating leaf certs.
    /// Must be used together with --ca-key.
    #[arg(long, requires = "ca_key", group = "cert_mode")]
    ca_cert: Option<PathBuf>,

    /// Path to the CA private key (PEM).
    #[arg(long, requires = "ca_cert")]
    ca_key: Option<PathBuf>,

    /// Path to a pre-existing leaf certificate (PEM).
    /// Must be used together with --key.
    #[arg(long, requires = "key", group = "cert_mode")]
    cert: Option<PathBuf>,

    /// Path to the leaf certificate's private key (PEM).
    #[arg(long, requires = "cert")]
    key: Option<PathBuf>,

    /// Path to a PEM bundle containing intermediate and root certificates (full chain).
    /// Used only with --cert/--key.
    #[arg(long, requires = "cert")]
    chain: Option<PathBuf>,

    // --- Target verification ---

    /// Skip certificate verification for the target server connection (insecure).
    #[arg(long)]
    insecure: bool,

    /// Path to a custom CA bundle (PEM) for verifying the target server.
    #[arg(long, conflicts_with = "insecure")]
    target_ca: Option<PathBuf>,

    // --- Logging ---

    /// Path to write intercepted data log.
    #[arg(long)]
    log_file: Option<PathBuf>,

    /// Subject name for generated leaf certificates.
    #[arg(long, default_value = "dtls-proxy")]
    subject: String,
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let cli = Cli::parse();

    log::info!("DTLS Proxy starting");
    log::info!("Listen: {}", cli.listen);
    log::info!("Target: {}", cli.target);

    // Build ProxyIdentity based on the certificate mode
    let identity = if cli.generate_ca {
        log::info!("Mode: generating fresh CA and leaf certificate");
        let ca = generate_ca()?;
        save_ca_to_files(&ca, Path::new("."))?;
        log::info!("CA saved to ./ca.crt and ./ca.key");
        generate_leaf_cert(&ca, &cli.subject)?
    } else if let (Some(ca_cert), Some(ca_key)) = (&cli.ca_cert, &cli.ca_key) {
        log::info!("Mode: loading existing CA and generating leaf certificate");
        let ca = load_ca_from_files(ca_cert, ca_key)?;
        generate_leaf_cert(&ca, &cli.subject)?
    } else if let (Some(cert), Some(key)) = (&cli.cert, &cli.key) {
        log::info!("Mode: using pre-existing leaf certificate");
        load_identity_from_files(cert, key, cli.chain.as_deref())?
    } else {
        // Default: generate CA
        log::info!("No certificate mode specified, generating fresh CA");
        let ca = generate_ca()?;
        save_ca_to_files(&ca, Path::new("."))?;
        log::info!("CA saved to ./ca.crt and ./ca.key");
        generate_leaf_cert(&ca, &cli.subject)?
    };

    // Configure target verification
    let verify_mode = if cli.insecure {
        TargetVerifyMode::Insecure
    } else if let Some(ca_path) = &cli.target_ca {
        TargetVerifyMode::CustomCa(ca_path.to_string_lossy().into_owned())
    } else {
        TargetVerifyMode::SystemDefault
    };

    // Create interceptor
    let interceptor = LoggingInterceptor::new(cli.log_file.as_deref())?;

    // Set up the DTLS server
    let server = DtlsServer::new(&cli.listen, &identity)?;

    // Build and run the proxy
    let config = ProxyConfig {
        target_addr: cli.target.clone(),
        verify_mode,
    };

    let proxy = DtlsProxy::new(server, config);

    log::info!("Proxy is ready, entering main loop");
    proxy.run(Box::new(interceptor))?;

    Ok(())
}
