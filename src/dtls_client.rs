
// SPDX-License-Identifier: MIT
// Copyright © 2026 Jacek Błaszczyński

// DTLS client-side handler.
//
// Establishes a DTLS connection to the real target server,
// with configurable certificate verification modes.

use crate::udp_stream::UdpStream;
use anyhow::{Context, Result};
use openssl::ssl::{SslConnector, SslMethod, SslStream, SslVerifyMode};
use std::path::Path;

/// Verification mode for the target server's certificate.
pub enum TargetVerifyMode {
    /// Use the system's default trust store.
    SystemDefault,
    /// Verify against a custom CA bundle (PEM file).
    CustomCa(String),
    /// Skip all certificate verification (insecure).
    Insecure,
}

/// An established DTLS session to the target server.
pub struct DtlsClientSession {
    pub stream: SslStream<UdpStream>,
}

/// Connect to a target DTLS server.
///
/// Creates a UDP socket, configures SSL verification, and performs the DTLS handshake.
pub fn connect_to_target(
    target_addr: &str,
    verify_mode: &TargetVerifyMode,
) -> Result<DtlsClientSession> {
    log::info!("Connecting to target DTLS server at {}", target_addr);

    let mut connector_builder = SslConnector::builder(SslMethod::dtls())?;

    match verify_mode {
        TargetVerifyMode::SystemDefault => {
            log::info!("Target verification: system default trust store");
        }
        TargetVerifyMode::CustomCa(ca_path) => {
            log::info!("Target verification: custom CA from {}", ca_path);
            connector_builder
                .set_ca_file(Path::new(ca_path))
                .with_context(|| format!("Failed to load target CA from {}", ca_path))?;
        }
        TargetVerifyMode::Insecure => {
            log::warn!("Target verification: DISABLED (insecure mode)");
            connector_builder.set_verify(SslVerifyMode::NONE);
        }
    }

    let connector = connector_builder.build();

    // Create a connected UdpStream to the target
    let udp_stream = UdpStream::connect(target_addr)
        .with_context(|| format!("Failed to connect UDP to {}", target_addr))?;

    // Extract the hostname for SNI (strip the port)
    let sni_host = target_addr
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(target_addr);

    // For insecure mode, use configure() to skip hostname verification too
    let stream = match verify_mode {
        TargetVerifyMode::Insecure => {
            let mut config = connector.configure()?;
            config.set_verify_hostname(false);
            config
                .connect(sni_host, udp_stream)
                .map_err(|e| anyhow::anyhow!("DTLS handshake with target failed: {}", e))?
        }
        _ => connector
            .connect(sni_host, udp_stream)
            .map_err(|e| anyhow::anyhow!("DTLS handshake with target failed: {}", e))?,
    };

    log::info!("DTLS connection established to target {}", target_addr);

    Ok(DtlsClientSession { stream })
}

impl DtlsClientSession {
    /// Read decrypted data from the target server.
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        use std::io::Read;
        let n = self
            .stream
            .read(buf)
            .context("Failed to read from DTLS target session")?;
        Ok(n)
    }

    /// Write data to the target server (will be DTLS-encrypted).
    pub fn write(&mut self, data: &[u8]) -> Result<usize> {
        use std::io::Write;
        let n = self
            .stream
            .write(data)
            .context("Failed to write to DTLS target session")?;
        Ok(n)
    }
}
