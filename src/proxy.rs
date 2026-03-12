
// SPDX-License-Identifier: MIT
// Copyright © 2026 Jacek Błaszczyński

// Proxy orchestrator.
//
// Ties together the DTLS server, DTLS client, and interception engine
// into a bidirectional relay loop.

use crate::dtls_client::{self, DtlsClientSession, TargetVerifyMode};
use crate::dtls_server::{DtlsServer, DtlsServerSession};
use crate::intercept::Interceptor;
use anyhow::{Context, Result};
use std::io;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// Configuration for the proxy.
pub struct ProxyConfig {
    pub target_addr: String,
    pub verify_mode: TargetVerifyMode,
}

/// The main DTLS proxy that relays traffic between clients and the target server.
pub struct DtlsProxy {
    server: DtlsServer,
    config: Arc<ProxyConfig>,
}

impl DtlsProxy {
    /// Create a new DTLS proxy.
    pub fn new(server: DtlsServer, config: ProxyConfig) -> Self {
        DtlsProxy {
            server,
            config: Arc::new(config),
        }
    }

    /// Run the proxy, accepting connections and relaying traffic.
    ///
    /// For each incoming client connection, a new DTLS connection to the target
    /// is established and bidirectional relay begins.
    pub fn run(&self, interceptor: Box<dyn Interceptor>) -> Result<()> {
        let interceptor = Arc::new(Mutex::new(interceptor));

        log::info!("Proxy running, waiting for connections...");

        loop {
            match self.server.accept() {
                Ok(server_session) => {
                    let config = Arc::clone(&self.config);
                    let interceptor = Arc::clone(&interceptor);

                    log::info!(
                        "New session from {}, connecting to target {}",
                        server_session.peer_addr,
                        config.target_addr
                    );

                    // Handle each session in a new thread
                    thread::spawn(move || {
                        if let Err(e) =
                            Self::handle_session(server_session, &config, interceptor)
                        {
                            log::error!("Session error: {:#}", e);
                        }
                    });
                }
                Err(e) => {
                    log::error!("Failed to accept connection: {:#}", e);
                    // Brief pause before retrying
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }

    /// Handle a single proxy session: relay data bidirectionally.
    fn handle_session(
        mut server_session: DtlsServerSession,
        config: &ProxyConfig,
        interceptor: Arc<Mutex<Box<dyn Interceptor>>>,
    ) -> Result<()> {
        // Connect to the target server
        let mut client_session =
            dtls_client::connect_to_target(&config.target_addr, &config.verify_mode)
                .context("Failed to connect to target server")?;

        log::info!("Relay established: client ↔ proxy ↔ target");

        // Set read timeouts so we can check both directions
        // DTLS over UDP uses datagram semantics, so we use a polling approach
        // with timeouts to read from both sides.
        let timeout = Some(Duration::from_millis(100));

        let _ = server_session.stream.get_ref().set_read_timeout(timeout);
        let _ = client_session.stream.get_ref().set_read_timeout(timeout);

        let mut buf = [0u8; 65535];

        loop {
            // Client → Proxy → Target
            match server_session.read(&mut buf) {
                Ok(0) => {
                    log::info!("Client closed connection");
                    break;
                }
                Ok(n) => {
                    let data = &buf[..n];
                    let forwarded = {
                        let mut int = interceptor.lock().unwrap();
                        int.on_client_data(data)
                    };
                    client_session
                        .write(&forwarded)
                        .context("Failed to forward data to target")?;
                }
                Err(e) => {
                    // Check if it's a timeout (WouldBlock) — that's expected
                    if !is_would_block(&e) {
                        log::debug!("Client read error (may be normal): {}", e);
                    }
                }
            }

            // Target → Proxy → Client
            match client_session.read(&mut buf) {
                Ok(0) => {
                    log::info!("Target closed connection");
                    break;
                }
                Ok(n) => {
                    let data = &buf[..n];
                    let forwarded = {
                        let mut int = interceptor.lock().unwrap();
                        int.on_server_data(data)
                    };
                    server_session
                        .write(&forwarded)
                        .context("Failed to forward data to client")?;
                }
                Err(e) => {
                    if !is_would_block(&e) {
                        log::debug!("Target read error (may be normal): {}", e);
                    }
                }
            }
        }

        log::info!("Session ended");
        Ok(())
    }
}

/// Check if an anyhow error wraps a WouldBlock IO error.
fn is_would_block(e: &anyhow::Error) -> bool {
    if let Some(io_err) = e.downcast_ref::<io::Error>() {
        return io_err.kind() == io::ErrorKind::WouldBlock;
    }
    // Also check the openssl error, which may wrap a WouldBlock
    if let Some(ssl_err) = e.downcast_ref::<openssl::ssl::Error>() {
        if let Some(io_err) = ssl_err.io_error() {
            return io_err.kind() == io::ErrorKind::WouldBlock;
        }
    }
    false
}
