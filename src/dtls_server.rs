
// SPDX-License-Identifier: MIT
// Copyright © 2026 Jacek Błaszczyński

// DTLS server-side handler.
//
// Listens on a UDP socket and accepts incoming DTLS connections from clients,
// using the proxy's certificate identity (leaf + chain).

use crate::certs::ProxyIdentity;
use crate::udp_stream::UdpStream;
use anyhow::{Context, Result};
use openssl::ssl::{SslAcceptor, SslMethod, SslStream, SslVerifyMode};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;

/// Configured DTLS server listener that can accept incoming connections.
pub struct DtlsServer {
    socket: UdpSocket,
    acceptor: Arc<SslAcceptor>,
}

/// An established DTLS session from a client.
pub struct DtlsServerSession {
    pub stream: SslStream<UdpStream>,
    pub peer_addr: SocketAddr,
}

impl DtlsServer {
    /// Create a new DTLS server bound to `listen_addr` using the given identity.
    pub fn new(listen_addr: &str, identity: &ProxyIdentity) -> Result<Self> {
        log::info!("Setting up DTLS server on {}", listen_addr);

        let mut acceptor_builder = SslAcceptor::mozilla_intermediate(SslMethod::dtls())?;

        // Set leaf certificate
        acceptor_builder
            .set_certificate(&identity.leaf_cert)
            .context("Failed to set server certificate")?;

        // Set private key
        acceptor_builder
            .set_private_key(&identity.private_key)
            .context("Failed to set server private key")?;

        // Add chain certificates (intermediates and/or root)
        for chain_cert in &identity.chain {
            acceptor_builder
                .add_extra_chain_cert(chain_cert.clone())
                .context("Failed to add chain certificate")?;
        }

        // Check key-cert consistency
        acceptor_builder
            .check_private_key()
            .context("Certificate and private key do not match")?;

        // We don't require client certificates
        acceptor_builder.set_verify(SslVerifyMode::NONE);

        let acceptor = Arc::new(acceptor_builder.build());

        let socket = UdpSocket::bind(listen_addr)
            .with_context(|| format!("Failed to bind UDP socket on {}", listen_addr))?;

        log::info!("DTLS server listening on {}", listen_addr);

        Ok(DtlsServer { socket, acceptor })
    }

    /// Wait for and accept a single incoming DTLS connection.
    ///
    /// This performs the DTLS handshake and returns a session on success.
    /// This is a blocking call.
    pub fn accept(&self) -> Result<DtlsServerSession> {
        // Peek to discover the peer address
        let mut peek_buf = [0u8; 1];
        let (_, peer_addr) = self
            .socket
            .peek_from(&mut peek_buf)
            .context("Failed to peek incoming UDP datagram")?;

        log::info!("Incoming connection from {}", peer_addr);

        // Clone the listen socket and connect it to the peer for the DTLS session.
        // This gives us a connected UDP socket for OpenSSL to operate on.
        let session_socket = self
            .socket
            .try_clone()
            .context("Failed to clone listen socket for session")?;
        session_socket
            .connect(peer_addr)
            .context("Failed to connect session socket to peer")?;

        // Wrap in UdpStream for Read/Write trait support
        let udp_stream = UdpStream::new(session_socket);

        let stream = self
            .acceptor
            .accept(udp_stream)
            .map_err(|e| anyhow::anyhow!("DTLS handshake failed: {}", e))?;

        log::info!("DTLS handshake completed with {}", peer_addr);

        Ok(DtlsServerSession { stream, peer_addr })
    }
}

impl DtlsServerSession {
    /// Read decrypted data from the client.
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        use std::io::Read;
        let n = self
            .stream
            .read(buf)
            .context("Failed to read from DTLS client session")?;
        Ok(n)
    }

    /// Write data to the client (will be DTLS-encrypted).
    pub fn write(&mut self, data: &[u8]) -> Result<usize> {
        use std::io::Write;
        let n = self
            .stream
            .write(data)
            .context("Failed to write to DTLS client session")?;
        Ok(n)
    }
}
