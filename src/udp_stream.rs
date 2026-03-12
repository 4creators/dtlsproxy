
// SPDX-License-Identifier: MIT
// Copyright © 2026 Jacek Błaszczyński

// UDP socket wrapper that implements Read + Write for use with OpenSSL's SslStream.
//
// Rust's std::net::UdpSocket doesn't implement std::io::Read / Write,
// but OpenSSL's DTLS requires a stream-like interface. This wrapper
// bridges the gap by using send/recv on a connected UDP socket.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, UdpSocket};

/// A connected UDP socket that implements `Read` and `Write`.
///
/// The socket must be connected (via `UdpSocket::connect`) before wrapping,
/// so that `send`/`recv` can be used instead of `send_to`/`recv_from`.
#[derive(Debug)]
pub struct UdpStream {
    socket: UdpSocket,
}

impl UdpStream {
    /// Wrap an already-connected `UdpSocket`.
    pub fn new(socket: UdpSocket) -> Self {
        UdpStream { socket }
    }

    /// Bind a new socket and connect it to the given address, returning a `UdpStream`.
    pub fn connect(addr: &str) -> io::Result<Self> {
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.connect(addr)?;
        Ok(UdpStream { socket })
    }

    /// Get a reference to the inner socket.
    pub fn get_ref(&self) -> &UdpSocket {
        &self.socket
    }

    /// Try to clone the underlying socket.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(UdpStream {
            socket: self.socket.try_clone()?,
        })
    }

    /// Get the peer address.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.socket.peer_addr()
    }

    /// Set read timeout.
    pub fn set_read_timeout(&self, dur: Option<std::time::Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(dur)
    }
}

impl Read for UdpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.recv(buf)
    }
}

impl Write for UdpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket.send(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
