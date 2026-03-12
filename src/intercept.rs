
// SPDX-License-Identifier: MIT
// Copyright © 2026 Jacek Błaszczyński

// Interception engine.
//
// Defines a trait for intercepting plaintext data flowing between the client and target,
// along with default implementations for logging and passthrough.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

/// Trait for intercepting decrypted data passing through the proxy.
///
/// Implementations can inspect, log, modify, or replace the data.
/// The returned `Vec<u8>` is what will actually be forwarded.
pub trait Interceptor: Send {
    /// Called when data flows from client → target server.
    fn on_client_data(&mut self, data: &[u8]) -> Vec<u8>;

    /// Called when data flows from target server → client.
    fn on_server_data(&mut self, data: &[u8]) -> Vec<u8>;
}

/// Interceptor that hex-dumps all traffic to stdout and optionally to a file.
pub struct LoggingInterceptor {
    log_file: Option<File>,
    packet_count: u64,
}

impl LoggingInterceptor {
    /// Create a new logging interceptor.
    ///
    /// If `log_path` is provided, intercepted data will also be written to that file.
    pub fn new(log_path: Option<&Path>) -> std::io::Result<Self> {
        let log_file = if let Some(path) = log_path {
            Some(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)?,
            )
        } else {
            None
        };

        Ok(LoggingInterceptor {
            log_file,
            packet_count: 0,
        })
    }

    fn log_data(&mut self, direction: &str, data: &[u8]) {
        self.packet_count += 1;
        let hex_dump = hex::encode(data);
        let header = format!(
            "\n=== Packet #{} | {} | {} bytes ===",
            self.packet_count,
            direction,
            data.len()
        );

        println!("{}", header);
        // Print hex dump in 32-byte lines
        for (i, chunk) in hex_dump.as_bytes().chunks(64).enumerate() {
            let offset = i * 32;
            let hex_line = std::str::from_utf8(chunk).unwrap_or("");
            let ascii: String = data
                .iter()
                .skip(offset)
                .take(32)
                .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
                .collect();
            println!("  {:04x}: {:<64}  {}", offset, hex_line, ascii);
        }

        if let Some(ref mut file) = self.log_file {
            let _ = writeln!(file, "{}", header);
            let _ = writeln!(file, "{}", hex_dump);
        }
    }
}

impl Interceptor for LoggingInterceptor {
    fn on_client_data(&mut self, data: &[u8]) -> Vec<u8> {
        self.log_data("CLIENT → SERVER", data);
        data.to_vec()
    }

    fn on_server_data(&mut self, data: &[u8]) -> Vec<u8> {
        self.log_data("SERVER → CLIENT", data);
        data.to_vec()
    }
}

/// Interceptor that forwards data without any modification or logging.
pub struct PassthroughInterceptor;

impl Interceptor for PassthroughInterceptor {
    fn on_client_data(&mut self, data: &[u8]) -> Vec<u8> {
        data.to_vec()
    }

    fn on_server_data(&mut self, data: &[u8]) -> Vec<u8> {
        data.to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_passthrough_interceptor() {
        let mut interceptor = PassthroughInterceptor;
        let data = b"Hello, DTLS!";

        let client_result = interceptor.on_client_data(data);
        assert_eq!(client_result, data.to_vec());

        let server_result = interceptor.on_server_data(data);
        assert_eq!(server_result, data.to_vec());
    }

    #[test]
    fn test_logging_interceptor_no_file() {
        let mut interceptor = LoggingInterceptor::new(None).unwrap();

        let data = b"Test data for logging";
        let result = interceptor.on_client_data(data);
        assert_eq!(result, data.to_vec());

        let result = interceptor.on_server_data(data);
        assert_eq!(result, data.to_vec());

        assert_eq!(interceptor.packet_count, 2);
    }

    #[test]
    fn test_logging_interceptor_with_file() {
        let tmp_path = std::env::temp_dir().join("dtls_proxy_test_log.txt");
        let mut interceptor = LoggingInterceptor::new(Some(&tmp_path)).unwrap();

        let data = b"File logging test";
        interceptor.on_client_data(data);
        interceptor.on_server_data(data);

        // Verify file was written
        let contents = std::fs::read_to_string(&tmp_path).unwrap();
        assert!(contents.contains("CLIENT → SERVER"));
        assert!(contents.contains("SERVER → CLIENT"));

        // Clean up
        let _ = std::fs::remove_file(&tmp_path);
    }
}
