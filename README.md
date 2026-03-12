# DTLS Proxy

A DTLS Man-in-the-Middle (MiTM) proxy for traffic interception and inspection. This tool terminates incoming DTLS connections, inspects the plaintext traffic, and re-encrypts/forwards it to a target server.

## Features

- **DTLS Termination:** Fully terminates DTLS sessions from clients.
- **Traffic Interception:** Intercepts and logs bidirectional traffic (Client ↔ Proxy ↔ Target).
- **Flexible Certificate Management:**
  - Auto-generate a fresh CA and leaf certificates at startup.
  - Load existing CA certificates to derive leaf certificates.
  - Use pre-existing leaf certificates and private keys.
- **Configurable Target Verification:**
  - Verify target servers against system trust stores.
  - Use custom CA bundles for target verification.
  - Insecure mode to skip target certificate verification.
- **Multithreaded:** Handles multiple concurrent DTLS sessions.

## Architecture

- `src/main.rs`: CLI entry point and configuration parsing.
- `src/proxy.rs`: Main relay logic and session orchestration.
- `src/dtls_server.rs`: DTLS server implementation (listener).
- `src/dtls_client.rs`: DTLS client implementation (target connector).
- `src/intercept.rs`: Interception engine for logging/modifying traffic.
- `src/certs.rs`: Utilities for certificate generation and loading.
- `src/udp_stream.rs`: A wrapper for `UdpSocket` that implements `Read` and `Write` for use with OpenSSL.

## Installation

Ensure you have Rust and OpenSSL development headers installed.

```bash
cargo build --release
```

## Usage

### Basic Usage (Auto-generate CA)

Starts a proxy listening on port 5684 and forwarding to a target server. A fresh CA will be generated and saved to `ca.crt` and `ca.key`.

```bash
./target/release/dtls-proxy --target target.example.com:5684 --generate-ca
```

### Using an Existing CA

```bash
./target/release/dtls-proxy --target target.example.com:5684 --ca-cert my-ca.crt --ca-key my-ca.key
```

### Logging Traffic to a File

```bash
./target/release/dtls-proxy --target target.example.com:5684 --generate-ca --log-file intercept.log
```

### Full CLI Options

```text
Usage: dtls-proxy [OPTIONS] --target <TARGET>

Options:
  -l, --listen <LISTEN>        Local address to listen for incoming DTLS connections [default: 0.0.0.0:5684]
  -t, --target <TARGET>        Target DTLS server address (host:port) to forward traffic to
      --generate-ca            Generate a fresh CA at startup and derive a leaf cert from it
      --ca-cert <CA_CERT>      Path to an existing CA certificate (PEM) for generating leaf certs
      --ca-key <CA_KEY>        Path to the CA private key (PEM)
      --cert <CERT>            Path to a pre-existing leaf certificate (PEM)
      --key <KEY>              Path to the leaf certificate's private key (PEM)
      --chain <CHAIN>          Path to a PEM bundle containing intermediate and root certificates
      --insecure               Skip certificate verification for the target server connection (insecure)
      --target-ca <TARGET_CA>  Path to a custom CA bundle (PEM) for verifying the target server
      --log-file <LOG_FILE>    Path to write intercepted data log
      --subject <SUBJECT>      Subject name for generated leaf certificates [default: dtls-proxy]
  -h, --help                   Print help
  -V, --version                Print version
```

## Security Note

This tool is intended for security testing, debugging, and educational purposes. Intercepting encrypted traffic without authorization is illegal in many jurisdictions. Always ensure you have permission before using this tool on systems you do not own.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details (if applicable).
