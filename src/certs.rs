
// SPDX-License-Identifier: MIT
// Copyright © 2026 Jacek Błaszczyński

// Certificate management for the DTLS proxy.
//
// Handles generation and loading of CA certificates, leaf certificates,
// and full certificate chains for both self-generated and user-supplied identities.

use anyhow::{Context, Result};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage,
    SubjectAlternativeName, SubjectKeyIdentifier,
};
use openssl::x509::{X509Builder, X509NameBuilder, X509};
use std::fs;
use std::path::Path;

/// Holds the proxy's TLS identity: a leaf certificate, its private key,
/// and any intermediate/root certificates forming the chain.
pub struct ProxyIdentity {
    pub leaf_cert: X509,
    pub private_key: PKey<Private>,
    /// Intermediates in order (leaf-signer first), may include root.
    pub chain: Vec<X509>,
}

/// A CA certificate and its private key, used to sign leaf certificates.
pub struct CaIdentity {
    pub cert: X509,
    pub key: PKey<Private>,
}

/// Generate a self-signed CA certificate with an ECDSA P-256 key.
pub fn generate_ca() -> Result<CaIdentity> {
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;

    log::info!("Generating self-signed ECDSA P-256 CA certificate");

    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let ec_key = EcKey::generate(&group)?;
    let key = PKey::from_ec_key(ec_key)?;

    let mut name_builder = X509NameBuilder::new()?;
    name_builder.append_entry_by_text("CN", "DTLS Proxy CA")?;
    name_builder.append_entry_by_text("O", "DTLS Proxy")?;
    let name = name_builder.build();

    let mut builder = X509Builder::new()?;
    builder.set_version(2)?; // X509 v3
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(&key)?;

    // Serial number
    let mut serial = BigNum::new()?;
    serial.rand(128, openssl::bn::MsbOption::MAYBE_ZERO, false)?;
    let serial_asn1 = serial.to_asn1_integer()?;
    builder.set_serial_number(&serial_asn1)?;

    // Validity: 10 years
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(3650)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;

    // Extensions
    let basic_constraints = BasicConstraints::new().critical().ca().build()?;
    builder.append_extension(basic_constraints)?;

    let key_usage = KeyUsage::new()
        .critical()
        .key_cert_sign()
        .crl_sign()
        .build()?;
    builder.append_extension(key_usage)?;

    let subject_key_id = SubjectKeyIdentifier::new()
        .build(&builder.x509v3_context(None, None))?;
    builder.append_extension(subject_key_id)?;

    builder.sign(&key, MessageDigest::sha256())?;
    let cert = builder.build();

    log::info!("CA certificate generated: CN=DTLS Proxy CA");

    Ok(CaIdentity { cert, key })
}

/// Generate a leaf certificate signed by the given CA.
///
/// The leaf certificate includes both TLS server and client extended key usages,
/// along with a Subject Alternative Name matching `subject_name`.
pub fn generate_leaf_cert(ca: &CaIdentity, subject_name: &str) -> Result<ProxyIdentity> {
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;

    log::info!("Generating leaf certificate for '{}'", subject_name);

    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let ec_key = EcKey::generate(&group)?;
    let key = PKey::from_ec_key(ec_key)?;

    let mut name_builder = X509NameBuilder::new()?;
    name_builder.append_entry_by_text("CN", subject_name)?;
    let name = name_builder.build();

    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(ca.cert.subject_name())?;
    builder.set_pubkey(&key)?;

    let mut serial = BigNum::new()?;
    serial.rand(128, openssl::bn::MsbOption::MAYBE_ZERO, false)?;
    let serial_asn1 = serial.to_asn1_integer()?;
    builder.set_serial_number(&serial_asn1)?;

    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(365)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;

    // Basic constraints: not a CA
    let basic_constraints = BasicConstraints::new().build()?;
    builder.append_extension(basic_constraints)?;

    // Key usage
    let key_usage = KeyUsage::new()
        .critical()
        .digital_signature()
        .key_encipherment()
        .build()?;
    builder.append_extension(key_usage)?;

    // Extended key usage: server + client auth
    let ext_key_usage = ExtendedKeyUsage::new()
        .server_auth()
        .client_auth()
        .build()?;
    builder.append_extension(ext_key_usage)?;

    // Subject Alternative Name
    let san = SubjectAlternativeName::new()
        .dns(subject_name)
        .ip(subject_name) // in case it's an IP address
        .build(&builder.x509v3_context(Some(&ca.cert), None))?;
    builder.append_extension(san)?;

    // Authority Key Identifier
    let auth_key_id = AuthorityKeyIdentifier::new()
        .keyid(false)
        .issuer(false)
        .build(&builder.x509v3_context(Some(&ca.cert), None))?;
    builder.append_extension(auth_key_id)?;

    let subject_key_id = SubjectKeyIdentifier::new()
        .build(&builder.x509v3_context(Some(&ca.cert), None))?;
    builder.append_extension(subject_key_id)?;

    // Sign with CA key
    builder.sign(&ca.key, MessageDigest::sha256())?;
    let cert = builder.build();

    Ok(ProxyIdentity {
        leaf_cert: cert,
        private_key: key,
        chain: vec![ca.cert.clone()],
    })
}

/// Load a pre-existing leaf certificate, private key, and optional chain bundle from files.
///
/// The chain file should be a PEM bundle containing intermediate and root certificates
/// in order from leaf-signer to root.
pub fn load_identity_from_files(
    cert_path: &Path,
    key_path: &Path,
    chain_path: Option<&Path>,
) -> Result<ProxyIdentity> {
    log::info!("Loading identity from {:?} / {:?}", cert_path, key_path);

    let cert_pem = fs::read(cert_path)
        .with_context(|| format!("Failed to read certificate file: {:?}", cert_path))?;
    let key_pem = fs::read(key_path)
        .with_context(|| format!("Failed to read key file: {:?}", key_path))?;

    let leaf_cert = X509::from_pem(&cert_pem)
        .with_context(|| "Failed to parse leaf certificate PEM")?;
    let private_key = PKey::private_key_from_pem(&key_pem)
        .with_context(|| "Failed to parse private key PEM")?;

    let chain = if let Some(cp) = chain_path {
        log::info!("Loading certificate chain from {:?}", cp);
        let chain_pem = fs::read(cp)
            .with_context(|| format!("Failed to read chain file: {:?}", cp))?;
        X509::stack_from_pem(&chain_pem)
            .with_context(|| "Failed to parse chain PEM bundle")?
    } else {
        Vec::new()
    };

    log::info!(
        "Loaded identity: subject={}, chain length={}",
        leaf_cert.subject_name()
            .entries()
            .next()
            .map(|e| String::from_utf8_lossy(e.data().as_slice()).to_string())
            .unwrap_or_else(|| "<unknown>".into()),
        chain.len()
    );

    Ok(ProxyIdentity {
        leaf_cert,
        private_key,
        chain,
    })
}

/// Load an existing CA certificate and key from PEM files.
pub fn load_ca_from_files(cert_path: &Path, key_path: &Path) -> Result<CaIdentity> {
    log::info!("Loading CA from {:?} / {:?}", cert_path, key_path);

    let cert_pem = fs::read(cert_path)
        .with_context(|| format!("Failed to read CA cert: {:?}", cert_path))?;
    let key_pem = fs::read(key_path)
        .with_context(|| format!("Failed to read CA key: {:?}", key_path))?;

    let cert = X509::from_pem(&cert_pem)?;
    let key = PKey::private_key_from_pem(&key_pem)?;

    Ok(CaIdentity { cert, key })
}

/// Save a generated CA certificate and key to files for users to import into trust stores.
pub fn save_ca_to_files(ca: &CaIdentity, dir: &Path) -> Result<()> {
    let cert_path = dir.join("ca.crt");
    let key_path = dir.join("ca.key");

    fs::write(&cert_path, ca.cert.to_pem()?)
        .with_context(|| format!("Failed to write CA cert to {:?}", cert_path))?;
    fs::write(&key_path, ca.key.private_key_to_pem_pkcs8()?)
        .with_context(|| format!("Failed to write CA key to {:?}", key_path))?;

    log::info!("CA saved to {:?} and {:?}", cert_path, key_path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::x509::store::{X509Store, X509StoreBuilder};
    use openssl::x509::X509StoreContext;

    #[test]
    fn test_generate_ca_and_leaf() {
        let ca = generate_ca().expect("CA generation failed");

        // Verify CA is self-signed
        assert!(ca.cert.issued(&ca.cert).is_ok());

        // Generate leaf
        let identity =
            generate_leaf_cert(&ca, "test.example.com").expect("Leaf generation failed");

        // Verify leaf is signed by CA
        assert!(ca.cert.issued(&identity.leaf_cert).is_ok());

        // Verify via X509StoreContext
        let mut store_builder = X509StoreBuilder::new().unwrap();
        store_builder.add_cert(ca.cert.clone()).unwrap();
        let store: X509Store = store_builder.build();

        let chain = openssl::stack::Stack::new().unwrap();
        let mut ctx = X509StoreContext::new().unwrap();
        let valid = ctx
            .init(&store, &identity.leaf_cert, &chain, |c| c.verify_cert())
            .unwrap();
        assert!(valid, "Leaf certificate should verify against CA");
    }
}
