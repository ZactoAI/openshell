// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Client certificates forwarded by a reverse proxy that terminates TLS.
//!
//! The proxy verifies the client's certificate during its own handshake and
//! passes it in `x-forwarded-client-cert` as `Cert="<URL-encoded PEM>"`, the
//! form Envoy's `forward_client_cert_details` produces. The header is honored
//! only on connections from a configured proxy address, and the certificate
//! must chain to the gateway's client CA.

use crate::auth::audit::ConnectionSource;
use openshell_core::{Error, Result};
use rustls::pki_types::{CertificateDer, UnixTime, pem::PemObject};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

pub const HEADER: &str = "x-forwarded-client-cert";

/// Largest header value accepted: a certificate chain, URL-encoded.
const MAX_HEADER_BYTES: usize = 64 * 1024;

pub struct ForwardedClientCerts {
    proxies: Vec<IpAddr>,
    verifier: Arc<dyn ClientCertVerifier>,
}

impl std::fmt::Debug for ForwardedClientCerts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardedClientCerts")
            .field("proxies", &self.proxies)
            .finish_non_exhaustive()
    }
}

impl ForwardedClientCerts {
    pub fn load(proxies: &[IpAddr], client_ca: &Path) -> Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(client_ca)
            .map_err(|e| Error::tls(format!("failed to read client CA: {e}")))?
        {
            let cert = cert.map_err(|e| Error::tls(format!("failed to parse client CA: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| Error::tls(format!("failed to add CA certificate: {e}")))?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            openshell_crypto::tls::configuration_provider(),
        )
        .build()
        .map_err(|e| Error::tls(format!("failed to build client verifier: {e}")))?;
        Ok(Self {
            proxies: proxies.iter().map(IpAddr::to_canonical).collect(),
            verifier,
        })
    }

    /// Whether a connection comes straight from a trusted proxy.
    pub fn trusts(&self, source: Option<ConnectionSource>) -> bool {
        matches!(source, Some(ConnectionSource::Peer(addr))
            if self.proxies.contains(&addr.ip().to_canonical()))
    }

    /// The leaf certificate in a forwarded header, once it chains to the client CA.
    pub fn verify(&self, value: &http::HeaderValue) -> std::result::Result<Vec<u8>, String> {
        if value.len() > MAX_HEADER_BYTES {
            return Err("forwarded client certificate is too large".into());
        }
        let value = value
            .to_str()
            .map_err(|_| "forwarded client certificate is not ASCII".to_string())?;
        let pem = cert_element(value)?;
        let pem = percent_encoding::percent_decode_str(pem)
            .decode_utf8()
            .map_err(|_| "forwarded client certificate is not URL-encoded UTF-8".to_string())?;
        let mut chain = CertificateDer::pem_slice_iter(pem.as_bytes());
        let leaf = chain
            .next()
            .ok_or_else(|| "forwarded client certificate holds no certificate".to_string())?
            .map_err(|e| format!("forwarded client certificate is not PEM: {e}"))?;
        let intermediates = chain
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| format!("forwarded client certificate is not PEM: {e}"))?;
        self.verifier
            .verify_client_cert(&leaf, &intermediates, UnixTime::now())
            .map_err(|e| format!("forwarded client certificate is not trusted: {e}"))?;
        Ok(leaf.as_ref().to_vec())
    }
}

/// The `Cert` value of a single-proxy header. Several elements mean several
/// proxies, which this gateway does not trust.
fn cert_element(value: &str) -> std::result::Result<&str, String> {
    if value.contains(',') {
        return Err("forwarded client certificate names more than one proxy".into());
    }
    let mut cert = None;
    for pair in value.split(';') {
        let Some((key, val)) = pair.trim().split_once('=') else {
            continue;
        };
        if key.eq_ignore_ascii_case("cert") {
            if cert.is_some() {
                return Err("forwarded client certificate has more than one Cert".into());
            }
            cert = Some(
                val.strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .unwrap_or(val),
            );
        }
    }
    cert.filter(|c| !c.is_empty())
        .ok_or_else(|| "forwarded client certificate has no Cert".to_string())
}

/// A client CA with an operator certificate it signed and one it did not.
#[cfg(test)]
pub mod testing {
    use openshell_crypto::pki::{Certificate, KeyPair, generate_keypair, self_signed, signed_by};
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa};

    pub struct Pki {
        pub ca_path: tempfile::NamedTempFile,
        pub trusted_leaf: String,
        pub foreign_leaf: String,
    }

    fn ca() -> (Certificate, KeyPair) {
        let key = generate_keypair().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        (self_signed(params, &key).unwrap(), key)
    }

    fn leaf(ca: &Certificate, ca_key: &KeyPair) -> String {
        let key = generate_keypair().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, "alice");
        params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, "operator");
        signed_by(params, &key, ca, ca_key).unwrap().pem()
    }

    pub fn pki() -> Pki {
        let (ca_cert, ca_key) = ca();
        let (other, other_key) = ca();
        let ca_path = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(ca_path.path(), ca_cert.pem()).unwrap();
        Pki {
            trusted_leaf: leaf(&ca_cert, &ca_key),
            foreign_leaf: leaf(&other, &other_key),
            ca_path,
        }
    }

    pub fn header(pem: &str) -> http::HeaderValue {
        let escaped =
            percent_encoding::utf8_percent_encode(pem, percent_encoding::NON_ALPHANUMERIC);
        http::HeaderValue::from_str(&format!("Hash=abc;Cert=\"{escaped}\"")).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{header, pki};
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn a_forwarded_certificate_is_used_only_when_it_chains_to_the_client_ca() {
        let pki = pki();
        let certs =
            ForwardedClientCerts::load(&["10.0.0.2".parse().unwrap()], pki.ca_path.path()).unwrap();
        let der = certs.verify(&header(&pki.trusted_leaf)).unwrap();
        assert_eq!(
            der,
            CertificateDer::from_pem_slice(pki.trusted_leaf.as_bytes())
                .unwrap()
                .as_ref()
        );
        let refused = certs.verify(&header(&pki.foreign_leaf)).unwrap_err();
        assert!(refused.contains("not trusted"), "{refused}");
    }

    #[test]
    fn a_header_naming_several_proxies_or_no_certificate_is_refused() {
        let pki = pki();
        let certs =
            ForwardedClientCerts::load(&["10.0.0.2".parse().unwrap()], pki.ca_path.path()).unwrap();
        let two = http::HeaderValue::from_static("Cert=\"a\",Cert=\"b\"");
        assert!(
            certs
                .verify(&two)
                .unwrap_err()
                .contains("more than one proxy")
        );
        let none = http::HeaderValue::from_static("Hash=abc");
        assert!(certs.verify(&none).unwrap_err().contains("no Cert"));
    }

    #[test]
    fn only_a_direct_connection_from_a_trusted_proxy_may_forward() {
        let pki = pki();
        let certs =
            ForwardedClientCerts::load(&["10.0.0.2".parse().unwrap()], pki.ca_path.path()).unwrap();
        let peer = |a: &str| Some(ConnectionSource::Peer(a.parse::<SocketAddr>().unwrap()));
        assert!(certs.trusts(peer("10.0.0.2:5000")));
        assert!(certs.trusts(peer("[::ffff:10.0.0.2]:5000")));
        assert!(!certs.trusts(peer("10.0.0.3:5000")));
        assert!(!certs.trusts(Some(ConnectionSource::EdgeTunnel)));
        assert!(!certs.trusts(None));
    }
}
