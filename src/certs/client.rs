use rustls::client::ClientConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
// use rustls_platform_verifier::ConfigVerifierExt;

use std::fmt;
use std::sync::Arc;

// ================================================================
// INSECURE LOCAL TLS VERIFIER
//
// Only for your current self-signed localhost server.
//
// rustls 0.23 requires the certificate verifier to also implement
// TLS 1.2/1.3 signature verification methods.
// ================================================================

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
    // fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
    //     rustls::crypto::aws_lc_rs::default_provider()
    //         .signature_verification_algorithms
    //         .supported_schemes()
    // }
}

impl fmt::Display for NoCertificateVerification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "certificate verification disabled")
    }
}

impl std::error::Error for NoCertificateVerification {}

// ================================================================
// TLS configuration
// ================================================================

pub fn build_tls_config(insecure: bool) -> Result<Arc<ClientConfig>, Box<dyn std::error::Error>> {
    if insecure {
        tracing::warn!("WARNING: TLS certificate verification is DISABLED");
        tracing::warn!("WARNING: --insecure is for local testing only");

        let config = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth();

        return Ok(Arc::new(config));
    }

    let mut roots = RootCertStore::empty();

    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();

    // let config = ClientConfig::with_platform_verifier() // requires rustls-platform-verifier = "0.7.0"
    //     .map_err(|error| io::Error::new(ErrorKind::Other, error))?;

    Ok(Arc::new(config))
}
