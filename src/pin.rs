use rustls::{
    ClientConfig, DigitallySignedStruct, Error, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{ring, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use std::sync::{Arc, Mutex};
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

/// Pinned leaf DER; with a capture slot it records the leaf and aborts the handshake instead.
#[derive(Debug)]
struct AppliancePin(Vec<u8>, Option<Arc<Mutex<Vec<u8>>>>);
impl ServerCertVerifier for AppliancePin {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if let Some(seen) = &self.1 {
            *seen.lock().unwrap() = end.to_vec();
            return Err(Error::General("Certificate captured".into()));
        }
        if self.0.as_slice() != end.as_ref() {
            return Err(Error::General("Appliance certificate changed".into()));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            msg,
            cert,
            sig,
            &ring::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            msg,
            cert,
            sig,
            &ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
fn build(verifier: AppliancePin) -> Result<ClientConfig, String> {
    Ok(
        ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth(),
    )
}
pub fn config(pin: Vec<u8>) -> Result<ClientConfig, String> {
    build(AppliancePin(pin, None))
}
/// Reads the server's leaf certificate. The handshake is aborted after the
/// certificate arrives, so no application data is ever sent.
pub fn probe(origin: &reqwest::Url) -> Result<Vec<u8>, String> {
    use std::{net::TcpStream, time::Duration};
    let host = origin.host_str().ok_or("Missing host")?;
    let name = ServerName::try_from(host.trim_matches(['[', ']']).to_owned())
        .map_err(|e| e.to_string())?;
    let addr = *origin
        .socket_addrs(|| None)
        .map_err(|e| e.to_string())?
        .first()
        .ok_or(tr("Unresolved host"))?;
    let mut sock =
        TcpStream::connect_timeout(&addr, Duration::from_secs(10)).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .and_then(|()| sock.set_write_timeout(Some(Duration::from_secs(10))))
        .map_err(|e| e.to_string())?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut tls = rustls::ClientConnection::new(
        Arc::new(build(AppliancePin(Vec::new(), Some(seen.clone())))?),
        name,
    )
    .map_err(|e| e.to_string())?;
    while tls.is_handshaking() {
        if tls.complete_io(&mut sock).is_err() {
            break;
        }
    }
    let der = std::mem::take(&mut *seen.lock().unwrap());
    if der.is_empty() {
        return Err(tr("The appliance sent no certificate.").into());
    }
    Ok(der)
}
pub fn fingerprint(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}
/// PEM text is a CA bundle for root trust; anything else is an exact DER leaf pin.
pub fn is_pem(bytes: &[u8]) -> bool {
    bytes.trim_ascii_start().starts_with(b"-----BEGIN")
}

#[cfg(test)]
mod tests {
    #[test]
    fn fingerprint_and_format_detection() {
        assert!(super::fingerprint(b"abc").starts_with("BA:78:16:BF:"));
        assert!(super::fingerprint(b"abc").ends_with(":15:AD"));
        assert!(super::is_pem(b"
-----BEGIN CERTIFICATE-----
"));
        assert!(!super::is_pem(&[0x30, 0x82, 0x01, 0x0a]));
    }
    #[test]
    fn probe_sends_only_a_tls_hello() {
        use std::io::Read;
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}", server.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let mut first = [0u8; 1];
            server.accept().unwrap().0.read_exact(&mut first).unwrap();
            first[0]
        });
        assert!(super::probe(&url.parse().unwrap()).is_err());
        assert_eq!(handle.join().unwrap(), 0x16, "TLS handshake record");
    }
}
