//! Server-side TLS.
//!
//! A server is configured from a PEM certificate chain, a PEM private key and
//! an ALPN list, and, when it asks for client certificates, the CA they must
//! chain to and the CRLs that revoke them.
//!
//! The configuration is replaceable while the server runs: every accepted
//! connection takes the one current when it arrives, so [`ServerTls::set`]
//! changes what new handshakes present and leaves open connections alone.

use std::sync::{Arc, Mutex, PoisonError, RwLock};

use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer,
};
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::{RootCertStore, ServerConfig};

use crate::Error;
use crate::tls_profile::{self, TlsProfile};

/// What a TLS server is configured from.
#[derive(Clone, Default)]
pub struct ServerTlsMaterial {
    /// PEM certificate chain, leaf first.
    pub cert: Vec<u8>,
    /// PEM private key (PKCS#8, PKCS#1 or SEC1).
    pub key: Vec<u8>,
    /// Whether every connection must present a client certificate.
    pub request_cert: bool,
    /// PEM CA client certificates must chain to. Required with
    /// `request_cert`, and an error without it.
    pub client_ca: Vec<u8>,
    /// PEM CRLs client certificates are checked against.
    pub crl: Vec<u8>,
}

/// A change to a running server's [`ServerTlsMaterial`]. What is `None` keeps
/// its current value.
#[derive(Clone, Default)]
pub struct ServerTlsUpdate {
    /// PEM certificate chain, leaf first.
    pub cert: Option<Vec<u8>>,
    /// PEM private key.
    pub key: Option<Vec<u8>>,
    /// PEM CA client certificates must chain to.
    pub client_ca: Option<Vec<u8>>,
    /// PEM CRLs client certificates are checked against.
    pub crl: Option<Vec<u8>>,
}

/// A TLS server's current configuration, replaceable while it runs. Cheap to
/// clone: every clone is the same server.
#[derive(Clone)]
pub struct ServerTls {
    profile: TlsProfile,
    current: Arc<RwLock<TlsAcceptor>>,
    material: Arc<Mutex<ServerTlsMaterial>>,
    alpn: Arc<Vec<String>>,
}

impl ServerTls {
    /// A server presenting `material` under `profile`, advertising `alpn` in
    /// preference order. Built before the port is open, a bad certificate
    /// fails there rather than on every connection after.
    ///
    /// # Errors
    /// [`ErrorKind::Tls`](crate::ErrorKind::Tls) when the material is not usable.
    pub fn new(
        profile: TlsProfile,
        material: ServerTlsMaterial,
        alpn: &[&str],
    ) -> Result<Self, Error> {
        let alpn: Vec<String> = alpn.iter().map(ToString::to_string).collect();
        let acceptor = acceptor_for(profile, &material, &alpn)?;
        Ok(ServerTls {
            profile,
            current: Arc::new(RwLock::new(acceptor)),
            material: Arc::new(Mutex::new(material)),
            alpn: Arc::new(alpn),
        })
    }

    /// The acceptor for the connection arriving now.
    #[must_use]
    pub fn acceptor(&self) -> TlsAcceptor {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Replaces the configuration with `update` merged into it. What
    /// `update` leaves out keeps its current value. Checked before anything
    /// changes: on an error the server keeps serving what it had.
    ///
    /// # Errors
    /// [`ErrorKind::Tls`](crate::ErrorKind::Tls) when the result is not usable.
    pub fn set(&self, update: ServerTlsUpdate) -> Result<(), Error> {
        let mut material = self.material.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = material.clone();
        if let Some(cert) = update.cert {
            next.cert = cert;
        }
        if let Some(key) = update.key {
            next.key = key;
        }
        if let Some(ca) = update.client_ca {
            next.client_ca = ca;
        }
        if let Some(crl) = update.crl {
            next.crl = crl;
        }
        let acceptor = acceptor_for(self.profile, &next, &self.alpn)?;
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = acceptor;
        *material = next;
        Ok(())
    }
}

/// A server-side TLS acceptor for `material`, advertising `alpn`.
///
/// `aws_lc_rs` is selected explicitly: leaving the process-default crypto
/// provider ambiguous makes rustls panic at the first handshake, which is not
/// a failure mode worth inheriting.
fn acceptor_for(
    profile: TlsProfile,
    material: &ServerTlsMaterial,
    alpn: &[String],
) -> Result<TlsAcceptor, Error> {
    let certs = CertificateDer::pem_slice_iter(&material.cert)
        .collect::<Result<Vec<_>, _>>()
        .map_err(Error::tls)?;
    if certs.is_empty() {
        return Err(Error::tls("no certificates found in the PEM cert"));
    }
    let key = PrivateKeyDer::from_pem_slice(&material.key).map_err(Error::tls)?;
    let provider = tls_profile::provider(profile);
    // TLS 1.3 only: see `tls_profile`.
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(tls_profile::server_versions(profile))
        .map_err(Error::tls)?;
    let builder = if material.request_cert {
        builder.with_client_cert_verifier(client_verifier(material, provider)?)
    } else {
        // Without `request_cert` these would do nothing, and a server whose
        // operator believes it checks client certificates and does not is the
        // failure worth refusing.
        if !material.client_ca.is_empty() || !material.crl.is_empty() {
            return Err(Error::tls(
                "client_ca and crl verify client certificates, which a server asks for only with \
                 request_cert",
            ));
        }
        builder.with_no_client_auth()
    };
    // Refuses a key that does not belong to the certificate.
    let mut config = builder.with_single_cert(certs, key).map_err(Error::tls)?;
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Verifies client certificates against the server's `ca` and `crl`.
fn client_verifier(
    material: &ServerTlsMaterial,
    provider: Arc<tokio_rustls::rustls::crypto::CryptoProvider>,
) -> Result<Arc<dyn tokio_rustls::rustls::server::danger::ClientCertVerifier>, Error> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&material.client_ca) {
        roots.add(cert.map_err(Error::tls)?).map_err(Error::tls)?;
    }
    if roots.is_empty() {
        return Err(Error::tls(
            "request_cert needs a client_ca: the CA client certificates must chain to",
        ));
    }
    let crls = crls(&material.crl)?;
    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
        .with_crls(crls)
        .allow_unknown_revocation_status()
        .enforce_revocation_expiration()
        .build()
        .map_err(Error::tls)
}

/// The CRLs in a PEM `crl`. An empty value is none; a value with something in
/// it but no CRL is an error, so a typo does not silently disable revocation.
fn crls(pem: &[u8]) -> Result<Vec<CertificateRevocationListDer<'static>>, Error> {
    let crls = CertificateRevocationListDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(Error::tls)?;
    if crls.is_empty() && pem.iter().any(|b| !b.is_ascii_whitespace()) {
        return Err(Error::tls("crl holds no X509 CRL block"));
    }
    Ok(crls)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio_rustls::TlsConnector;
    use tokio_rustls::rustls::crypto::aws_lc_rs;
    use tokio_rustls::rustls::pki_types::ServerName;
    use tokio_rustls::rustls::{ClientConfig, NamedGroup, ProtocolVersion, version};

    use super::*;
    use crate::ClientIdentity;
    use crate::test_pki::Ca;

    /// A handshake between a server under `server` and a client under
    /// `client` offering `versions`; the version and key exchange agreed, or
    /// `None` when it failed.
    async fn handshake_with(
        ca: &Ca,
        server: TlsProfile,
        client: TlsProfile,
        versions: Option<&[&'static tokio_rustls::rustls::SupportedProtocolVersion]>,
    ) -> Option<(ProtocolVersion, NamedGroup)> {
        let leaf = ca.leaf(&["localhost"]);
        handshake_over(
            &leaf.cert_pem,
            &leaf.key_pem,
            ca.der.clone(),
            server,
            client,
            versions,
        )
        .await
    }

    /// [`handshake_with`] over a given leaf and authority.
    async fn handshake_over(
        cert_pem: &str,
        key_pem: &str,
        ca_der: tokio_rustls::rustls::pki_types::CertificateDer<'static>,
        server: TlsProfile,
        client: TlsProfile,
        versions: Option<&[&'static tokio_rustls::rustls::SupportedProtocolVersion]>,
    ) -> Option<(ProtocolVersion, NamedGroup)> {
        let material = ServerTlsMaterial {
            cert: cert_pem.as_bytes().to_vec(),
            key: key_pem.as_bytes().to_vec(),
            client_ca: Vec::new(),
            crl: Vec::new(),
            request_cert: false,
        };
        let acceptor = acceptor_for(server, &material, &[]).unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let accept = tokio::spawn(async move { acceptor.accept(server_io).await.is_ok() });
        let mut roots = RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let config = match versions {
            // A client pinned to some versions, under the default algorithms.
            Some(versions) => {
                ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                    .with_protocol_versions(versions)
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth()
            }
            None => crate::trust::client_config(
                client,
                Arc::new(roots),
                &[],
                &ClientIdentity::default(),
                &[],
            )
            .unwrap(),
        };
        let connected = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost").unwrap(), client_io)
            .await;
        let _ = accept.await;
        let tls = connected.ok()?;
        let session = tls.get_ref().1;
        Some((
            session.protocol_version()?,
            session.negotiated_key_exchange_group()?.name(),
        ))
    }

    async fn handshake(
        versions: &[&'static tokio_rustls::rustls::SupportedProtocolVersion],
    ) -> Option<ProtocolVersion> {
        let ca = Ca::new("Version CA");
        handshake_with(
            &ca,
            TlsProfile::Default,
            TlsProfile::Default,
            Some(versions),
        )
        .await
        .map(|(version, _)| version)
    }

    #[tokio::test]
    async fn the_cnsa_profile_negotiates_ml_kem_1024_and_refuses_the_rest() {
        let p384 = Ca::new_p384("CNSA CA");
        assert_eq!(
            handshake_with(&p384, TlsProfile::Cnsa2, TlsProfile::Cnsa2, None).await,
            Some((ProtocolVersion::TLSv1_3, NamedGroup::MLKEM1024))
        );
        // A default client never offers ML-KEM-1024 alone: no common group.
        assert_eq!(
            handshake_with(&p384, TlsProfile::Cnsa2, TlsProfile::Default, None).await,
            None
        );
        // A CNSA client refuses a P-256 certificate.
        let p256 = Ca::new("P-256 CA");
        assert_eq!(
            handshake_with(&p256, TlsProfile::Cnsa2, TlsProfile::Cnsa2, None).await,
            None
        );
        // Nor one a P-256 authority signed with SHA-384, a digest CNSA allows.
        let cert = include_str!("../testdata/p256sha384/localhost.pem");
        let key = include_str!("../testdata/p256sha384/localhost.key");
        let ca = rustls_pemfile_cert(include_str!("../testdata/p256sha384/ca.pem"));
        assert_eq!(
            handshake_over(
                cert,
                key,
                ca.clone(),
                TlsProfile::Cnsa2,
                TlsProfile::Cnsa2,
                None
            )
            .await,
            None
        );
        assert!(
            handshake_over(
                cert,
                key,
                ca,
                TlsProfile::Default,
                TlsProfile::Default,
                None
            )
            .await
            .is_some()
        );
        // The default profile still prefers the hybrid.
        assert_eq!(
            handshake_with(&p256, TlsProfile::Default, TlsProfile::Default, None).await,
            Some((ProtocolVersion::TLSv1_3, NamedGroup::X25519MLKEM768))
        );
    }

    /// An ML-DSA-87 authority and leaf: both profiles serve and verify
    /// them, `cnsa2` with ML-KEM-1024. The fixtures come from OpenSSL 3.5
    /// (`testdata/mldsa87/generate.sh`), so this is also interop.
    #[tokio::test]
    async fn an_ml_dsa_87_certificate_is_served_and_verified_under_both_profiles() {
        // Embedded at compile time: a test reads no file.
        let cert = include_str!("../testdata/mldsa87/localhost.pem").to_string();
        let key = include_str!("../testdata/mldsa87/localhost.key").to_string();
        let ca = rustls_pemfile_cert(include_str!("../testdata/mldsa87/ca.pem"));
        assert_eq!(
            handshake_over(
                &cert,
                &key,
                ca.clone(),
                TlsProfile::Default,
                TlsProfile::Default,
                None
            )
            .await,
            Some((ProtocolVersion::TLSv1_3, NamedGroup::X25519MLKEM768))
        );
        assert_eq!(
            handshake_over(&cert, &key, ca, TlsProfile::Cnsa2, TlsProfile::Cnsa2, None).await,
            Some((ProtocolVersion::TLSv1_3, NamedGroup::MLKEM1024))
        );
    }

    fn rustls_pemfile_cert(pem: &str) -> tokio_rustls::rustls::pki_types::CertificateDer<'static> {
        use tokio_rustls::rustls::pki_types::pem::PemObject;
        tokio_rustls::rustls::pki_types::CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()
    }

    #[tokio::test]
    async fn a_server_speaks_tls_1_3_and_refuses_1_2() {
        assert_eq!(
            handshake(&[&version::TLS13]).await,
            Some(ProtocolVersion::TLSv1_3)
        );
        assert_eq!(handshake(&[&version::TLS12]).await, None);
        // A client offering both gets 1.3.
        assert_eq!(
            handshake(&[&version::TLS12, &version::TLS13]).await,
            Some(ProtocolVersion::TLSv1_3)
        );
    }
}
