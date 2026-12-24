//! The trust store: the anchors a TLS client verifies a server against, and the
//! revocation lists it checks.
//!
//! The caller builds one and passes it in: the bundled Mozilla roots, or exactly
//! the certificates it lists. Nothing else changes it: no environment variable,
//! no operating-system store, and no way to skip verification.

use std::sync::{Arc, OnceLock};

use tokio_rustls::rustls::client::WebPkiServerVerifier;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer,
};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::Error;
use crate::tls_profile::{self, TlsProfile};

/// A certificate a TLS client presents: a PEM chain, leaf first, and its PEM
/// private key. Both empty: none.
#[derive(Clone, Default)]
pub struct ClientIdentity {
    /// PEM certificate chain, leaf first.
    pub cert: Vec<u8>,
    /// PEM private key belonging to the leaf.
    pub key: Vec<u8>,
}

impl ClientIdentity {
    /// Whether no certificate is presented.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cert.is_empty() && self.key.is_empty()
    }
}

/// Never the key.
impl std::fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientIdentity")
            .field("empty", &self.is_empty())
            .finish_non_exhaustive()
    }
}

/// The anchors a TLS client verifies against. Cheap to clone: an `Arc` inside.
#[derive(Clone)]
pub struct TrustStore {
    roots: Arc<RootCertStore>,
    /// CRLs every client checks servers against.
    crls: Arc<Vec<CertificateRevocationListDer<'static>>>,
}

impl Default for TrustStore {
    fn default() -> Self {
        Self::bundled()
    }
}

impl std::fmt::Debug for TrustStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustStore")
            .field("anchors", &self.roots.len())
            .field("crls", &self.crls.len())
            .finish()
    }
}

impl TrustStore {
    /// The bundled Mozilla roots, built once per process.
    #[must_use]
    pub fn bundled() -> Self {
        static BUNDLED: OnceLock<Arc<RootCertStore>> = OnceLock::new();
        let roots = BUNDLED.get_or_init(|| {
            let mut store = RootCertStore::empty();
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(store)
        });
        Self {
            roots: roots.clone(),
            crls: Arc::default(),
        }
    }

    /// How many anchors the store holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.roots.len()
    }

    /// Whether the store holds no anchor, and so trusts nobody.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    /// A store trusting exactly `certs`, and not the bundled roots.
    ///
    /// # Errors
    /// [`ErrorKind::Tls`](crate::ErrorKind::Tls) when one is not a valid
    /// anchor.
    pub fn from_certificates(
        certs: impl IntoIterator<Item = CertificateDer<'static>>,
    ) -> Result<Self, Error> {
        let mut store = RootCertStore::empty();
        for cert in certs {
            store.add(cert).map_err(Error::tls)?;
        }
        Ok(Self {
            roots: Arc::new(store),
            crls: Arc::default(),
        })
    }

    /// This store and the certificates in `ca` (PEM) too. An empty `ca` adds
    /// nothing.
    ///
    /// # Errors
    /// [`ErrorKind::Tls`](crate::ErrorKind::Tls) when `ca` holds something but
    /// no certificate, or one that is not a valid anchor.
    pub fn with_ca(&self, ca: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            roots: self.roots_with(ca)?,
            crls: self.crls.clone(),
        })
    }

    /// This store, checking servers against `crls` and no others. A server
    /// whose issuer has a list here is refused when the list names it, or when
    /// the list is past its `nextUpdate`; an issuer without one is not checked.
    ///
    /// # Errors
    /// [`ErrorKind::Tls`](crate::ErrorKind::Tls) when a list cannot be read, so
    /// that it fails here rather than at every handshake.
    pub fn with_crls(
        mut self,
        crls: impl IntoIterator<Item = CertificateRevocationListDer<'static>>,
    ) -> Result<Self, Error> {
        self.crls = Arc::new(crls.into_iter().collect());
        self.client_config(TlsProfile::Default, &[])?;
        Ok(self)
    }

    /// The anchors for one connection: this store, plus `ca` (PEM) when given.
    ///
    /// Added, never instead: a caller naming a private authority is saying
    /// "trust this as well", and hostname and chain checks still apply, so a
    /// per-connection `ca` can widen whom a connection trusts but never turn
    /// verification off.
    fn roots_with(&self, ca: &[u8]) -> Result<Arc<RootCertStore>, Error> {
        if ca.is_empty() {
            return Ok(self.roots.clone());
        }
        let mut store = (*self.roots).clone();
        let mut added = 0usize;
        for cert in CertificateDer::pem_slice_iter(ca) {
            store.add(cert.map_err(Error::tls)?).map_err(Error::tls)?;
            added += 1;
        }
        if added == 0 {
            return Err(Error::tls("the supplied CA contains no PEM certificate"));
        }
        Ok(Arc::new(store))
    }

    /// A client configuration under `profile`, verifying against this store and
    /// offering `alpn` in preference order.
    ///
    /// # Errors
    /// [`ErrorKind::Tls`](crate::ErrorKind::Tls) when the configuration cannot
    /// be built.
    pub fn client_config(&self, profile: TlsProfile, alpn: &[&str]) -> Result<ClientConfig, Error> {
        self.client_config_as(profile, &ClientIdentity::default(), alpn)
    }

    /// [`client_config`](Self::client_config), presenting `identity` to a
    /// server that asks for a certificate.
    ///
    /// # Errors
    /// [`ErrorKind::Tls`](crate::ErrorKind::Tls) when the identity is not usable:
    /// half of it is missing, or the key is not the certificate's.
    pub fn client_config_as(
        &self,
        profile: TlsProfile,
        identity: &ClientIdentity,
        alpn: &[&str],
    ) -> Result<ClientConfig, Error> {
        client_config(profile, self.roots.clone(), &self.crls, identity, alpn)
    }
}

/// A client configuration under `profile`, verifying against `roots` (and
/// `crls`), presenting `identity` when it is not empty, offering `alpn`. The
/// `aws-lc-rs` provider is chosen explicitly, never the process's default.
pub(crate) fn client_config(
    profile: TlsProfile,
    roots: Arc<RootCertStore>,
    crls: &[CertificateRevocationListDer<'static>],
    identity: &ClientIdentity,
    alpn: &[&str],
) -> Result<ClientConfig, Error> {
    let provider = tls_profile::provider(profile);
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(tls_profile::client_versions(profile))
        .map_err(Error::tls)?;
    let builder = if crls.is_empty() {
        builder.with_root_certificates(roots)
    } else {
        let verifier = WebPkiServerVerifier::builder_with_provider(roots, provider)
            .with_crls(crls.iter().cloned())
            // Only issuers with a CRL in the set are checked, so naming a
            // private CA's list does not refuse every public site; and a list
            // past its `nextUpdate` refuses what it covers.
            .allow_unknown_revocation_status()
            .enforce_revocation_expiration()
            .build()
            .map_err(Error::tls)?;
        builder.with_webpki_verifier(verifier)
    };
    let mut config = if identity.is_empty() {
        builder.with_no_client_auth()
    } else {
        if identity.cert.is_empty() || identity.key.is_empty() {
            return Err(Error::tls("a client certificate needs both cert and key"));
        }
        let chain = CertificateDer::pem_slice_iter(&identity.cert)
            .collect::<Result<Vec<_>, _>>()
            .map_err(Error::tls)?;
        if chain.is_empty() {
            return Err(Error::tls("the client cert holds no PEM certificate"));
        }
        let key = PrivateKeyDer::from_pem_slice(&identity.key).map_err(Error::tls)?;
        // Refuses a key that does not belong to the certificate.
        builder
            .with_client_auth_cert(chain, key)
            .map_err(Error::tls)?
    };
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pki::Ca;

    #[test]
    fn the_default_is_the_bundled_roots() {
        assert_eq!(
            TrustStore::default().len(),
            webpki_roots::TLS_SERVER_ROOTS.len()
        );
    }

    #[test]
    fn listed_certificates_replace_the_bundled_roots() {
        assert_eq!(Ca::new("Only CA").trust().len(), 1);
    }

    #[test]
    fn a_per_connection_ca_adds_to_the_store() {
        let store = Ca::new("Base CA").trust();
        let added = store.with_ca(Ca::new("Other CA").pem.as_bytes()).unwrap();
        assert_eq!(added.len(), 2, "the per-connection CA replaced the store");
        assert_eq!(
            store.len(),
            1,
            "the per-connection CA leaked into the store"
        );
        assert_eq!(store.with_ca(b"").unwrap().len(), 1);
        assert!(store.with_ca(b"no certificate here").is_err());
    }

    #[test]
    fn a_revocation_list_that_cannot_be_read_is_refused_at_once() {
        let junk = CertificateRevocationListDer::from(vec![0x30, 0x03, 1, 2, 3]);
        let error = Ca::new("CRL CA").trust().with_crls([junk]).unwrap_err();
        assert_eq!(error.kind(), crate::ErrorKind::Tls);
    }

    #[test]
    fn an_identity_never_prints_its_key() {
        let identity = Ca::new("Quiet CA").leaf(&["localhost"]).identity();
        let printed = format!("{identity:?}");
        assert_eq!(printed, "ClientIdentity { empty: false, .. }");
    }
}

#[cfg(test)]
mod key_exchange_tests {
    use std::sync::Arc;

    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::crypto::aws_lc_rs;
    use tokio_rustls::rustls::pki_types::ServerName;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use crate::TlsProfile;
    use crate::test_pki::Ca;

    // Both directions prefer the hybrid post-quantum key exchange, so a
    // session between two peers that support it is protected against a future
    // quantum attacker who records it today.
    #[tokio::test]
    async fn the_hybrid_post_quantum_key_exchange_is_negotiated() {
        let ca = Ca::new("PQ CA");
        let leaf = ca.leaf(&["localhost"]);
        let server = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(leaf.chain, leaf.key)
            .unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let accept = tokio::spawn(async move {
            let tls = TlsAcceptor::from(Arc::new(server))
                .accept(server_io)
                .await
                .unwrap();
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name())
        });
        let connector = TlsConnector::from(Arc::new(
            ca.trust().client_config(TlsProfile::Default, &[]).unwrap(),
        ));
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), client_io)
            .await
            .unwrap();
        let client_group = tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name());
        let expected = Some(tokio_rustls::rustls::NamedGroup::X25519MLKEM768);
        assert_eq!(client_group, expected);
        assert_eq!(accept.await.unwrap(), expected);
    }
}
