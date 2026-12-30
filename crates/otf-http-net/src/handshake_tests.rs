//! Mutual TLS, revocation and replacing a running server's certificate, end to
//! end over loopback: a private PKI, real handshakes, and every way a client's
//! or a server's certificate must be refused.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateRevocationListDer, ServerName};
use tokio_rustls::rustls::{CertificateError, Error as RustlsError};

use crate::test_pki::{Ca, Leaf};
use crate::{
    ClientIdentity, Connector, ErrorKind, Resolver, ServerTls, ServerTlsMaterial, ServerTlsUpdate,
    TlsFacts, TlsProfile, TrustStore, tls_facts,
};

const PROFILES: [TlsProfile; 2] = [TlsProfile::Default, TlsProfile::Cnsa2];

/// A TLS listener on loopback.
struct Server {
    listener: TcpListener,
    tls: ServerTls,
    profile: TlsProfile,
}

fn material(server: &Leaf, client_ca: Option<&Ca>, crl: &str) -> ServerTlsMaterial {
    let ClientIdentity { cert, key } = server.identity();
    ServerTlsMaterial {
        cert,
        key,
        request_cert: client_ca.is_some(),
        client_ca: client_ca
            .map(|ca| ca.pem.clone().into_bytes())
            .unwrap_or_default(),
        crl: crl.as_bytes().to_vec(),
        ..ServerTlsMaterial::default()
    }
}

/// What both ends agreed, and the certificate the server verified.
struct Session {
    client: TlsFacts,
    server: TlsFacts,
    peer: Option<Vec<u8>>,
}

impl Server {
    /// Presents `server`, requiring client certificates from `client_ca` when
    /// it is given, checked against `crl`.
    async fn start(
        profile: TlsProfile,
        server: &Leaf,
        client_ca: Option<&Ca>,
        crl: &str,
    ) -> Server {
        Server {
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            tls: ServerTls::new(
                profile,
                material(server, client_ca, crl),
                &["h2", "http/1.1"],
            )
            .unwrap(),
            profile,
        }
    }

    /// One handshake with a client trusting `trust` and presenting `identity`.
    /// `Err` holds the client's reason when it was the one to refuse.
    async fn handshake(
        &self,
        trust: &TrustStore,
        identity: &ClientIdentity,
    ) -> Result<Session, Option<RustlsError>> {
        let port = self.listener.local_addr().unwrap().port();
        let config = trust
            .client_config_as(self.profile, identity, &["http/1.1"])
            .unwrap();
        let client = async {
            let tcp = Connector::new(Resolver::System)
                .connect("127.0.0.1", port)
                .await
                .unwrap();
            let mut stream = TlsConnector::from(Arc::new(config))
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .map_err(|e| {
                    e.get_ref()
                        .and_then(|e| e.downcast_ref::<RustlsError>())
                        .cloned()
                })?;
            let facts = tls_facts(stream.get_ref().1).unwrap();
            // A TLS 1.3 client finishes its side before the server has judged
            // its certificate, so only an answer shows the server accepted it.
            stream
                .write_all(b"?")
                .await
                .map_err(|_| None::<RustlsError>)?;
            stream.read_u8().await.map_err(|_| None::<RustlsError>)?;
            Ok::<_, Option<RustlsError>>(facts)
        };
        let server = async {
            let (tcp, _) = self.listener.accept().await.unwrap();
            let mut stream = self.tls.acceptor().accept(tcp).await.ok()?;
            let session = stream.get_ref().1;
            let facts = tls_facts(session).unwrap();
            let peer = session.peer_certificates().map(|chain| chain[0].to_vec());
            stream.read_u8().await.ok()?;
            stream.write_all(b"!").await.ok()?;
            stream.flush().await.ok()?;
            Some((facts, peer))
        };
        let both = async { tokio::join!(client, server) };
        let (client, server) = tokio::time::timeout(Duration::from_secs(10), both)
            .await
            .expect("a handshake hung");
        let client = client?;
        let (server, peer) = server.expect("the client was answered by a server that refused it");
        Ok(Session {
            client,
            server,
            peer,
        })
    }

    async fn accepts(&self, trust: &TrustStore, identity: &ClientIdentity) -> bool {
        self.handshake(trust, identity).await.is_ok()
    }
}

fn anonymous() -> ClientIdentity {
    ClientIdentity::default()
}

fn revoking(trust: TrustStore, crl: &str) -> TrustStore {
    let crl = CertificateRevocationListDer::from_pem_slice(crl.as_bytes()).unwrap();
    trust.with_crls([crl]).unwrap()
}

#[tokio::test]
async fn a_handshake_completes_in_both_profiles() {
    for (profile, group) in [
        (TlsProfile::Default, "X25519MLKEM768"),
        (TlsProfile::Cnsa2, "MLKEM1024"),
    ] {
        let ca = Ca::new_p384("Server CA");
        let server = Server::start(profile, &ca.leaf(&["localhost"]), None, "").await;
        let session = server.handshake(&ca.trust(), &anonymous()).await.unwrap();
        assert_eq!(session.client, session.server);
        assert_eq!(session.client.version, "1.3");
        assert_eq!(session.client.group, Some(group));
        assert_eq!(session.client.cipher, Some("TLS_AES_256_GCM_SHA384"));
        assert_eq!(session.client.alpn.as_deref(), Some("http/1.1"));
        assert_eq!(session.peer, None, "no certificate was asked for");
        // A client that does not trust the CA, in the same profile.
        let stranger = Ca::new_p384("Other CA").trust();
        assert!(!server.accepts(&stranger, &anonymous()).await);
    }
}

#[tokio::test]
async fn mutual_tls_accepts_only_what_the_client_ca_signed() {
    for profile in PROFILES {
        let server_ca = Ca::new_p384("Server CA");
        let client_ca = Ca::new_p384("Client CA");
        let leaf = server_ca.leaf(&["localhost"]);
        let server = Server::start(profile, &leaf, Some(&client_ca), "").await;
        let trust = server_ca.trust();

        let client = client_ca.leaf_named(&["svc.internal"], "orders-service", 7);
        let session = server.handshake(&trust, &client.identity()).await.unwrap();
        assert_eq!(session.peer.unwrap(), client.chain[0].as_ref());

        let other = Ca::new_p384("Other CA").leaf(&["x"]);
        let expired = client_ca.leaf_valid(&["x"], 2001, 2002);
        for (what, identity) in [
            ("no certificate", anonymous()),
            ("another CA's", other.identity()),
            ("an expired one", expired.identity()),
        ] {
            assert!(
                !server.accepts(&trust, &identity).await,
                "{profile:?}: {what} was accepted"
            );
        }
    }
}

#[tokio::test]
async fn a_revoked_client_certificate_is_refused() {
    for profile in PROFILES {
        let server_ca = Ca::new_p384("Server CA");
        let client_ca = Ca::new_p384("Client CA");
        let leaf = server_ca.leaf(&["localhost"]);
        let crl = client_ca.crl(&[7], 2090);
        let server = Server::start(profile, &leaf, Some(&client_ca), &crl).await;
        let revoked = client_ca.leaf_named(&["a"], "revoked", 7);
        let good = client_ca.leaf_named(&["b"], "good", 8);
        let trust = server_ca.trust();
        assert!(!server.accepts(&trust, &revoked.identity()).await);
        assert!(server.accepts(&trust, &good.identity()).await);
    }
}

#[tokio::test]
async fn a_revoked_server_certificate_is_refused() {
    for profile in PROFILES {
        let ca = Ca::new_p384("Server CA");
        let trust = revoking(ca.trust(), &ca.crl(&[21], 2090));
        let revoked = ca.leaf_named(&["localhost"], "revoked", 21);
        let server = Server::start(profile, &revoked, None, "").await;
        let refused = server.handshake(&trust, &anonymous()).await.err().unwrap();
        assert_eq!(
            refused,
            Some(RustlsError::InvalidCertificate(CertificateError::Revoked)),
            "{profile:?}"
        );
        let good = ca.leaf_named(&["localhost"], "good", 22);
        let server = Server::start(profile, &good, None, "").await;
        assert!(server.accepts(&trust, &anonymous()).await);
        // A CA given for one connection keeps the store's lists.
        let widened = trust.with_ca(Ca::new("Extra CA").pem.as_bytes()).unwrap();
        let server = Server::start(profile, &revoked, None, "").await;
        assert!(!server.accepts(&widened, &anonymous()).await);
    }
}

// An outdated list cannot say a certificate is still good, so the certificates
// it covers are refused until it is replaced.
#[tokio::test]
async fn an_outdated_revocation_list_refuses_what_it_covers() {
    let server_ca = Ca::new("Server CA");
    let client_ca = Ca::new("Client CA");
    let leaf = server_ca.leaf(&["localhost"]);
    let good = client_ca.leaf_named(&["b"], "good", 8).identity();
    let crl = client_ca.crl(&[], 2022);
    let server = Server::start(TlsProfile::Default, &leaf, Some(&client_ca), &crl).await;
    assert!(!server.accepts(&server_ca.trust(), &good).await);

    let server = Server::start(TlsProfile::Default, &leaf, None, "").await;
    let outdated = revoking(server_ca.trust(), &server_ca.crl(&[], 2022));
    assert!(!server.accepts(&outdated, &anonymous()).await);
    // Another issuer's list says nothing about this server.
    let unrelated = revoking(server_ca.trust(), &client_ca.crl(&[], 2022));
    assert!(server.accepts(&unrelated, &anonymous()).await);
}

#[test]
fn client_certificate_options_are_checked_before_serving() {
    let ca = Ca::new("Server CA");
    let ClientIdentity { cert, key } = ca.leaf(&["localhost"]).identity();
    let pem = ca.pem.as_bytes();
    for (what, request_cert, client_ca, crl) in [
        ("request_cert without a CA", true, &b""[..], &b""[..]),
        ("a CA without request_cert", false, pem, b""),
        ("a list without request_cert", false, b"", b"x"),
        ("a list that is not one", true, pem, b"not a crl"),
    ] {
        let material = ServerTlsMaterial {
            cert: cert.clone(),
            key: key.clone(),
            request_cert,
            client_ca: client_ca.to_vec(),
            crl: crl.to_vec(),
            ..ServerTlsMaterial::default()
        };
        let Err(error) = ServerTls::new(TlsProfile::Default, material, &[]) else {
            panic!("{what} was accepted");
        };
        assert_eq!(error.kind(), ErrorKind::Tls);
    }
}

#[test]
fn a_client_key_that_does_not_match_its_certificate_is_refused() {
    let ca = Ca::new("Client CA");
    let a = ca.leaf(&["a"]).identity();
    let b = ca.leaf(&["b"]).identity();
    let config = |cert: &[u8], key: &[u8]| {
        let identity = ClientIdentity {
            cert: cert.to_vec(),
            key: key.to_vec(),
        };
        ca.trust()
            .client_config_as(TlsProfile::Default, &identity, &[])
    };
    assert!(config(&a.cert, &a.key).is_ok());
    for (cert, key) in [(&a.cert[..], &b.key[..]), (&a.cert, b""), (b"", &a.key)] {
        assert_eq!(config(cert, key).unwrap_err().kind(), ErrorKind::Tls);
    }
}

// New handshakes present the replacement; a bad one changes nothing.
#[tokio::test]
async fn replacing_the_configuration_changes_new_handshakes() {
    let old_ca = Ca::new("Old CA");
    let new_ca = Ca::new("New CA");
    let (old, new) = (old_ca.trust(), new_ca.trust());
    let leaf = old_ca.leaf(&["localhost"]);
    let server = Server::start(TlsProfile::Default, &leaf, None, "").await;
    assert!(server.accepts(&old, &anonymous()).await);
    assert!(!server.accepts(&new, &anonymous()).await);

    let replacement = new_ca.leaf(&["localhost"]).identity();
    let mismatched = server.tls.set(ServerTlsUpdate {
        cert: Some(replacement.cert.clone()),
        key: Some(new_ca.leaf(&["localhost"]).identity().key),
        ..Default::default()
    });
    assert!(mismatched.is_err(), "a key that is not the certificate's");
    assert!(
        server.accepts(&old, &anonymous()).await,
        "a refused replacement changed the certificate"
    );

    // Through a clone: it is the same server.
    let update = ServerTlsUpdate {
        cert: Some(replacement.cert),
        key: Some(replacement.key),
        ..Default::default()
    };
    server.tls.clone().set(update).unwrap();
    assert!(server.accepts(&new, &anonymous()).await);
    assert!(!server.accepts(&old, &anonymous()).await);
}

#[tokio::test]
async fn the_client_ca_and_revocation_list_can_be_replaced() {
    let server_ca = Ca::new("Server CA");
    let first = Ca::new("First client CA");
    let second = Ca::new("Second client CA");
    let trust = server_ca.trust();
    let leaf = server_ca.leaf(&["localhost"]);
    let server = Server::start(TlsProfile::Default, &leaf, Some(&first), "").await;
    let client = second.leaf_named(&["x"], "x", 3).identity();
    assert!(!server.accepts(&trust, &client).await);
    server
        .tls
        .set(ServerTlsUpdate {
            client_ca: Some(second.pem.clone().into_bytes()),
            ..Default::default()
        })
        .unwrap();
    assert!(server.accepts(&trust, &client).await);
    server
        .tls
        .set(ServerTlsUpdate {
            crl: Some(second.crl(&[3], 2090).into_bytes()),
            ..Default::default()
        })
        .unwrap();
    assert!(!server.accepts(&trust, &client).await);
}
