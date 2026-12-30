//! A private CA and the certificates and revocation lists it signs, for the
//! TLS tests.

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::{ClientIdentity, TrustStore};

pub(crate) struct Ca {
    params: CertificateParams,
    key: KeyPair,
    pub(crate) pem: String,
    pub(crate) der: CertificateDer<'static>,
}

pub(crate) struct Leaf {
    pub(crate) chain: Vec<CertificateDer<'static>>,
    pub(crate) key: PrivateKeyDer<'static>,
    /// The same certificate and key as PEM, as a program passes them.
    pub(crate) cert_pem: String,
    pub(crate) key_pem: String,
}

impl Leaf {
    /// This leaf as a client certificate to present.
    pub(crate) fn identity(&self) -> ClientIdentity {
        ClientIdentity {
            cert: self.cert_pem.clone().into_bytes(),
            key: self.key_pem.clone().into_bytes(),
        }
    }
}

impl Ca {
    /// A CA whose key, and every leaf's, is ECDSA P-256.
    pub(crate) fn new(name: &str) -> Ca {
        Ca::with_key(
            name,
            KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap(),
        )
    }

    /// A CA whose key, and every leaf's, is ECDSA P-384 (CNSA).
    pub(crate) fn new_p384(name: &str) -> Ca {
        Ca::with_key(
            name,
            KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap(),
        )
    }

    fn with_key(name: &str, key: KeyPair) -> Ca {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&key).unwrap();
        Ca {
            pem: cert.pem(),
            der: cert.der().clone(),
            params,
            key,
        }
    }

    /// A server certificate for `names`, valid from `not_before` to
    /// `not_after` (years).
    pub(crate) fn leaf_valid(&self, names: &[&str], not_before: i32, not_after: i32) -> Leaf {
        self.leaf_full(names, "leaf", 1, not_before, not_after)
    }

    /// A certificate for `names` with subject CN `cn` and serial `serial`.
    pub(crate) fn leaf_named(&self, names: &[&str], cn: &str, serial: u64) -> Leaf {
        self.leaf_full(names, cn, serial, 2020, 2090)
    }

    fn leaf_full(
        &self,
        names: &[&str],
        cn: &str,
        serial: u64,
        not_before: i32,
        not_after: i32,
    ) -> Leaf {
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let mut params = CertificateParams::new(names).unwrap();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.serial_number = Some(rcgen::SerialNumber::from(serial));
        params.not_before = rcgen::date_time_ymd(not_before, 1, 1);
        params.not_after = rcgen::date_time_ymd(not_after, 1, 1);
        let key = KeyPair::generate_for(self.key.algorithm()).unwrap();
        let issuer = Issuer::from_params(&self.params, &self.key);
        let cert = params.signed_by(&key, &issuer).unwrap();
        Leaf {
            chain: vec![cert.der().clone()],
            key: PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der())),
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        }
    }

    /// A CRL from this CA revoking `serials`, due for replacement in
    /// `next_update` (a year).
    pub(crate) fn crl(&self, serials: &[u64], next_update: i32) -> String {
        let revoked = serials
            .iter()
            .map(|&serial| rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from(serial),
                revocation_time: rcgen::date_time_ymd(2021, 1, 1),
                reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                invalidity_date: None,
            })
            .collect();
        let params = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2021, 1, 1),
            next_update: rcgen::date_time_ymd(next_update, 1, 1),
            crl_number: rcgen::SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: revoked,
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        params
            .signed_by(&Issuer::from_params(&self.params, &self.key))
            .unwrap()
            .pem()
            .unwrap()
    }

    pub(crate) fn leaf(&self, names: &[&str]) -> Leaf {
        self.leaf_valid(names, 2020, 2090)
    }

    /// A store trusting this CA alone.
    pub(crate) fn trust(&self) -> TrustStore {
        TrustStore::from_certificates([self.der.clone()]).unwrap()
    }
}
