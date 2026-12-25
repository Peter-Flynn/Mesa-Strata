//! Option C cryptography: Ed25519 keys, RFC 7250 Raw Public Key TLS 1.3 configuration,
//! Crockford Base32 ephemeral restore tokens (HKDF-SHA256), and domain-separated signing
//! payloads.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hkdf;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::{AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    CertificateError, ClientConfig, Connection, DigitallySignedStruct, PeerIncompatible, ServerConfig,
    SignatureAlgorithm, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// RFC 8410 SubjectPublicKeyInfo DER prefix for a 32-byte Ed25519 public key.
pub const ED25519_SPKI_PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
pub const ED25519_SPKI_LEN: usize = 44;

/// RFC 8446 §4.4.3 server CertificateVerify prefix: 64 spaces followed by the server context string.
pub const TLS13_SERVER_VERIFY_PREFIX: [u8; 98] = {
    let mut p = [0x20u8; 98];
    let ctx = b"TLS 1.3, server CertificateVerify\0";
    let mut i = 0;
    while i < 34 {
        p[64 + i] = ctx[i];
        i += 1;
    }
    p
};

/// Maximum length of a TLS 1.3 server CertificateVerify input (98-byte prefix + SHA-384 digest).
pub const TLS13_VERIFY_MAX_LEN: usize = 146;

pub const TLS_EKM_LABEL: &[u8] = b"EXPORTER-mesa-strata-auth-v1";
pub const CLIENT_AUTH_DOMAIN: &[u8] = b"strata-client-auth-v1\0";
pub const CLIENT_AUTH_MSG_LEN: usize = 22 + 32 + 32 + 32;
pub const RESTORE_HKDF_SALT: &[u8] = b"strata-restore-v1";

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub fn random32() -> [u8; 32] {
    let mut out = [0u8; 32];
    getrandom::fill(&mut out).expect("getrandom");
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, data);
    d.as_ref().try_into().expect("SHA-256 is 32 bytes")
}

/// Validates that `msg` is a TLS 1.3 server `CertificateVerify` payload (SHA-256 = 130 B,
/// SHA-384 = 146 B) so `zfsd` cannot be abused as an arbitrary Ed25519 signing oracle.
pub fn is_valid_tls13_server_verify(msg: &[u8]) -> bool {
    (msg.len() == 130 || msg.len() == 146) && msg.starts_with(&TLS13_SERVER_VERIFY_PREFIX)
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    ReadWrite,
    RestoreOnly,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Ed25519PublicKey(pub [u8; 32]);

impl Ed25519PublicKey {
    pub fn encode(&self) -> String {
        format!("ed25519:{}", hex::encode(self.0))
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        let h =
            s.trim().strip_prefix("ed25519:").ok_or_else(|| "public key must start with \"ed25519:\"".to_string())?;
        if h.len() != 64 {
            return Err("public key must be 32 bytes".to_string());
        }
        let mut arr = [0u8; 32];
        hex::decode_to_slice(h, &mut arr).map_err(|e| format!("bad public key hex: {e}"))?;
        Ok(Self(arr))
    }

    pub fn to_spki(&self) -> [u8; ED25519_SPKI_LEN] {
        let mut out = [0u8; ED25519_SPKI_LEN];
        out[..12].copy_from_slice(&ED25519_SPKI_PREFIX);
        out[12..].copy_from_slice(&self.0);
        out
    }

    pub fn verify(&self, message: &[u8], signature: &[u8; 64]) -> Result<(), String> {
        UnparsedPublicKey::new(&ED25519, &self.0)
            .verify(message, signature)
            .map_err(|_| "ed25519 signature verification failed".to_string())
    }
}

impl fmt::Display for Ed25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

impl fmt::Debug for Ed25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

impl FromStr for Ed25519PublicKey {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Ed25519Seed([u8; 32]);

impl fmt::Debug for Ed25519Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ed25519Seed(..)")
    }
}

impl Ed25519Seed {
    pub fn generate() -> Self {
        Self(random32())
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn encode(&self) -> Zeroizing<String> {
        use std::fmt::Write as _;
        let mut out = Zeroizing::new(String::with_capacity(13 + 64));
        out.push_str("ed25519-priv:");
        for &b in &self.0 {
            let _ = write!(&mut *out, "{b:02x}");
        }
        out
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        let h = s
            .trim()
            .strip_prefix("ed25519-priv:")
            .ok_or_else(|| "private key must start with \"ed25519-priv:\"".to_string())?;
        if h.len() != 64 {
            return Err("private key must be 32 bytes".to_string());
        }
        let mut out = Self([0u8; 32]);
        hex::decode_to_slice(h, &mut out.0).map_err(|e| format!("bad private key hex: {e}"))?;
        Ok(out)
    }

    pub fn read_file(path: &std::path::Path) -> std::io::Result<Self> {
        const MAX_SEED_FILE_BYTES: usize = 4096;
        let raw = crate::fs::read_bounded_secret(path, MAX_SEED_FILE_BYTES)?;
        let text = std::str::from_utf8(&raw)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{}: {e}", path.display())))?;
        Self::parse(text).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    fn key_pair(&self) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&self.0).expect("32-byte Ed25519 seed")
    }

    pub fn public_key(&self) -> Ed25519PublicKey {
        let kp = self.key_pair();
        let pk: [u8; 32] = kp.public_key().as_ref().try_into().expect("32-byte Ed25519 pubkey");
        Ed25519PublicKey(pk)
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let kp = self.key_pair();
        let sig = kp.sign(message);
        sig.as_ref().try_into().expect("64-byte Ed25519 signature")
    }
}

/// 128-bit ephemeral read-only recovery token formatted in Crockford Base32 with a CRC-5 check
/// character (`XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XC`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RestoreToken([u8; 16]);

impl fmt::Debug for RestoreToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RestoreToken(..)")
    }
}

// Augmented CRC-5 with primitive polynomial x^5 + x^2 + 1 (0x05, period 31 > 27 symbols):
// detects all single-symbol errors and all 26 adjacent symbol transpositions (including the
// final data/check pair) while fitting into one 5-bit Crockford Base32 character.
fn crc5_symbols(syms: &[u8; 26]) -> u8 {
    let mut crc = 0u8;
    for &s in syms {
        for bit in (0..5).rev() {
            let b = (s >> bit) & 1;
            let top = ((crc >> 4) & 1) ^ b;
            crc = (crc << 1) & 0x1f;
            if top != 0 {
                crc ^= 0x05;
            }
        }
    }
    crc & 0x1f
}

fn decode_crockford_char(c: u8) -> Option<u8> {
    match c.to_ascii_uppercase() {
        b'0' | b'O' => Some(0),
        b'1' | b'I' | b'L' => Some(1),
        b'2' => Some(2),
        b'3' => Some(3),
        b'4' => Some(4),
        b'5' => Some(5),
        b'6' => Some(6),
        b'7' => Some(7),
        b'8' => Some(8),
        b'9' => Some(9),
        b'A' => Some(10),
        b'B' => Some(11),
        b'C' => Some(12),
        b'D' => Some(13),
        b'E' => Some(14),
        b'F' => Some(15),
        b'G' => Some(16),
        b'H' => Some(17),
        b'J' => Some(18),
        b'K' => Some(19),
        b'M' => Some(20),
        b'N' => Some(21),
        b'P' => Some(22),
        b'Q' => Some(23),
        b'R' => Some(24),
        b'S' => Some(25),
        b'T' => Some(26),
        b'V' => Some(27),
        b'W' => Some(28),
        b'X' => Some(29),
        b'Y' => Some(30),
        b'Z' => Some(31),
        _ => None,
    }
}

struct Len32;

impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

impl RestoreToken {
    pub fn generate() -> Self {
        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw).expect("getrandom");
        Self(raw)
    }

    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn encode(&self) -> Zeroizing<String> {
        let mut syms = Zeroizing::new([0u8; 26]);
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        let mut idx = 0;
        for &byte in &self.0 {
            acc = (acc << 8) | u32::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                syms[idx] = ((acc >> bits) & 0x1f) as u8;
                idx += 1;
            }
        }
        // 128 % 5 = 3 remaining bits; shift left by 2 for canonical zero padding.
        syms[idx] = ((acc << (5 - bits)) & 0x1f) as u8;
        let check = crc5_symbols(&syms);

        let mut out = Zeroizing::new(String::with_capacity(32));
        for i in 0..27 {
            if i > 0 && i % 5 == 0 {
                out.push('-');
            }
            let v = if i < 26 { syms[i] } else { check };
            out.push(CROCKFORD[v as usize] as char);
        }
        out
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        let mut syms = Zeroizing::new([0u8; 27]);
        let mut count = 0usize;
        for b in s.bytes() {
            if b == b'-' || b.is_ascii_whitespace() {
                continue;
            }
            let v =
                decode_crockford_char(b).ok_or_else(|| format!("invalid restore token character {:?}", b as char))?;
            if count >= 27 {
                return Err("restore token is too long".to_string());
            }
            syms[count] = v;
            count += 1;
        }
        if count != 27 {
            return Err(format!("restore token must have 27 characters, got {count}"));
        }
        let mut data_syms = Zeroizing::new([0u8; 26]);
        data_syms.copy_from_slice(&syms[..26]);
        if crc5_symbols(&data_syms) != syms[26] {
            return Err("restore token check character mismatch".to_string());
        }
        if data_syms[25] & 0x03 != 0 {
            return Err("restore token has non-zero padding bits".to_string());
        }
        let mut out = [0u8; 16];
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        let mut out_idx = 0;
        for &sym in data_syms.iter() {
            acc = (acc << 5) | u32::from(sym);
            bits += 5;
            if bits >= 8 && out_idx < 16 {
                bits -= 8;
                out[out_idx] = (acc >> bits) as u8;
                out_idx += 1;
            }
        }
        Ok(Self(out))
    }

    pub fn parse_cli_arg(spec: &str) -> Result<Self, String> {
        if spec == "-" { Self::parse_cli_arg_from(spec, std::io::stdin().lock()) } else { Self::parse(spec) }
    }

    fn parse_cli_arg_from(spec: &str, mut stdin: impl std::io::Read) -> Result<Self, String> {
        if spec == "-" {
            let mut buf = Zeroizing::new([0u8; 257]);
            let mut len = 0usize;
            while len < buf.len() {
                match stdin.read(&mut buf[len..]) {
                    Ok(0) => break,
                    Ok(n) => len += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(format!("reading restore token from stdin: {e}")),
                }
            }
            if len > 256 {
                return Err("restore token from stdin is too long".to_string());
            }
            let text =
                std::str::from_utf8(&buf[..len]).map_err(|e| format!("reading restore token from stdin: {e}"))?;
            Self::parse(text)
        } else {
            Self::parse(spec)
        }
    }

    pub fn derive_seed(&self) -> Ed25519Seed {
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, RESTORE_HKDF_SALT);
        let prk = salt.extract(&self.0);
        let okm = prk.expand(&[], Len32).expect("hkdf expand 32");
        let mut seed = Ed25519Seed([0u8; 32]);
        okm.fill(&mut seed.0).expect("hkdf fill");
        seed
    }

    pub fn derive_public_key(&self) -> Ed25519PublicKey {
        self.derive_seed().public_key()
    }
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct TlsEkm(pub [u8; 32]);

impl fmt::Debug for TlsEkm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsEkm(..)")
    }
}

pub fn client_auth_message(
    server_pk: &Ed25519PublicKey,
    tls_ekm: &TlsEkm,
    nonce_zfsd: &[u8; 32],
) -> Zeroizing<[u8; CLIENT_AUTH_MSG_LEN]> {
    let mut out = Zeroizing::new([0u8; CLIENT_AUTH_MSG_LEN]);
    out[..22].copy_from_slice(CLIENT_AUTH_DOMAIN);
    out[22..54].copy_from_slice(&server_pk.0);
    out[54..86].copy_from_slice(&tls_ekm.0);
    out[86..118].copy_from_slice(nonce_zfsd);
    out
}

pub fn export_tls_ekm(conn: &Connection) -> Result<TlsEkm, rustls::Error> {
    let raw = conn.export_keying_material([0u8; 32], TLS_EKM_LABEL, None)?;
    Ok(TlsEkm(raw))
}

pub fn default_crypto_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
        ..rustls::crypto::aws_lc_rs::default_provider()
    }
}

pub struct RemoteEd25519SigningKey<F> {
    pubkey: Ed25519PublicKey,
    sign_fn: Arc<F>,
}

impl<F> fmt::Debug for RemoteEd25519SigningKey<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteEd25519SigningKey").field("pubkey", &self.pubkey).finish()
    }
}

struct RemoteEd25519Signer<F> {
    sign_fn: Arc<F>,
}

impl<F> fmt::Debug for RemoteEd25519Signer<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RemoteEd25519Signer")
    }
}

impl<F> Signer for RemoteEd25519Signer<F>
where
    F: Fn(&[u8]) -> Result<[u8; 64], String> + Send + Sync + 'static,
{
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        (self.sign_fn)(message).map(|s| s.to_vec()).map_err(rustls::Error::General)
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

impl<F> SigningKey for RemoteEd25519SigningKey<F>
where
    F: Fn(&[u8]) -> Result<[u8; 64], String> + Send + Sync + 'static,
{
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(RemoteEd25519Signer { sign_fn: self.sign_fn.clone() }) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.pubkey.to_spki().to_vec()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

pub fn server_tls_config<F>(server_pk: Ed25519PublicKey, sign_fn: F) -> Arc<ServerConfig>
where
    F: Fn(&[u8]) -> Result<[u8; 64], String> + Send + Sync + 'static,
{
    let signing_key = Arc::new(RemoteEd25519SigningKey { pubkey: server_pk, sign_fn: Arc::new(sign_fn) });
    let rpk = vec![CertificateDer::from(server_pk.to_spki().to_vec())];
    let certified = Arc::new(CertifiedKey::new(rpk, signing_key));
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(default_crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 supported")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(certified)));
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    Arc::new(cfg)
}

#[derive(Debug)]
struct PinnedServerRpkVerifier {
    expected_spki: [u8; ED25519_SPKI_LEN],
    supported_algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedServerRpkVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !intermediates.is_empty() || end_entity.as_ref() != self.expected_spki.as_slice() {
            return Err(rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ED25519 || cert.as_ref() != self.expected_spki.as_slice() {
            return Err(rustls::Error::InvalidCertificate(CertificateError::BadSignature));
        }
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.supported_algs,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

pub fn client_tls_config(expected_server_pk: Ed25519PublicKey) -> Arc<ClientConfig> {
    let provider = default_crypto_provider();
    let verifier = PinnedServerRpkVerifier {
        expected_spki: expected_server_pk.to_spki(),
        supported_algs: provider.signature_verification_algorithms,
    };
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 supported")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    cfg.resumption = Resumption::disabled();
    cfg.enable_sni = false;
    Arc::new(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_key_and_spki_roundtrip() {
        let seed = Ed25519Seed::generate();
        let encoded = seed.encode();
        let parsed = Ed25519Seed::parse(&encoded).unwrap();
        assert_eq!(parsed.as_bytes(), seed.as_bytes());
        let pk = seed.public_key();
        assert_eq!(Ed25519PublicKey::parse(&pk.encode()).unwrap(), pk);
        let spki = pk.to_spki();
        assert_eq!(&spki[..12], &ED25519_SPKI_PREFIX);
        assert_eq!(&spki[12..], &pk.0);
        let sig = seed.sign(b"test message");
        pk.verify(b"test message", &sig).unwrap();
        assert!(pk.verify(b"other message", &sig).is_err());
        assert!(Ed25519Seed::parse("ed25519-priv:deadbeef").is_err());
        assert!(Ed25519PublicKey::parse("ed25519:deadbeef").is_err());

        let path = std::env::temp_dir().join(format!("strata-proto-seed-test-{}.key", std::process::id()));
        std::fs::write(&path, format!("  {}\n", encoded.as_str())).unwrap();
        assert_eq!(Ed25519Seed::read_file(&path).unwrap().as_bytes(), seed.as_bytes());
        std::fs::write(&path, vec![b'a'; 4097]).unwrap();
        assert_eq!(Ed25519Seed::read_file(&path).unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn restore_token_encoding_check_and_derivation() {
        let tok = RestoreToken::generate();
        let enc = tok.encode();
        assert_eq!(enc.len(), 32); // 5+1+5+1+5+1+5+1+5+1+2
        assert_eq!(enc.as_bytes()[5], b'-');
        assert_eq!(enc.as_bytes()[29], b'-');
        let parsed = RestoreToken::parse(&enc).unwrap();
        assert_eq!(parsed.derive_public_key(), tok.derive_public_key());

        let relaxed = enc.to_lowercase().replace('-', " ").replace('0', "o").replace('1', "l");
        assert_eq!(RestoreToken::parse(&relaxed).unwrap().derive_public_key(), tok.derive_public_key());
        assert_eq!(RestoreToken::parse_cli_arg(&enc).unwrap().derive_public_key(), tok.derive_public_key());
        assert_eq!(
            RestoreToken::parse_cli_arg_from("-", format!("  {}\n", enc.as_str()).as_bytes())
                .unwrap()
                .derive_public_key(),
            tok.derive_public_key()
        );
        assert_eq!(
            RestoreToken::parse_cli_arg_from("-", vec![b'A'; 257].as_slice()).unwrap_err(),
            "restore token from stdin is too long"
        );
        assert_eq!(
            RestoreToken::parse_cli_arg_from("-", std::io::repeat(b'A')).unwrap_err(),
            "restore token from stdin is too long"
        );

        let mut bad = enc.as_bytes().to_vec();
        bad[0] = if bad[0] == b'A' { b'B' } else { b'A' };
        assert!(RestoreToken::parse(std::str::from_utf8(&bad).unwrap()).is_err());

        // Verify adjacent transposition detection across all 26 adjacent pairs including (25, 26).
        let mut syms = [0u8; 26];
        for (i, slot) in syms[..25].iter_mut().enumerate() {
            *slot = ((i % 7) + 1) as u8;
        }
        syms[25] = 8;
        if crc5_symbols(&syms) == syms[25] {
            syms[25] = 12;
        }
        let mut raw = [0u8; 16];
        let (mut acc, mut bits, mut out_idx) = (0u32, 0u32, 0usize);
        for s in syms {
            acc = (acc << 5) | u32::from(s);
            bits += 5;
            if bits >= 8 && out_idx < 16 {
                bits -= 8;
                raw[out_idx] = (acc >> bits) as u8;
                out_idx += 1;
            }
        }
        let det = RestoreToken::from_bytes(raw);
        let chars: Vec<u8> = det.encode().bytes().filter(|&b| b != b'-').collect();
        assert_eq!(chars.len(), 27);
        for i in 0..26 {
            assert_ne!(chars[i], chars[i + 1], "test vector adjacent pair ({i}, {}) must differ", i + 1);
            let mut swapped = chars.clone();
            swapped.swap(i, i + 1);
            let err = RestoreToken::parse(std::str::from_utf8(&swapped).unwrap()).unwrap_err();
            assert!(err.contains("check character mismatch"), "pair ({i}, {}): {err}", i + 1);
        }
    }

    #[test]
    fn default_provider_pins_aes256_and_x25519mlkem768() {
        let p = default_crypto_provider();
        assert_eq!(p.cipher_suites.len(), 1);
        assert_eq!(p.cipher_suites[0].suite(), rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);
        assert_eq!(p.kx_groups.len(), 1);
        assert_eq!(p.kx_groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn tls13_server_verify_prefix_lock() {
        let mut ok32 = TLS13_SERVER_VERIFY_PREFIX.to_vec();
        ok32.extend_from_slice(&[0xaa; 32]);
        assert!(is_valid_tls13_server_verify(&ok32));

        let mut ok48 = TLS13_SERVER_VERIFY_PREFIX.to_vec();
        ok48.extend_from_slice(&[0xbb; 48]);
        assert!(is_valid_tls13_server_verify(&ok48));

        let mut bad_len = ok32.clone();
        bad_len.push(0);
        assert!(!is_valid_tls13_server_verify(&bad_len));

        let mut client_ctx = [0x20u8; 64].to_vec();
        client_ctx.extend_from_slice(b"TLS 1.3, client CertificateVerify\0");
        client_ctx.extend_from_slice(&[0xaa; 32]);
        assert!(!is_valid_tls13_server_verify(&client_ctx));

        let auth_msg = client_auth_message(&Ed25519PublicKey([1; 32]), &TlsEkm([2; 32]), &[3; 32]);
        assert!(!is_valid_tls13_server_verify(auth_msg.as_slice()));
    }
}
