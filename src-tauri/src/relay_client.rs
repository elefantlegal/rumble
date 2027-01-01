//! Authenticated opaque age record transport. Content verification belongs to sync_crypto.
//! All requests use the host's PQ-preferred, proxy-free http_client().
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{OnceLock, RwLock};

use reqwest::{Client, StatusCode, Url};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const MAX_RECORD: usize = 8 * 1024 * 1024;
const MAX_PAGE_BYTES: usize = 16 * 1024;
const AGE_MAGIC: &[u8] = b"age-encryption.org/v1\n";
const TOKEN_FILE: &str = "relay-token.sealed";
const HARDWARE_REQUIRED: &str = "Hardware-protected keys are required for Relay.";

#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Off,
    Relay,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub mode: Mode,
    pub url: String,
}

pub fn base_url(value: &str) -> Result<Url, String> {
    let url = Url::parse(value).map_err(|_| "Enter a valid HTTPS Relay URL.")?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(
            "Use an HTTPS Relay origin without a path, credentials, query or fragment.".into(),
        );
    }
    let host = url.host_str().unwrap().trim_matches(['[', ']']);
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !public_address(ip) {
            return Err("Relay requires a publicly routable HTTPS origin.".into());
        }
    } else {
        let host = host.trim_end_matches('.');
        if !host.contains('.')
            || ["localhost", "local", "internal", "lan", "home"]
                .iter()
                .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
        {
            return Err("Relay requires a publicly routable HTTPS origin.".into());
        }
    }
    Ok(url)
}

fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(matches!(a, 0 | 10 | 127)
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && (b == 168 || (b == 0 && c <= 2) || (b == 88 && c == 99)))
                || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                || (a == 203 && b == 0 && c == 113)
                || ip.octets() == [168, 63, 129, 16])
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            // Allow native global unicast only; exclude mapped/translation,
            // tunneling, documentation and protocol-assignment ranges.
            (segments[0] & 0xe000) == 0x2000
                && !(segments[0] == 0x2001 && (segments[1] < 0x200 || segments[1] == 0xdb8))
                && segments[0] != 0x2002
                && !(segments[0] == 0x3fff && segments[1] < 0x1000)
        }
    }
}

fn relay_hosts() -> &'static RwLock<HashSet<String>> {
    static HOSTS: OnceLock<RwLock<HashSet<String>>> = OnceLock::new();
    HOSTS.get_or_init(|| RwLock::new(HashSet::new()))
}

fn register_relay_host(url: &Url) {
    // Registration never expires: a pooled or later connection must keep the
    // same restriction. Entries come only from local Relay configuration.
    if let Some(host) = url.host_str() {
        relay_hosts()
            .write()
            .expect("Relay DNS policy lock")
            .insert(host.trim_end_matches('.').to_ascii_lowercase());
    }
}

fn checked_addresses(addresses: Vec<SocketAddr>, relay: bool) -> std::io::Result<Vec<SocketAddr>> {
    if addresses.is_empty()
        || (relay
            && addresses
                .iter()
                .any(|address| !public_address(address.ip())))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Relay DNS destination refused",
        ));
    }
    Ok(addresses)
}

/// Installed by the shared host client. Only registered Relay names require
/// public addresses; other host traffic retains the system resolver's behavior.
#[derive(Debug)]
pub(crate) struct RelayDns;

impl reqwest::dns::Resolve for RelayDns {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let addresses = tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            let relay = relay_hosts()
                .read()
                .expect("Relay DNS policy lock")
                .contains(&name.as_str().trim_end_matches('.').to_ascii_lowercase());
            // Return the exact checked answers: no second lookup can rebind a
            // public name to an internal service between checking and connecting.
            let addresses = checked_addresses(addresses, relay)?;
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[derive(Deserialize, Serialize)]
struct Credential {
    url: String,
    token: String,
}

pub fn store_token(directory: &Path, url: &str, token: String) -> Result<(), String> {
    store_token_with_keywrap(
        directory,
        url,
        token,
        crate::keywrap::seal,
        crate::keywrap::open,
    )
}

fn store_token_with_keywrap(
    directory: &Path,
    url: &str,
    token: String,
    seal: impl FnOnce(&[u8], bool) -> Result<(crate::keywrap::Protection, Vec<u8>), String>,
    open: impl FnOnce(&[u8]) -> Result<(crate::keywrap::Protection, Zeroizing<Vec<u8>>), String>,
) -> Result<(), String> {
    let token = Zeroizing::new(token);
    if !valid_digest(&token) {
        return Err("Relay access tokens must contain 64 lowercase hex characters.".into());
    }
    let url = base_url(url)?.to_string();
    let bytes = Zeroizing::new(
        serde_json::to_vec(&serde_json::json!({
            "url": url, "token": token.as_str(),
        }))
        .map_err(|_| "Could not encode Relay credentials.")?,
    );
    let (sealed_protection, sealed) = seal(&bytes, false).map_err(|_| HARDWARE_REQUIRED)?;
    if matches!(sealed_protection, crate::keywrap::Protection::Software) {
        return Err(HARDWARE_REQUIRED.into());
    }
    let (opened_protection, opened) = open(&sealed).map_err(|_| HARDWARE_REQUIRED)?;
    if matches!(opened_protection, crate::keywrap::Protection::Software) || *opened != *bytes {
        return Err(HARDWARE_REQUIRED.into());
    }
    std::fs::create_dir_all(directory)
        .map_err(|_| "Could not create Relay credential directory.")?;
    crate::write_secret_atomically(&directory.join(TOKEN_FILE), |mut file| {
        std::io::Write::write_all(&mut file, &sealed)
            .map_err(|_| "Could not save Relay credentials.".into())
    })
}

fn token_for(directory: &Path, url: &Url) -> Result<Zeroizing<String>, String> {
    token_for_with_keywrap(directory, url, crate::keywrap::open)
}

fn token_for_with_keywrap(
    directory: &Path,
    url: &Url,
    open: impl FnOnce(&[u8]) -> Result<(crate::keywrap::Protection, Zeroizing<Vec<u8>>), String>,
) -> Result<Zeroizing<String>, String> {
    let sealed = std::fs::read(directory.join(TOKEN_FILE))
        .map_err(|_| "Save a Relay access token on this device first.")?;
    let (protection, bytes) = open(&sealed).map_err(|_| HARDWARE_REQUIRED)?;
    if matches!(protection, crate::keywrap::Protection::Software) {
        return Err(HARDWARE_REQUIRED.into());
    }
    let credential: Credential =
        serde_json::from_slice(&bytes).map_err(|_| "Could not read Relay credentials.")?;
    let token = Zeroizing::new(credential.token);
    if credential.url != url.as_str() || !valid_digest(&token) {
        return Err("Save an access token for this Relay URL before enabling it.".into());
    }
    Ok(token)
}

pub fn validate_config(config: &Config, directory: &Path) -> Result<(), String> {
    if matches!(config.mode, Mode::Relay) {
        token_for(directory, &base_url(&config.url)?)?;
    }
    Ok(())
}

pub struct RelayClient {
    http: Client,
    url: Url,
    token: Zeroizing<String>,
}

impl RelayClient {
    pub fn new(config: Config, directory: &Path) -> Result<Self, String> {
        if matches!(config.mode, Mode::Off) {
            return Err("Relay is off. No records are sent.".into());
        }
        let url = base_url(&config.url)?;
        let token = token_for(directory, &url)?;
        Ok(Self::for_origin(url, token))
    }

    fn for_origin(url: Url, token: Zeroizing<String>) -> Self {
        register_relay_host(&url);
        Self {
            http: crate::http_client(),
            url,
            token,
        }
    }

    fn endpoint(&self, path: &str) -> Result<Url, String> {
        self.url
            .join(path)
            .map_err(|_| "Invalid Relay endpoint.".into())
    }

    /// Accepts only already-encrypted records, never document plaintext or keys.
    pub async fn push(&self, ciphertext: Vec<u8>) -> Result<String, String> {
        if ciphertext.len() > MAX_RECORD || !ciphertext.starts_with(AGE_MAGIC) {
            return Err("Relay requires an age record no larger than 8 MiB.".into());
        }
        let digest = hex::encode(Sha256::digest(&ciphertext));
        let response = self
            .http
            .put(self.endpoint(&format!("v1/records/{digest}"))?)
            .bearer_auth(self.token.as_str())
            .header("Content-Type", "application/octet-stream")
            .body(ciphertext)
            .send()
            .await
            .map_err(network_error)?;
        match response.status() {
            StatusCode::CREATED | StatusCode::NO_CONTENT => Ok(digest),
            status => Err(status_error(status)),
        }
    }

    /// The caller must use sync_crypto's signature/membership checks before releasing plaintext.
    pub async fn pull(&self, digest: &str) -> Result<Vec<u8>, String> {
        if !valid_digest(digest) {
            return Err("Invalid Relay record id.".into());
        }
        let response = self
            .http
            .get(self.endpoint(&format!("v1/records/{digest}"))?)
            .bearer_auth(self.token.as_str())
            .send()
            .await
            .map_err(network_error)?;
        let bytes = bounded_body(response, MAX_RECORD).await?;
        if !bytes.starts_with(AGE_MAGIC) || hex::encode(Sha256::digest(&bytes)) != digest {
            return Err("Relay record integrity check failed.".into());
        }
        Ok(bytes)
    }

    pub async fn list(&self, after: Option<String>) -> Result<Page, String> {
        if after.as_deref().is_some_and(|value| !valid_digest(value)) {
            return Err("Invalid Relay cursor.".into());
        }
        let mut url = self.endpoint("v1/records")?;
        if let Some(after) = after {
            url.query_pairs_mut().append_pair("after", &after);
        }
        let response = self
            .http
            .get(url)
            .bearer_auth(self.token.as_str())
            .send()
            .await
            .map_err(network_error)?;
        let bytes = bounded_body(response, MAX_PAGE_BYTES).await?;
        let page: Page = serde_json::from_slice(&bytes).map_err(|_| "Invalid Relay listing.")?;
        if page.records.len() > 128
            || page.records.iter().any(|id| !valid_digest(id))
            || page.next.as_deref().is_some_and(|id| !valid_digest(id))
        {
            return Err("Invalid Relay listing.".into());
        }
        Ok(page)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    records: Vec<String>,
    next: Option<String>,
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

async fn bounded_body(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>, String> {
    if response.status() != StatusCode::OK {
        return Err(status_error(response.status()));
    }
    if response
        .content_length()
        .is_some_and(|size| size > limit as u64)
    {
        return Err("Relay response exceeds the size limit.".into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(network_error)? {
        if chunk.len() > limit.saturating_sub(body.len()) {
            return Err("Relay response exceeds the size limit.".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn status_error(status: StatusCode) -> String {
    format!("Relay request failed (HTTP {}).", status.as_u16())
}

fn network_error(error: reqwest::Error) -> String {
    // Preserve the host's TLS fallback diagnostics without exposing URLs or credentials.
    if let Some(warning) = crate::tls_failure_warning(&error, crate::tls_disable_pq_from_env()) {
        log::warn!("{}", warning);
    }
    "Could not reach the Relay server.".into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keywrap::Protection;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const ORIGIN: &str = "https://relay.example.test/";
    const SEALED_FIXTURE: &[u8] = b"synthetic sealed credential";

    fn credential_bytes() -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            serde_json::to_vec(&serde_json::json!({ "url": ORIGIN, "token": "a".repeat(64) }))
                .unwrap(),
        )
    }

    // Only the device key wrapper is simulated. All Relay policy checks and
    // credential file operations run through the same helpers as production.
    fn store_with_protection(
        directory: &Path,
        sealed_protection: Protection,
        opened_protection: Protection,
    ) -> Result<(), String> {
        store_token_with_keywrap(
            directory,
            ORIGIN,
            "a".repeat(64),
            |bytes, allow_software| {
                assert!(!allow_software, "Relay must never opt into software keys");
                assert_eq!(bytes, credential_bytes().as_slice());
                Ok((sealed_protection, SEALED_FIXTURE.to_vec()))
            },
            |sealed| {
                assert_eq!(sealed, SEALED_FIXTURE);
                Ok((opened_protection, credential_bytes()))
            },
        )
    }

    #[test]
    fn base_url_requires_https() {
        for value in [
            "http://relay.example.test/",
            "http://127.0.0.1/",
            "ftp://relay.example.test/",
        ] {
            assert_eq!(
                base_url(value).unwrap_err(),
                "Use an HTTPS Relay origin without a path, credentials, query or fragment."
            );
        }
        assert_eq!(base_url(ORIGIN).unwrap().as_str(), ORIGIN);
        assert_eq!(
            base_url("https://relay.example.test:8443")
                .unwrap()
                .as_str(),
            "https://relay.example.test:8443/"
        );
    }

    #[test]
    fn base_url_rejects_nonpublic_targets() {
        for host in [
            "0.0.0.0",
            "10.1.2.3",
            "100.100.100.200",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "168.63.129.16",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "[::]",
            "[::1]",
            "[fc00::1]",
            "[fe80::1]",
            "[ff02::1]",
            "[::ffff:10.0.0.1]",
            "[64:ff9b::a00:1]",
            "[2002:a00:1::]",
            "localhost",
            "LOCALHOST.",
            "host.localhost",
            "host.local",
            "metadata.google.internal",
            "intranet",
            "host.lan",
            "host.home",
        ] {
            assert!(base_url(&format!("https://{host}/")).is_err(), "{host}");
        }
        for origin in [
            ORIGIN,
            "https://8.8.8.8/",
            "https://[2606:4700:4700::1111]/",
        ] {
            assert!(base_url(origin).is_ok(), "{origin}");
        }
    }

    #[test]
    fn relay_dns_rejects_nonpublic_answers() {
        let public = "8.8.8.8:443".parse().unwrap();
        for private in ["10.0.0.1:443", "169.254.169.254:443", "[fc00::1]:443"] {
            let private = private.parse().unwrap();
            assert!(checked_addresses(vec![public, private], true).is_err());
            assert!(checked_addresses(vec![private, public], true).is_err());
            // Local sidecar/Ollama destinations retain their ordinary resolver policy.
            assert!(checked_addresses(vec![private], false).is_ok());
        }
        assert!(checked_addresses(vec![], true).is_err());
        assert_eq!(checked_addresses(vec![public], true).unwrap(), vec![public]);
    }

    #[tokio::test]
    async fn host_client_enforces_relay_dns() {
        let server = MockServer::start().await;
        let url = Url::parse(&server.uri().replace("127.0.0.1", "localhost")).unwrap();
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(record()))
            .mount(&server)
            .await;
        let client = RelayClient::for_origin(url, Zeroizing::new("a".repeat(64)));
        assert_eq!(
            client.pull(&digest(&record())).await.unwrap_err(),
            "Could not reach the Relay server."
        );
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn store_token_requires_hardware_sealing() {
        let directory = tempfile::tempdir().unwrap();
        let credentials = directory.path().join("credentials");
        assert_eq!(
            store_with_protection(&credentials, Protection::Software, Protection::Tpm).unwrap_err(),
            HARDWARE_REQUIRED
        );
        assert!(!credentials.exists());
        for protection in [Protection::SecureEnclave, Protection::Tpm] {
            store_with_protection(&credentials, protection, protection).unwrap();
            assert_eq!(
                std::fs::read(credentials.join(TOKEN_FILE)).unwrap(),
                SEALED_FIXTURE
            );
        }
    }

    #[test]
    fn store_token_requires_hardware_opening() {
        let directory = tempfile::tempdir().unwrap();
        let credentials = directory.path().join("credentials");
        assert_eq!(
            store_with_protection(&credentials, Protection::Tpm, Protection::Software).unwrap_err(),
            HARDWARE_REQUIRED
        );
        assert!(!credentials.exists());
        store_with_protection(&credentials, Protection::Tpm, Protection::Tpm).unwrap();
        assert_eq!(
            std::fs::read(credentials.join(TOKEN_FILE)).unwrap(),
            SEALED_FIXTURE
        );
    }

    #[test]
    fn store_token_requires_matching_opened_credentials() {
        let directory = tempfile::tempdir().unwrap();
        let credentials = directory.path().join("credentials");
        let result = store_token_with_keywrap(
            &credentials,
            ORIGIN,
            "b".repeat(64),
            |_, _| Ok((Protection::Tpm, SEALED_FIXTURE.to_vec())),
            |_| Ok((Protection::Tpm, credential_bytes())),
        );
        assert_eq!(result.unwrap_err(), HARDWARE_REQUIRED);
        assert!(!credentials.exists());
        store_with_protection(&credentials, Protection::Tpm, Protection::Tpm).unwrap();
    }

    #[test]
    fn token_for_requires_hardware_opening() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join(TOKEN_FILE), SEALED_FIXTURE).unwrap();
        let url = base_url(ORIGIN).unwrap();
        for protection in [
            Protection::Software,
            Protection::SecureEnclave,
            Protection::Tpm,
        ] {
            let result = token_for_with_keywrap(directory.path(), &url, |sealed| {
                assert_eq!(sealed, SEALED_FIXTURE);
                Ok((protection, credential_bytes()))
            });
            if protection == Protection::Software {
                assert_eq!(result.unwrap_err(), HARDWARE_REQUIRED);
            } else {
                assert_eq!(result.unwrap().as_str(), "a".repeat(64));
            }
        }
    }

    #[test]
    fn token_for_requires_bound_origin() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join(TOKEN_FILE), SEALED_FIXTURE).unwrap();
        for value in [
            "https://other.example.test/",
            "https://relay.example.test:8443/",
        ] {
            let result =
                token_for_with_keywrap(directory.path(), &base_url(value).unwrap(), |_| {
                    Ok((Protection::Tpm, credential_bytes()))
                });
            assert_eq!(
                result.unwrap_err(),
                "Save an access token for this Relay URL before enabling it."
            );
        }
        for value in [ORIGIN, "https://RELAY.example.test:443"] {
            let token = token_for_with_keywrap(directory.path(), &base_url(value).unwrap(), |_| {
                Ok((Protection::Tpm, credential_bytes()))
            })
            .unwrap();
            assert_eq!(token.as_str(), "a".repeat(64));
        }
    }

    // Only transport framing is under test; sync_crypto owns age decryption.
    fn record() -> Vec<u8> {
        [AGE_MAGIC, b"synthetic opaque ciphertext"].concat()
    }

    fn digest(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    fn client(server: &MockServer) -> RelayClient {
        // Bypass hardware enrollment and HTTPS URL validation only in this fixture.
        // The HTTP implementation, including its redirect policy, is the host's.
        RelayClient {
            http: crate::http_client(),
            url: Url::parse(&server.uri()).unwrap(),
            token: Zeroizing::new("a".repeat(64)),
        }
    }

    #[test]
    fn off_refuses_before_url_or_credentials_are_read() {
        let directory = tempfile::tempdir().unwrap();
        let missing_credentials = directory.path().join("absent");
        for url in ["not a URL", "https://relay.example.test/"] {
            let result = RelayClient::new(
                Config {
                    mode: Mode::Off,
                    url: url.into(),
                },
                &missing_credentials,
            );
            assert_eq!(
                result.err().as_deref(),
                Some("Relay is off. No records are sent.")
            );
        }
        assert!(!missing_credentials.exists());
    }

    #[tokio::test]
    async fn pull_rejects_changed_ciphertext() {
        let server = MockServer::start().await;
        let client = client(&server);
        let original = record();
        let id = digest(&original);
        let endpoint = format!("/v1/records/{id}");
        Mock::given(method("GET"))
            .and(path(&endpoint))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(original.clone()))
            .expect(1)
            .mount(&server)
            .await;
        assert_eq!(client.pull(&id).await.unwrap(), original);
        server.verify().await;
        server.reset().await;

        let changed = [original.as_slice(), b"changed"].concat();
        Mock::given(method("GET"))
            .and(path(&endpoint))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(changed))
            .expect(1)
            .mount(&server)
            .await;
        assert_eq!(
            client.pull(&id).await.unwrap_err(),
            "Relay record integrity check failed."
        );
    }

    #[tokio::test]
    async fn pull_rejects_non_age_with_matching_digest() {
        let server = MockServer::start().await;
        let bytes = b"not an age record";
        let id = digest(bytes);
        Mock::given(method("GET"))
            .and(path(format!("/v1/records/{id}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes.to_vec()))
            .expect(1)
            .mount(&server)
            .await;
        assert_eq!(
            client(&server).pull(&id).await.unwrap_err(),
            "Relay record integrity check failed."
        );
    }

    #[tokio::test]
    async fn push_refuses_non_age_before_sending() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;
        let client = client(&server);
        assert_eq!(
            client
                .push(b"not an age record".to_vec())
                .await
                .unwrap_err(),
            "Relay requires an age record no larger than 8 MiB."
        );
        assert!(server.received_requests().await.unwrap().is_empty());
        let bytes = record();
        assert_eq!(client.push(bytes.clone()).await.unwrap(), digest(&bytes));
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].body, bytes);
    }

    #[tokio::test]
    async fn push_refuses_oversized_age_before_sending() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;
        let client = client(&server);
        let mut bytes = record();
        bytes.resize(MAX_RECORD + 1, b'x');
        assert_eq!(
            client.push(bytes.clone()).await.unwrap_err(),
            "Relay requires an age record no larger than 8 MiB."
        );
        assert!(server.received_requests().await.unwrap().is_empty());
        bytes.truncate(MAX_RECORD);
        assert_eq!(client.push(bytes.clone()).await.unwrap(), digest(&bytes));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn bounded_body_rejects_oversized_content_length() {
        const LIMIT: usize = 32;
        // No body is sent: the advertised size must be refused before reading it.
        let response = framed_response(format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            LIMIT + 1
        ))
        .await;
        assert_eq!(response.content_length(), Some((LIMIT + 1) as u64));
        assert_eq!(
            bounded_body(response, LIMIT).await.unwrap_err(),
            "Relay response exceeds the size limit."
        );

        for size in [0, LIMIT - 1, LIMIT] {
            let body = "x".repeat(size);
            let response = framed_response(format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n{body}"
            ))
            .await;
            assert_eq!(
                bounded_body(response, LIMIT).await.unwrap(),
                body.as_bytes()
            );
        }
    }

    #[tokio::test]
    async fn bounded_body_caps_chunked_responses() {
        const LIMIT: usize = 32;
        for size in [0, LIMIT - 1, LIMIT, LIMIT + 1] {
            let body = "x".repeat(size);
            // Each HTTP chunk fits individually; their combined size is bounded.
            let mut framed = String::from(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            );
            for chunk in body.as_bytes().chunks(16) {
                framed.push_str(&format!(
                    "{:x}\r\n{}\r\n",
                    chunk.len(),
                    std::str::from_utf8(chunk).unwrap()
                ));
            }
            framed.push_str("0\r\n\r\n");
            let response = framed_response(framed).await;
            assert_eq!(response.content_length(), None);
            let result = bounded_body(response, LIMIT).await;
            if size > LIMIT {
                assert_eq!(
                    result.unwrap_err(),
                    "Relay response exceeds the size limit."
                );
            } else {
                assert_eq!(result.unwrap(), body.as_bytes());
            }
        }
    }

    // A single loopback response with explicit framing, using the production client.
    // Finite writes and a closed socket avoid timing-dependent rejection assertions.
    async fn framed_response(framed: String) -> reqwest::Response {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
                assert!(request.len() < 4096);
            }
            socket.write_all(framed.as_bytes()).await.unwrap();
            socket.shutdown().await.unwrap();
        });
        let response = crate::http_client()
            .get(format!("http://{address}/"))
            .send()
            .await
            .unwrap();
        server.await.unwrap();
        response
    }

    #[tokio::test]
    async fn redirects_are_refused() {
        let source = MockServer::start().await;
        let destination = MockServer::start().await;
        let bytes = record();
        let id = digest(&bytes);
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes.clone()))
            .mount(&destination)
            .await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&destination)
            .await;
        Mock::given(path(format!("/v1/records/{id}")))
            .respond_with(ResponseTemplate::new(307).insert_header("Location", destination.uri()))
            .expect(2)
            .mount(&source)
            .await;
        let client = client(&source);
        let pull = client.pull(&id).await;
        let push = client.push(bytes).await;
        assert!(destination.received_requests().await.unwrap().is_empty());
        assert_eq!(pull.unwrap_err(), "Relay request failed (HTTP 307).");
        assert_eq!(push.unwrap_err(), "Relay request failed (HTTP 307).");
    }
}
