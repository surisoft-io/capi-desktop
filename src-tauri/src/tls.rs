//! HTTP clients and what they trust.
//!
//! Trust is the OS trust store plus any CA certificates the user imported (TLS menu). The imported
//! certificates are kept in the app's config directory. "Skip TLS verification" is deliberately NOT
//! saved: it lasts until the app quits, and the window title says it is on.
//!
//! Node certificate names: nodes register an IP (or an internal host name) in Consul, while their
//! certificate names a DNS name. A node whose `capi-admin` registration carries `admin-tls-name` is
//! dialled at its registered address and its certificate is checked against that name, as CAPI's own
//! peers do with `admin.mcp.peerTlsName`. The chain is still verified in full; only which name is
//! expected changes, and it is a name the operator published, not anything the certificate says.

use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::{Mutex, RwLock},
    time::Duration,
};

pub const TIMEOUT: Duration = Duration::from_secs(10);
const USER_AGENT: &str = concat!("capi-desktop/", env!("CARGO_PKG_VERSION"));

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct TrustedCa {
    /// The file it was imported from, to show the user; not used for anything else.
    pub name: String,
    pub pem: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Saved {
    pub cas: Vec<TrustedCa>,
    /// `host:port` as registered in Consul → the DNS name its certificate must carry.
    #[serde(default)]
    pub node_names: BTreeMap<String, String>,
}

#[derive(Clone)]
pub struct Clients {
    /// Follows redirects (at most 5). reqwest drops `Authorization` when a redirect changes host.
    pub follow: reqwest::Client,
    /// Never follows: the token request handles redirects itself so the secret is never re-sent to
    /// another host.
    pub no_redirect: reqwest::Client,
}

pub struct Tls {
    file: PathBuf,
    saved: RwLock<Saved>,
    insecure: RwLock<bool>,
    clients: RwLock<Clients>,
    /// One client per (certificate name, address): reqwest pins a name to addresses per client.
    pinned: Mutex<HashMap<(String, SocketAddr), reqwest::Client>>,
}

impl Tls {
    pub fn load(config_dir: PathBuf) -> Result<Self, String> {
        let file = config_dir.join("trusted-cas.json");
        let saved: Saved = match fs::read(&file) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", file.display()))?,
            Err(_) => Saved::default(),
        };
        let clients = build(&saved.cas, false)?;
        Ok(Self {
            file,
            saved: RwLock::new(saved),
            insecure: RwLock::new(false),
            clients: RwLock::new(clients),
            pinned: Mutex::new(HashMap::new()),
        })
    }

    pub fn clients(&self) -> Clients {
        self.clients.read().unwrap().clone()
    }

    pub fn insecure(&self) -> bool {
        *self.insecure.read().unwrap()
    }

    pub fn trusted(&self) -> Vec<String> {
        self.saved.read().unwrap().cas.iter().map(|c| c.name.clone()).collect()
    }

    pub fn node_names(&self) -> BTreeMap<String, String> {
        self.saved.read().unwrap().node_names.clone()
    }

    /// The certificate name for a node registered at `authority` (`host:port`), if Consul gave one.
    pub fn node_name(&self, authority: &str) -> Option<String> {
        self.saved.read().unwrap().node_names.get(authority).cloned()
    }

    /// Records what discovery found: `authority` → name, or no name (removes a stale one).
    /// Saved so the nodes still verify after a restart without running discovery again.
    pub fn record_node_names(&self, found: Vec<(String, Option<String>)>) -> Result<(), String> {
        let mut saved = self.saved.read().unwrap().clone();
        let before = saved.node_names.clone();
        for (authority, name) in found {
            match name {
                Some(n) => saved.node_names.insert(authority, n),
                None => saved.node_names.remove(&authority),
            };
        }
        if saved.node_names == before {
            return Ok(());
        }
        self.save(&saved)?;
        *self.saved.write().unwrap() = saved;
        Ok(())
    }

    /// A client that sends requests for `https://<name>:port` to `addr` and verifies the
    /// certificate against `name`. Follows no redirects: a node's admin API never redirects, and a
    /// redirect would leave the pinned address.
    pub fn pinned(&self, name: &str, addr: SocketAddr) -> Result<reqwest::Client, String> {
        let key = (name.to_string(), addr);
        if let Some(c) = self.pinned.lock().unwrap().get(&key) {
            return Ok(c.clone());
        }
        let cas = self.saved.read().unwrap().cas.clone();
        let client = make(&cas, self.insecure(), reqwest::redirect::Policy::none(), Some((name, addr)))?;
        self.pinned.lock().unwrap().insert(key, client.clone());
        Ok(client)
    }

    /// Adds the CA certificate(s) in one PEM file. Returns how many certificates it contained.
    pub fn add(&self, name: String, pem: String) -> Result<usize, String> {
        let count = check_cas(&pem)?;
        let mut cas = self.saved.read().unwrap().cas.clone();
        cas.retain(|c| c.pem != pem);
        cas.push(TrustedCa { name, pem });
        self.apply(cas)?;
        Ok(count)
    }

    pub fn clear(&self) -> Result<(), String> {
        self.apply(Vec::new())
    }

    pub fn set_insecure(&self, on: bool) -> Result<(), String> {
        let clients = build(&self.saved.read().unwrap().cas, on)?;
        *self.insecure.write().unwrap() = on;
        *self.clients.write().unwrap() = clients;
        self.pinned.lock().unwrap().clear();
        Ok(())
    }

    fn apply(&self, cas: Vec<TrustedCa>) -> Result<(), String> {
        let clients = build(&cas, self.insecure())?;
        let mut saved = self.saved.read().unwrap().clone();
        saved.cas = cas;
        self.save(&saved)?;
        *self.saved.write().unwrap() = saved;
        *self.clients.write().unwrap() = clients;
        self.pinned.lock().unwrap().clear();
        Ok(())
    }

    fn save(&self, saved: &Saved) -> Result<(), String> {
        if let Some(dir) = self.file.parent() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        fs::write(&self.file, serde_json::to_vec_pretty(saved).unwrap()).map_err(|e| e.to_string())
    }
}

/// Every certificate in the file must be a CA. The usual mistake is importing the server's own
/// certificate (exported from a browser); rustls never accepts that as an issuer, so the import
/// would succeed and every call would still fail with UnknownIssuer. Returns the count.
fn check_cas(pem: &str) -> Result<usize, String> {
    use x509_parser::pem::Pem;
    let mut count = 0;
    for block in Pem::iter_from_buffer(pem.as_bytes()) {
        let block = block.map_err(|e| format!("Not a PEM certificate file: {e}"))?;
        if block.label != "CERTIFICATE" {
            continue;
        }
        let cert = block.parse_x509().map_err(|e| format!("Unreadable certificate: {e}"))?;
        let is_ca = matches!(cert.basic_constraints(), Ok(Some(bc)) if bc.value.ca);
        if !is_ca {
            return Err(format!(
                "{} is a server certificate, not a CA.\n\nImport the certificate of its issuer instead:\n{}\n\n\
                 (or that issuer's root CA).",
                cert.subject(),
                cert.issuer()
            ));
        }
        count += 1;
    }
    if count == 0 {
        return Err("No certificate found in the file".into());
    }
    Ok(count)
}

fn build(cas: &[TrustedCa], insecure: bool) -> Result<Clients, String> {
    Ok(Clients {
        follow: make(cas, insecure, reqwest::redirect::Policy::limited(5), None)?,
        no_redirect: make(cas, insecure, reqwest::redirect::Policy::none(), None)?,
    })
}

fn make(
    cas: &[TrustedCa],
    insecure: bool,
    policy: reqwest::redirect::Policy,
    pin: Option<(&str, SocketAddr)>,
) -> Result<reqwest::Client, String> {
    let mut b = reqwest::Client::builder().user_agent(USER_AGENT).timeout(TIMEOUT).redirect(policy);
    for ca in cas {
        for cert in reqwest::Certificate::from_pem_bundle(ca.pem.as_bytes()).map_err(|e| e.to_string())? {
            b = b.add_root_certificate(cert);
        }
    }
    if let Some((name, addr)) = pin {
        b = b.resolve(name, addr);
    }
    if insecure {
        b = b.danger_accept_invalid_certs(true);
    }
    b.build().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::check_cas;

    const CA: &str = include_str!("testdata/ca.pem");
    const LEAF: &str = include_str!("testdata/leaf.pem");

    #[test]
    fn a_ca_is_accepted() {
        assert_eq!(check_cas(CA), Ok(1));
    }

    #[test]
    fn a_server_certificate_is_refused_and_names_its_issuer() {
        let err = check_cas(LEAF).unwrap_err();
        assert!(err.contains("server certificate"), "{err}");
        assert!(err.contains("node.example.com"), "{err}");
    }

    #[test]
    fn one_server_certificate_in_a_bundle_refuses_the_bundle() {
        assert!(check_cas(&format!("{CA}{LEAF}")).is_err());
    }

    #[test]
    fn a_file_without_certificates_is_refused() {
        assert!(check_cas("hello").is_err());
    }
}
