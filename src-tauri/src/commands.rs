//! The three calls the viewer page makes. Each mirrors an endpoint of the Python helper
//! (`/proxy`, `/discover`, `/token`) and answers with the same JSON, so the page does not change.
//! Errors go back as `{"error": "..."}`, never as a rejected promise, as the page expects.
//!
//! Tokens and secrets arrive with each call, are used for that call only, and are never stored or
//! logged.

use crate::{allow, tls::Tls};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::{collections::BTreeMap, error::Error};
use tauri::State;
use url::Url;

type Reply = Result<Value, String>;

fn error(msg: impl Into<String>) -> Reply {
    Ok(json!({ "error": msg.into() }))
}

/// reqwest's top-level message is "error sending request"; the cause (DNS, refused, TLS) is in the
/// source chain.
fn describe(e: &reqwest::Error) -> String {
    let mut out = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        out.push_str(": ");
        out.push_str(&s.to_string());
        source = s.source();
    }
    out
}

fn text(s: &Option<String>) -> String {
    s.as_deref().unwrap_or("").trim().to_string()
}

#[derive(Deserialize)]
pub struct ProxyReq {
    node: Option<String>,
    token: Option<String>,
    path: Option<String>,
    method: Option<String>,
    body: Option<String>,
}

#[tauri::command]
pub async fn proxy(tls: State<'_, Tls>, req: ProxyReq) -> Reply {
    let Some(base) = allow::base_url(&text(&req.node)) else {
        return error("Node must be a base URL like http://host:8381");
    };
    let path = req.path.clone().unwrap_or_else(|| allow::ALLOWED_PATHS[0].to_string());
    let method = req.method.clone().unwrap_or_else(|| "GET".into()).to_uppercase();
    if let Some(why) = allow::refused(&method, &path, req.body.as_deref()) {
        return error(why);
    }

    let (client, url) = match node_target(&tls, &base).await {
        Ok(Some((client, target))) => (client, format!("{target}{path}")),
        Ok(None) => (tls.clients().follow, format!("{base}{path}")),
        Err(e) => return error(e),
    };
    let mut call = match method.as_str() {
        "PUT" => client
            .put(&url)
            .header("Content-Type", "application/x-pem-file")
            .body(req.body.clone().unwrap_or_default()),
        "POST" => client
            .post(&url)
            .header("Content-Type", "application/json")
            .body(req.body.clone().unwrap_or_default()),
        "DELETE" => client.delete(&url),
        _ => client.get(&url),
    }
    .header("Accept", "application/json");
    let token = text(&req.token);
    if !token.is_empty() {
        call = call.bearer_auth(token);
    }
    if method != "GET" {
        eprintln!("[capi-desktop] {method} {base}{path}");
    }
    match call.send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let body = resp.bytes().await.map_err(|e| describe(&e))?;
            Ok(json!({ "status": status, "body": String::from_utf8_lossy(&body) }))
        }
        Err(e) => {
            let mut msg = describe(&e);
            if msg.contains("not valid for name") {
                msg.push_str(
                    ". The node is reached at the address it registered in Consul, which its certificate \
                     does not name. Publish the DNS name its certificate does carry as `admin-tls-name` in \
                     the node's capi-admin registration (capi.admin.mcp.consul.meta), then run Discover again.",
                );
            }
            error(msg)
        }
    }
}

/// `host:port` of a base URL, as the key for node certificate names.
fn authority(base: &str) -> Option<String> {
    let url = Url::parse(base).ok()?;
    Some(format!("{}:{}", url.host_str()?, url.port_or_known_default()?))
}

/// For an https node with a published certificate name: a client that dials the node's registered
/// address and verifies the certificate against that name, and the base URL to request.
async fn node_target(tls: &Tls, base: &str) -> Result<Option<(reqwest::Client, String)>, String> {
    if !base.starts_with("https://") {
        return Ok(None);
    }
    let Some(authority) = authority(base) else { return Ok(None) };
    let Some(name) = tls.node_name(&authority) else { return Ok(None) };
    let lookup = authority.clone();
    let addr = tauri::async_runtime::spawn_blocking(move || {
        use std::net::ToSocketAddrs;
        lookup.to_socket_addrs().ok().and_then(|mut a| a.next())
    })
    .await
    .map_err(|e| e.to_string())?
    .ok_or_else(|| format!("Cannot resolve {authority}"))?;
    let client = tls.pinned(&name, addr)?;
    Ok(Some((client, format!("https://{name}:{}", addr.port()))))
}

#[derive(Deserialize)]
pub struct DiscoverReq {
    consul: Option<String>,
    token: Option<String>,
    cluster: Option<String>,
}

/// The capi-admin registrations in one Consul: every node of the requested CAPI instance (meta
/// `capi-cluster`), with its health, plus the names of the other instances registered there.
#[tauri::command]
pub async fn discover(tls: State<'_, Tls>, req: DiscoverReq) -> Reply {
    let Some(base) = allow::base_url(&text(&req.consul)) else {
        return error("Consul must be a base URL like https://consul.example.com:8500");
    };
    let cluster = match text(&req.cluster) {
        c if c.is_empty() => "default".to_string(),
        c => c,
    };
    // Not ?passing: a node failing its TTL check is shown, unselected, rather than hidden.
    let url = format!("{base}/v1/health/service/capi-admin");
    let mut call = tls.clients().follow.get(&url).header("Accept", "application/json");
    let token = text(&req.token);
    if !token.is_empty() {
        call = call.bearer_auth(token); // as CAPI itself calls Consul
    }
    let resp = match call.send().await {
        Ok(r) => r,
        Err(e) => return error(format!("{url}: {}", describe(&e))),
    };
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let snippet: String = body.chars().take(200).collect();
        return error(format!("Consul answered HTTP {}: {snippet}", status.as_u16()));
    }
    let entries: Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => return error(format!("{url}: not JSON: {e}")),
    };

    let mut nodes = Vec::new();
    let mut names: Vec<(String, Option<String>)> = Vec::new();
    let mut clusters: BTreeMap<String, u64> = BTreeMap::new();
    for entry in entries.as_array().into_iter().flatten() {
        let svc = &entry["Service"];
        let meta = &svc["Meta"];
        let name = meta["capi-cluster"].as_str().filter(|s| !s.is_empty()).unwrap_or("default");
        *clusters.entry(name.to_string()).or_default() += 1;
        if name != cluster {
            continue;
        }
        let address = svc["Address"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| entry["Node"]["Address"].as_str())
            .unwrap_or("");
        let port = svc["Port"].as_u64().unwrap_or(0);
        if address.is_empty() || port == 0 {
            continue;
        }
        let scheme = if meta["admin-scheme"].as_str() == Some("https") { "https" } else { "http" };
        let host = if address.contains(':') { format!("[{address}]") } else { address.to_string() };
        let checks: Vec<&str> = entry["Checks"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|c| c["Status"].as_str().unwrap_or(""))
            .collect();
        let health = if checks.iter().all(|s| *s == "passing") {
            "passing"
        } else if checks.contains(&"critical") {
            "critical"
        } else {
            "warning"
        };
        let tls_name = meta["admin-tls-name"].as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        if scheme == "https" {
            names.push((format!("{host}:{port}"), tls_name.clone()));
        }
        nodes.push(json!({
            "id": svc["ID"],
            "tlsName": tls_name,
            "url": format!("{scheme}://{host}:{port}"),
            "status": health,
            "version": meta["capi-version"],
            "consulNode": entry["Node"]["Node"],
        }));
    }
    nodes.sort_by(|a, b| {
        let key = |n: &Value| (n["status"] != "passing", n["url"].as_str().unwrap_or("").to_string());
        key(a).cmp(&key(b))
    });
    if let Err(e) = tls.record_node_names(names) {
        eprintln!("[capi-desktop] could not save node certificate names: {e}");
    }
    Ok(json!({ "cluster": cluster, "nodes": nodes, "clusters": clusters }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenReq {
    issuer: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
}

/// Client-credentials grant against the issuer's token endpoint (found by OIDC discovery).
#[tauri::command]
pub async fn token(tls: State<'_, Tls>, req: TokenReq) -> Reply {
    let issuer = text(&req.issuer).trim_end_matches('/').to_string();
    let client_id = text(&req.client_id);
    let secret = req.client_secret.clone().unwrap_or_default();
    let issuer_ok = Url::parse(&issuer)
        .map(|u| matches!(u.scheme(), "http" | "https") && u.host().is_some())
        .unwrap_or(false);
    if !issuer_ok || client_id.is_empty() {
        return error("Issuer must be an http(s) URL and the client id is required");
    }
    let clients = tls.clients();

    let discovery = format!("{issuer}/.well-known/openid-configuration");
    let config = match get_json(&clients.follow, &discovery).await {
        Ok(v) => v,
        Err(e) => return error(format!("discovery failed: {e}")),
    };
    let Some(endpoint) = config["token_endpoint"].as_str().map(str::to_string) else {
        return error(format!("No token_endpoint in {discovery}"));
    };
    let form = [
        ("grant_type", "client_credentials"),
        ("client_id", client_id.as_str()),
        ("client_secret", secret.as_str()),
    ];
    match post_form(&clients.no_redirect, &endpoint, &form).await {
        Ok((body, url)) => match body["access_token"].as_str() {
            Some(t) => Ok(json!({ "access_token": t, "expires_in": body["expires_in"] })),
            None => error(format!("{url} returned no access_token")),
        },
        Err(e) => error(format!("token request failed: {e}")),
    }
}

async fn get_json(client: &reqwest::Client, url: &str) -> Result<Value, String> {
    let resp = client
        .get(url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| format!("at {url}: {}", describe(&e)))?;
    read_json(resp, url).await
}

/// POSTs the form, re-POSTing on a redirect (a body-less GET would get 405 from a token endpoint),
/// typically OIDC discovery advertising http:// behind an ingress that redirects to https://.
/// The credentials are only ever re-sent to the same host.
async fn post_form(client: &reqwest::Client, url: &str, form: &[(&str, &str)]) -> Result<(Value, String), String> {
    let mut url = Url::parse(url).map_err(|e| format!("bad token endpoint {url}: {e}"))?;
    let host = url.host_str().map(str::to_string);
    for _ in 0..=3 {
        let resp = client
            .post(url.clone())
            .header("Accept", "application/json")
            .form(form)
            .send()
            .await
            .map_err(|e| format!("at {url}: {}", describe(&e)))?;
        if resp.status().is_redirection() {
            if let Some(location) = resp.headers().get("Location").and_then(|l| l.to_str().ok()) {
                let target = url.join(location).map_err(|e| format!("bad redirect from {url}: {e}"))?;
                if target.host_str().map(str::to_string) != host {
                    return Err(format!("redirected to another host ({target}); not re-sending the client secret there"));
                }
                url = target;
                continue;
            }
        }
        let shown = url.to_string();
        return read_json(resp, &shown).await.map(|v| (v, shown));
    }
    Err(format!("too many redirects (last: {url})"))
}

async fn read_json(resp: reqwest::Response, url: &str) -> Result<Value, String> {
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let detail = serde_json::from_str::<Map<String, Value>>(&body)
            .ok()
            .and_then(|j| {
                j.get("error_description").or_else(|| j.get("error")).and_then(Value::as_str).map(str::to_string)
            })
            .unwrap_or(body);
        let detail: String = detail.chars().take(300).collect();
        return Err(format!("HTTP {} from {url}: {detail}", status.as_u16()));
    }
    serde_json::from_str(&body).map_err(|e| format!("{url}: not JSON: {e}"))
}
