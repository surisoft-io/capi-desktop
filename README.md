# CAPI Desktop

A desktop viewer for CAPI nodes: routes (REST, WebSocket/SSE, WebDAV), invalid services, per-service
detail and the trust store. It is the routes viewer from `capi-core/tools`, packaged so it needs no
Python and **opens no port**: the page talks to the app over in-process IPC, and the app calls the
nodes, Consul and the token issuer directly from your machine.

It needs the same network reach as the Python helper: Consul and the nodes' admin ports.

## Run

Requires Rust (`brew install rustup && rustup default stable`) and Node.

```sh
npm install
npm run dev      # copies the viewer page from ../capi-core and starts the app
npm run build    # installers in src-tauri/target/release/bundle/
```

`npm run sync-ui` copies `../capi-core/tools/capi-routes-viewer.html` into `ui/index.html` and adds one
`<script src="tauri-shim.js">` tag. Set `CAPI_VIEWER_HTML` to copy it from somewhere else. The page
itself is not edited: the shim turns its `fetch("/proxy" | "/token" | "/discover")` calls into IPC.

## What it may call

Rust commands in `src-tauri/src/commands.rs`, with the Python helper's rules (`src/allow.rs`):

| Command | Calls |
|---|---|
| `proxy` | GET `/info/routes`, `/info/wsroutes`, `/info/webdavroutes`, `/info/invalid-services`, `/info/truststore`, `/info/capi`, `/info/health`, `/info/(routes\|openapi)/<id>`; PUT `/info/truststore` (one PEM); DELETE `/info/truststore/<alias>` |
| `discover` | GET `<consul>/v1/health/service/capi-admin` |
| `token` | OIDC discovery + client-credentials grant; the secret is only re-sent to the same host on a redirect |

Node and Consul addresses must be `scheme://host[:port]` and nothing else. Tokens and secrets are used
for one call and never stored or logged. The page has no Tauri permissions beyond `core:default`.

## TLS

The **TLS** menu:

- **Trust CA certificate…** — import the PEM of the CA that signs the nodes' (or Consul's, or the
  issuer's) certificates. Kept in the app config directory (`trusted-cas.json`). The OS trust store is
  always used too, so a corporate CA installed on the machine already works.
- **Skip TLS verification (unsafe)** — the equivalent of the helper's `--insecure`. Never saved: it
  lasts until you turn it off or quit, and the window title says it is on.

### Nodes reached by IP

Nodes register an IP (or internal host name) in Consul, and their certificate rarely names it. When
a node's `capi-admin` registration carries **`admin-tls-name`**, the app dials the registered address
and verifies the certificate against that name. The chain is still verified in full. This is the same
thing CAPI's own peers do with `admin.mcp.peerTlsName`. Publish it with:

```yaml
capi:
  admin:
    mcp:
      consul:
        meta:
          - admin-tls-name: <a DNS name in the admin certificate>
```

Discovery saves the names, so the nodes still verify after a restart. **TLS ▸ Show trusted CA
certificates** lists them.

## Building for macOS, Windows and Linux

Each installer must be built on its own OS. `.github/workflows/build.yml` does it on GitHub's
runners: **Actions ▸ build ▸ Run workflow**, then download the three artifacts from the run.

| Artifact | Contains |
|---|---|
| `capi-desktop-macos-universal` | `.dmg` (Apple silicon and Intel) |
| `capi-desktop-windows-x64` | `.msi` and setup `.exe` |
| `capi-desktop-linux-x64` | `.AppImage`, `.deb`, `.rpm` |

On a Mac, `npx tauri build --target universal-apple-darwin` builds the `.dmg` locally (needs
`rustup target add aarch64-apple-darwin x86_64-apple-darwin`).

## Sharing unsigned builds

The builds are not signed yet, so each OS warns the first time:

- **macOS:** "cannot be opened" or "is damaged". After dragging the app to Applications, run
  `xattr -dr com.apple.quarantine "/Applications/CAPI Desktop.app"`, or open it once and allow it in
  System Settings ▸ Privacy & Security ▸ Open Anyway.
- **Windows:** SmartScreen "Windows protected your PC" ▸ More info ▸ Run anyway.
- **Linux:** `chmod +x CAPI*.AppImage` and run it, or install the `.deb` / `.rpm`.

Fine for colleagues trying it out; customers need signed builds.

## Not done yet

- Signing: macOS notarisation and a Windows code-signing certificate, needed before handing it to
  customers.
- Consul token and client secret in the OS keychain (today they are typed each session, as in the
  browser version).
- Auto-update.
