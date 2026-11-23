// The viewer page calls its local helper with fetch("/proxy" | "/token" | "/discover").
// In the desktop app there is no helper and no port: those three calls go to Rust commands over
// Tauri IPC, and come back as a Response so the page code does not change.
(() => {
  const invoke = window.__TAURI__.core.invoke;
  const routes = { "/proxy": "proxy", "/token": "token", "/discover": "discover" };
  const nativeFetch = window.fetch.bind(window);
  window.fetch = async (input, init = {}) => {
    const command = typeof input === "string" ? routes[input] : undefined;
    if (!command) return nativeFetch(input, init);
    let out;
    try {
      out = await invoke(command, { req: JSON.parse(init.body || "{}") });
    } catch (e) {
      out = { error: String(e) };
    }
    return new Response(JSON.stringify(out), { status: 200, headers: { "Content-Type": "application/json" } });
  };
})();
