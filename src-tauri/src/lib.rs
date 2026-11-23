mod allow;
mod commands;
mod tls;

use tauri::{
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu},
    AppHandle, Manager,
};
use tauri_plugin_dialog::{DialogExt, MessageDialogKind};
use tls::Tls;

const TITLE: &str = "CAPI Desktop";

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let config_dir = app.path().app_config_dir()?;
            app.manage(Tls::load(config_dir)?);

            let trust = MenuItem::with_id(app, "trust-ca", "Trust CA certificate…", true, None::<&str>)?;
            let list = MenuItem::with_id(app, "list-ca", "Show trusted CA certificates", true, None::<&str>)?;
            let clear = MenuItem::with_id(app, "clear-ca", "Remove trusted CA certificates", true, None::<&str>)?;
            let insecure =
                CheckMenuItem::with_id(app, "insecure", "Skip TLS verification (unsafe)", true, false, None::<&str>)?;
            let tls_menu = Submenu::with_items(
                app,
                "TLS",
                true,
                &[&trust, &list, &clear, &PredefinedMenuItem::separator(app)?, &insecure],
            )?;
            // The platform's default menu keeps Edit (copy/paste) and Window working; TLS is added to it.
            let menu = Menu::default(app.handle())?;
            menu.append(&tls_menu)?;
            app.set_menu(menu)?;

            app.on_menu_event(move |app, event| match event.id().as_ref() {
                "trust-ca" => pick_ca(app),
                "list-ca" => {
                    let tls = app.state::<Tls>();
                    let names = tls.trusted();
                    let mut msg = if names.is_empty() {
                        "Only the operating system's trust store is used.".to_string()
                    } else {
                        format!("Trusted in addition to the operating system's store:\n\n{}", names.join("\n"))
                    };
                    let nodes = tls.node_names();
                    if !nodes.is_empty() {
                        let lines: Vec<String> = nodes.iter().map(|(a, n)| format!("{a} → {n}")).collect();
                        msg.push_str(&format!(
                            "\n\nNode certificates checked against (admin-tls-name from Consul):\n\n{}",
                            lines.join("\n")
                        ));
                    }
                    info(app, &msg);
                }
                "clear-ca" => match app.state::<Tls>().clear() {
                    Ok(()) => info(app, "Imported CA certificates removed. Only the operating system's trust store is used."),
                    Err(e) => warn(app, &e),
                },
                "insecure" => {
                    let on = insecure.is_checked().unwrap_or(false);
                    if let Err(e) = app.state::<Tls>().set_insecure(on) {
                        warn(app, &e);
                        return;
                    }
                    set_title(app, on);
                    if on {
                        warn(
                            app,
                            "TLS verification is off until you turn it back on or quit the app. Any server can \
                             pretend to be a node, and tokens are sent to it. Import the CA that signs the nodes' \
                             certificates instead (TLS ▸ Trust CA certificate…).",
                        );
                    }
                }
                _ => {}
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![commands::proxy, commands::discover, commands::token])
        .run(tauri::generate_context!())
        .expect("error while running CAPI Desktop");
}

fn pick_ca(app: &AppHandle) {
    let handle = app.clone();
    app.dialog()
        .file()
        .set_title("CA certificate (PEM) that signs the nodes' certificates")
        .add_filter("PEM certificate", &["pem", "crt", "cer"])
        .pick_file(move |picked| {
            let Some(path) = picked.and_then(|p| p.into_path().ok()) else { return };
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let result = std::fs::read_to_string(&path)
                .map_err(|e| format!("{}: {e}", path.display()))
                .and_then(|pem| handle.state::<Tls>().add(name.clone(), pem));
            match result {
                Ok(n) => info(&handle, &format!("{name}: {n} certificate(s) trusted for node, Consul and issuer calls.")),
                Err(e) => warn(&handle, &e),
            }
        });
}

fn set_title(app: &AppHandle, insecure: bool) {
    if let Some(w) = app.get_webview_window("main") {
        let title = if insecure { format!("{TITLE} — ⚠ TLS verification OFF") } else { TITLE.to_string() };
        let _ = w.set_title(&title);
    }
}

fn info(app: &AppHandle, msg: &str) {
    app.dialog().message(msg).title(TITLE).kind(MessageDialogKind::Info).show(|_| {});
}

fn warn(app: &AppHandle, msg: &str) {
    app.dialog().message(msg).title(TITLE).kind(MessageDialogKind::Warning).show(|_| {});
}
