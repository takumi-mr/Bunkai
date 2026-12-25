//! Bunkai desktop app: the UI calls the same HTTP API as in browser mode, over
//! the `bunkai:` URL scheme, which is answered in process (no network port).

use bunkai_api::Desktop;
use bunkai_service::Service;
use std::sync::Arc;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    bunkai_service::deep::prepare_shared_pool();
    let desktop = Desktop {
        startup_file: std::env::args().skip(1).find(|a| !a.starts_with('-')),
        settings: bunkai_service::settings::default_path(),
    };
    let router = bunkai_api::router(
        Arc::new(Service::with_background_decompile()),
        Some(desktop),
    );
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .register_asynchronous_uri_scheme_protocol("bunkai", move |_, request, responder| {
            let router = router.clone();
            tauri::async_runtime::spawn(async move {
                responder.respond(bunkai_api::respond(router, request).await);
            });
        })
        .run(tauri::generate_context!())
        .expect("error while running Bunkai");
}
