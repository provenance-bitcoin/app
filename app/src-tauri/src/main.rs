#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use hob_provenance::api::{default_dir, Api};
use hob_provenance::json::Json;
use std::sync::Arc;

#[tauri::command]
async fn api(state: tauri::State<'_, Arc<Api>>, cmd: String, args: String) -> Result<String, String> {
    let engine = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let parsed = Json::parse(&args)?;
        engine.call(&cmd, &parsed).map(|j| j.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Arc::new(Api::new(default_dir())))
        .invoke_handler(tauri::generate_handler![api])
        .run(tauri::generate_context!())
        .expect("Provenance failed to start");
}
