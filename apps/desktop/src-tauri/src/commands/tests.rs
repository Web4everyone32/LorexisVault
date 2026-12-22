//! Runs the commands on Tauri's mock runtime with the real configuration and
//! capability file. No window, dialog or system clipboard is used.

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde_json::{Value, json};
use tauri::ipc::{CallbackFn, InvokeBody};
use tauri::test::{INVOKE_KEY, MockRuntime, get_ipc_response, mock_builder};
use tauri::webview::InvokeRequest;
use tauri::{App, Listener, Manager, WebviewWindowBuilder};
use vault_app::{LockReason, Service};
use vault_core::KdfProfile;

use super::*;
use crate::clipboard::tests::Fake;
use crate::state::Notice;
use crate::state::tests::scratch;

const BUILD: &str = include_str!("../../build.rs");
const CAPABILITY: &str = include_str!("../../capabilities/main.json");
const HANDLERS: &str = include_str!("../commands.rs");
const CONTRACT: &str = include_str!("../../../src/lib/contract.ts");
const CONFIG: &str = include_str!("../../tauri.conf.json");

/// The application with a fake clipboard and a settings directory of its own.
struct Mock {
    app: App<MockRuntime>,
    window: WebviewWindow<MockRuntime>,
    shell: Arc<Shell>,
    fake: Fake,
    directory: PathBuf,
}

impl Mock {
    fn new(name: &str, label: &str) -> Self {
        let app = register(mock_builder()).build(crate::context()).unwrap();
        let fake = Fake::default();
        let directory = scratch(name);
        let shell = Arc::new(Shell::new(
            Service::with_profile(&directory, Box::new(fake.clone()), KdfProfile::V1_MINIMUM),
            fake.keeper(),
            Box::new(|_| {}),
        ));
        app.manage(Arc::clone(&shell));
        let window = WebviewWindowBuilder::new(&app, label, Default::default())
            .build()
            .unwrap();
        Self {
            app,
            window,
            shell,
            fake,
            directory,
        }
    }

    fn invoke_from(&self, url: &str, command: &str, body: Value) -> Result<Value, Value> {
        let request = InvokeRequest {
            cmd: command.into(),
            callback: CallbackFn(0),
            error: CallbackFn(1),
            url: url.parse().unwrap(),
            body: InvokeBody::Json(body),
            headers: Default::default(),
            invoke_key: INVOKE_KEY.into(),
        };
        get_ipc_response(&self.window, request).map(|body| body.deserialize().unwrap())
    }

    fn invoke(&self, command: &str, body: Value) -> Result<Value, Value> {
        let own = self.window.url().unwrap();
        self.invoke_from(own.as_str(), command, body)
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.app.cleanup_before_exit();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let (_, rest) = text.split_once(start).unwrap();
    rest.split_once(end).unwrap().0
}

/// The names in a source list such as `"a", "b",` or `a, b,`.
fn names(list: &str) -> BTreeSet<String> {
    list.split(',')
        .map(|name| name.trim().trim_matches('"').to_owned())
        .filter(|name| !name.is_empty())
        .collect()
}

fn declared() -> BTreeSet<String> {
    names(between(BUILD, "const COMMANDS: &[&str] = &[", "];"))
}

#[test]
fn the_command_lists_agree() {
    let declared = declared();
    assert_eq!(
        names(between(HANDLERS, "tauri::generate_handler![", "])")),
        declared,
        "commands.rs"
    );
    let contract: BTreeSet<_> = CONTRACT
        .split("invoke<")
        .skip(1)
        .map(|call| between(call, "(\"", "\"").to_owned())
        .collect();
    assert_eq!(contract, declared, "contract.ts");

    let capability: Value = serde_json::from_str(CAPABILITY).unwrap();
    let granted: BTreeSet<_> = capability["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|permission| permission.as_str().unwrap().to_owned())
        .collect();
    let mut expected: BTreeSet<_> = declared
        .iter()
        .map(|command| format!("allow-{}", command.replace('_', "-")))
        .collect();
    expected.insert("core:event:allow-listen".into());
    expected.insert("core:event:allow-unlisten".into());
    assert_eq!(granted, expected, "capabilities/main.json");
    assert_eq!(capability["windows"], json!(["main"]));
    assert!(capability.get("remote").is_none());
}

#[test]
fn the_event_names_agree() {
    for event in [crate::LOCKED_EVENT, crate::CLIPBOARD_EVENT] {
        assert!(CONTRACT.contains(&format!("(\"{event}\"")), "{event}");
    }
}

#[test]
fn events_carry_the_payload_of_the_contract() {
    let mock = Mock::new("events", "main");
    let (sender, seen) = std::sync::mpsc::channel();
    for event in [crate::LOCKED_EVENT, crate::CLIPBOARD_EVENT] {
        let sender = sender.clone();
        mock.app.listen_any(event, move |event| {
            sender.send(event.payload().to_owned()).unwrap();
        });
    }
    for (notice, payload) in [
        (Notice::Locked(LockReason::User), "\"user\""),
        (Notice::Locked(LockReason::Idle), "\"idle\""),
        (Notice::Locked(LockReason::Sleep), "\"sleep\""),
        (Notice::Locked(LockReason::Changed), "\"changed\""),
        (Notice::Clipboard(Cleared::Removed), "\"removed\""),
        (Notice::Clipboard(Cleared::Failed), "\"failed\""),
    ] {
        crate::emit(mock.app.handle(), notice);
        let received = seen.recv_timeout(std::time::Duration::from_secs(5));
        assert_eq!(received.as_deref(), Ok(payload));
    }
}

#[test]
fn the_window_is_created_here_with_its_restrictions() {
    let config: Value = serde_json::from_str(CONFIG).unwrap();
    let windows = config["app"]["windows"].as_array().unwrap();
    assert_eq!(windows.len(), 1);
    assert_eq!(windows[0]["label"], "main");
    // Otherwise Tauri opens it without the handlers in window.rs.
    assert_eq!(windows[0]["create"], false);
    assert_eq!(windows[0]["dragDropEnabled"], false);
    assert_eq!(windows[0]["incognito"], true);
    assert_eq!(config["app"]["security"]["capabilities"], json!(["main"]));
}

#[test]
fn every_command_accepts_the_arguments_of_the_contract() {
    let mock = Mock::new("contract", "main");
    // Refuses every dialog, so that none can open.
    let _turn = mock.shell.dialog().unwrap();
    let keep = json!({ "action": "keep" });
    let secret = json!({ "action": "set", "value": "synthetic" });
    let settings = mock.invoke("settings_get", json!({})).unwrap();
    let samples = [
        ("app_info", json!({})),
        ("session_get", json!({})),
        ("vault_choose_new", json!({})),
        ("vault_create", json!({ "passphrase": "synthetic" })),
        ("vault_open", json!({})),
        ("vault_close", json!({})),
        ("session_unlock", json!({ "passphrase": "synthetic" })),
        ("session_lock", json!({})),
        ("session_touch", json!({})),
        (
            "entry_list",
            json!({ "query": { "view": "all", "text": "", "category": null, "tag": null } }),
        ),
        ("vault_overview", json!({})),
        ("entry_get", json!({ "id": "00" })),
        (
            "entry_reveal",
            json!({ "id": "00", "field": { "kind": "custom", "name": "pin" } }),
        ),
        (
            "entry_copy",
            json!({ "id": "00", "field": { "kind": "history", "index": 0, "revision": "00" } }),
        ),
        (
            "entry_save",
            json!({ "draft": {
                "id": null, "revision": null, "kind": "login", "title": "synthetic",
                "username": "", "url": "", "category": null, "tags": ["a"],
                "favorite": false, "password": secret, "notes": keep,
                "customFields": [{ "name": "pin", "hidden": true, "value": secret }],
            } }),
        ),
        (
            "entry_set_favorite",
            json!({ "id": "00", "favorite": true }),
        ),
        ("entry_trash", json!({ "id": "00" })),
        ("entry_untrash", json!({ "id": "00" })),
        ("entry_purge", json!({ "id": "00" })),
        ("entry_clear_history", json!({ "id": "00" })),
        ("trash_empty", json!({})),
        (
            "password_generate",
            json!({ "options": settings["generator"].clone() }),
        ),
        ("password_copy", json!({ "value": "synthetic" })),
        ("clipboard_clear", json!({})),
        (
            "vault_change_passphrase",
            json!({ "current": "synthetic", "next": "synthetic" }),
        ),
        ("vault_rotate_key", json!({ "passphrase": "synthetic" })),
        ("vault_back_up", json!({ "passphrase": "synthetic" })),
        (
            "recovery_export",
            json!({ "passphrase": "synthetic", "recovery": "synthetic" }),
        ),
        ("recovery_choose", json!({})),
        (
            "recovery_verify",
            json!({ "recovery": "synthetic", "passphrase": "synthetic" }),
        ),
        (
            "recovery_restore",
            json!({ "recovery": "synthetic", "passphrase": "synthetic" }),
        ),
        ("settings_get", json!({})),
        ("settings_set", json!({ "settings": settings })),
    ];
    let covered: BTreeSet<_> = samples.iter().map(|(name, _)| (*name).to_owned()).collect();
    assert_eq!(covered, declared());
    for (command, body) in samples {
        // Tauri reports a missing command, permission or argument as text. A
        // command that ran fails only with a code.
        if let Err(error) = mock.invoke(command, body) {
            assert!(error["code"].is_string(), "{command}: {error}");
        }
    }
}

#[test]
fn commands_answer_in_the_shape_of_the_contract() {
    let mock = Mock::new("shape", "main");
    let info = mock.invoke("app_info", json!({})).unwrap();
    assert_eq!(info["experimental"], true);
    let session = mock.invoke("session_get", json!({})).unwrap();
    assert_eq!(session, json!({ "phase": "noVault", "vault": null }));
    let copied = mock.invoke("password_copy", json!({ "value": "synthetic" }));
    assert_eq!(copied, Ok(json!({ "clearsInSeconds": 30 })));
    assert!(mock.fake.with(|state| state.text.is_some()));
    assert_eq!(mock.invoke("session_lock", json!({})), Ok(Value::Null));
    assert!(mock.fake.with(|state| state.text.is_none()));
    let missing = mock.invoke("vault_create", json!({ "passphrase": "synthetic" }));
    assert_eq!(missing, Err(json!({ "code": "nothingChosen" })));
}

#[test]
fn minimizing_locks_an_open_vault_if_the_user_asked_for_that() {
    let mock = Mock::new("minimize", "main");
    let passphrase = json!({ "passphrase": "synthetic passphrase" });
    let path = mock.directory.join("main.lvault");
    mock.shell.choose_new_vault(path);
    let session = mock.invoke("vault_create", passphrase).unwrap();
    assert_eq!(session["phase"], "unlocked");
    let app = mock.app.handle();
    let settled = || {
        // The lock runs on another thread.
        for _ in 0..100 {
            if !mock.shell.unlocked() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        false
    };

    window::lock_if(app, || true);
    assert!(!settled(), "the setting is off");
    let mut settings = mock.invoke("settings_get", json!({})).unwrap();
    settings["lockOnMinimize"] = json!(true);
    mock.invoke("settings_set", json!({ "settings": settings }))
        .unwrap();
    window::lock_if(app, || false);
    // The mock window is never minimized.
    window::lock_if_minimized(app);
    assert!(!settled(), "the window is not minimized");
    window::lock_if(app, || true);
    assert!(settled());
}

#[test]
fn nothing_else_is_granted() {
    let mock = Mock::new("refused", "main");
    for command in [
        "no_such_command",
        "plugin:event|emit",
        "plugin:event|emit_to",
        "plugin:window|close",
        "plugin:window|set_content_protected",
        "plugin:webview|create_webview_window",
        "plugin:path|resolve_directory",
        "plugin:resources|close",
        "plugin:app|version",
    ] {
        let refused = mock.invoke(command, json!({})).unwrap_err();
        assert!(refused.is_string(), "{command}: {refused}");
    }
}

#[test]
fn other_windows_and_other_pages_are_refused() {
    let mock = Mock::new("window", "other");
    assert!(mock.invoke("app_info", json!({})).is_err());
    let mock = Mock::new("page", "main");
    assert!(mock.invoke("app_info", json!({})).is_ok());
    let remote = mock.invoke_from("https://example.com/", "app_info", json!({}));
    assert!(remote.is_err());
}
