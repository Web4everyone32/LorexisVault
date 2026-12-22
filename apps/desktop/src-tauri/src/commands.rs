//! The commands the interface may call. `contract.ts` holds the other side.
//!
//! Only commands that never wait run on the main thread. The rest wait on a
//! blocking thread, so the window and `session_lock` keep working meanwhile.

use std::sync::Arc;

use serde::Serialize;
use tauri::{Builder, Runtime, State, WebviewWindow};
use vault_app::{
    AppError, EntryDetail, EntryDraft, EntryList, ErrorCode, FieldRef, GeneratorOptions, ListQuery,
    Overview, PackageInfo, SecretText, SessionView, Settings, VaultRef,
};

use crate::clipboard::Cleared;
use crate::dialogs::{self, Kind};
use crate::state::{Copied, Shell};
use crate::window;

type Shared<'a> = State<'a, Arc<Shell>>;
type Reply<T> = Result<T, AppError>;

/// Attach every command. Each one also needs an entry in `build.rs` and in
/// `capabilities/main.json`; a test compares the lists.
pub fn register<R: Runtime>(builder: Builder<R>) -> Builder<R> {
    builder.invoke_handler(tauri::generate_handler![
        app_info,
        session_get,
        vault_choose_new,
        vault_create,
        vault_open,
        vault_close,
        session_unlock,
        session_lock,
        session_touch,
        entry_list,
        vault_overview,
        entry_get,
        entry_reveal,
        entry_copy,
        entry_save,
        entry_set_favorite,
        entry_trash,
        entry_untrash,
        entry_purge,
        entry_clear_history,
        trash_empty,
        password_generate,
        password_copy,
        clipboard_clear,
        vault_change_passphrase,
        vault_rotate_key,
        vault_back_up,
        recovery_export,
        recovery_choose,
        recovery_verify,
        recovery_restore,
        settings_get,
        settings_set,
    ])
}

async fn blocking<T: Send + 'static>(
    shell: &Shared<'_>,
    run: impl FnOnce(&Shell) -> Reply<T> + Send + 'static,
) -> Reply<T> {
    let shell = Arc::clone(shell);
    tauri::async_runtime::spawn_blocking(move || run(&shell))
        .await
        .unwrap_or(Err(AppError::new(ErrorCode::Internal)))
}

/// Public facts about this build.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AppInfo {
    version: &'static str,
    experimental: bool,
}

#[tauri::command]
fn app_info() -> AppInfo {
    AppInfo {
        version: env!("CARGO_PKG_VERSION"),
        experimental: true,
    }
}

// Session.

#[tauri::command]
fn session_get(shell: Shared<'_>) -> SessionView {
    shell.service.session()
}

#[tauri::command]
async fn vault_choose_new<R: Runtime>(
    window: WebviewWindow<R>,
    shell: Shared<'_>,
) -> Reply<Option<VaultRef>> {
    let _turn = shell.dialog()?;
    let path = dialogs::save(&window, Kind::Vault, "Create a vault", "Vault").await?;
    Ok(path.map(|path| shell.choose_new_vault(path)))
}

#[tauri::command]
async fn vault_create(shell: Shared<'_>, passphrase: SecretText) -> Reply<SessionView> {
    blocking(&shell, |shell| shell.create_vault(passphrase)).await
}

#[tauri::command]
async fn vault_open<R: Runtime>(
    window: WebviewWindow<R>,
    shell: Shared<'_>,
) -> Reply<Option<SessionView>> {
    let _turn = shell.dialog()?;
    let Some(path) = dialogs::open(&window, Kind::Vault, "Open a vault").await? else {
        return Ok(None);
    };
    blocking(&shell, move |shell| shell.select_vault(&path).map(Some)).await
}

#[tauri::command]
async fn vault_close(shell: Shared<'_>) -> Reply<SessionView> {
    blocking(&shell, Shell::close_vault).await
}

#[tauri::command]
async fn session_unlock(shell: Shared<'_>, passphrase: SecretText) -> Reply<SessionView> {
    blocking(&shell, |shell| shell.unlock(passphrase)).await
}

#[tauri::command]
async fn session_lock(shell: Shared<'_>) -> Reply<()> {
    blocking(&shell, |shell| {
        shell.lock();
        Ok(())
    })
    .await
}

#[tauri::command]
async fn session_touch(shell: Shared<'_>) -> Reply<()> {
    blocking(&shell, |shell| {
        shell.service.touch();
        Ok(())
    })
    .await
}

// Entries.

#[tauri::command]
async fn entry_list(shell: Shared<'_>, query: ListQuery) -> Reply<EntryList> {
    blocking(&shell, move |shell| shell.service.list(&query)).await
}

#[tauri::command]
async fn vault_overview(shell: Shared<'_>) -> Reply<Overview> {
    blocking(&shell, |shell| shell.service.overview()).await
}

#[tauri::command]
async fn entry_get(shell: Shared<'_>, id: String) -> Reply<EntryDetail> {
    blocking(&shell, move |shell| shell.service.entry(&id)).await
}

#[tauri::command]
async fn entry_reveal(shell: Shared<'_>, id: String, field: FieldRef) -> Reply<SecretText> {
    blocking(&shell, move |shell| shell.service.reveal(&id, &field)).await
}

#[tauri::command]
async fn entry_copy(shell: Shared<'_>, id: String, field: FieldRef) -> Reply<Copied> {
    blocking(&shell, move |shell| {
        shell.copy(|service| service.reveal(&id, &field))
    })
    .await
}

#[tauri::command]
async fn entry_save(shell: Shared<'_>, draft: EntryDraft) -> Reply<EntryDetail> {
    blocking(&shell, |shell| shell.service.save(draft)).await
}

#[tauri::command]
async fn entry_set_favorite(shell: Shared<'_>, id: String, favorite: bool) -> Reply<EntryDetail> {
    blocking(&shell, move |shell| {
        shell.service.set_favorite(&id, favorite)
    })
    .await
}

#[tauri::command]
async fn entry_trash(shell: Shared<'_>, id: String) -> Reply<()> {
    blocking(&shell, move |shell| shell.service.trash(&id)).await
}

#[tauri::command]
async fn entry_untrash(shell: Shared<'_>, id: String) -> Reply<EntryDetail> {
    blocking(&shell, move |shell| shell.service.untrash(&id)).await
}

#[tauri::command]
async fn entry_purge(shell: Shared<'_>, id: String) -> Reply<()> {
    blocking(&shell, move |shell| shell.service.purge(&id)).await
}

#[tauri::command]
async fn entry_clear_history(shell: Shared<'_>, id: String) -> Reply<EntryDetail> {
    blocking(&shell, move |shell| shell.service.clear_history(&id)).await
}

#[tauri::command]
async fn trash_empty(shell: Shared<'_>) -> Reply<usize> {
    blocking(&shell, |shell| shell.service.empty_trash()).await
}

// Generator and clipboard.

#[tauri::command]
async fn password_generate(shell: Shared<'_>, options: GeneratorOptions) -> Reply<SecretText> {
    blocking(&shell, move |shell| shell.service.generate(options)).await
}

#[tauri::command]
async fn password_copy(shell: Shared<'_>, value: SecretText) -> Reply<Copied> {
    blocking(&shell, |shell| shell.copy(|_| Ok(value))).await
}

#[tauri::command]
async fn clipboard_clear(shell: Shared<'_>) -> Reply<Cleared> {
    blocking(&shell, Shell::clear_clipboard).await
}

// Keys, backup and recovery.

#[tauri::command]
async fn vault_change_passphrase(
    shell: Shared<'_>,
    current: SecretText,
    next: SecretText,
) -> Reply<()> {
    blocking(&shell, |shell| {
        shell.service.change_passphrase(current, next)
    })
    .await
}

#[tauri::command]
async fn vault_rotate_key(shell: Shared<'_>, passphrase: SecretText) -> Reply<()> {
    blocking(&shell, |shell| shell.service.rotate_key(passphrase)).await
}

/// The name to suggest for a copy of the open vault.
fn vault_name(shell: &Shell) -> String {
    let vault = shell.service.session().vault;
    vault.map_or_else(|| "Vault".to_owned(), |vault| vault.name)
}

#[tauri::command]
async fn vault_back_up<R: Runtime>(
    window: WebviewWindow<R>,
    shell: Shared<'_>,
    passphrase: SecretText,
) -> Reply<Option<PackageInfo>> {
    shell.require_unlocked()?;
    let _turn = shell.dialog()?;
    let name = format!("{} backup", vault_name(&shell));
    let Some(path) = dialogs::save(&window, Kind::Vault, "Back up the vault", &name).await? else {
        return Ok(None);
    };
    blocking(&shell, move |shell| {
        shell.service.back_up(&path, passphrase).map(Some)
    })
    .await
}

#[tauri::command]
async fn recovery_export<R: Runtime>(
    window: WebviewWindow<R>,
    shell: Shared<'_>,
    passphrase: SecretText,
    recovery: SecretText,
) -> Reply<Option<PackageInfo>> {
    shell.require_unlocked()?;
    let _turn = shell.dialog()?;
    let title = "Export a recovery package";
    let name = vault_name(&shell);
    let Some(path) = dialogs::save(&window, Kind::Recovery, title, &name).await? else {
        return Ok(None);
    };
    blocking(&shell, move |shell| {
        shell
            .service
            .export_recovery(&path, passphrase, recovery)
            .map(Some)
    })
    .await
}

#[tauri::command]
async fn recovery_choose<R: Runtime>(
    window: WebviewWindow<R>,
    shell: Shared<'_>,
) -> Reply<Option<VaultRef>> {
    let _turn = shell.dialog()?;
    let path = dialogs::open(&window, Kind::Recovery, "Choose a recovery package").await?;
    Ok(path.map(|path| shell.choose_package(path)))
}

#[tauri::command]
async fn recovery_verify(
    shell: Shared<'_>,
    recovery: SecretText,
    passphrase: SecretText,
) -> Reply<PackageInfo> {
    let package = shell.package()?;
    blocking(&shell, move |shell| {
        shell
            .service
            .verify_recovery(&package, recovery, passphrase)
    })
    .await
}

#[tauri::command]
async fn recovery_restore<R: Runtime>(
    window: WebviewWindow<R>,
    shell: Shared<'_>,
    recovery: SecretText,
    passphrase: SecretText,
) -> Reply<Option<PackageInfo>> {
    let package = shell.package()?;
    let _turn = shell.dialog()?;
    let title = "Restore to a new vault";
    let Some(path) = dialogs::save(&window, Kind::Vault, title, "Restored vault").await? else {
        return Ok(None);
    };
    blocking(&shell, move |shell| {
        shell
            .restore(&package, recovery, passphrase, &path)
            .map(Some)
    })
    .await
}

// Settings.

#[tauri::command]
fn settings_get(shell: Shared<'_>) -> Settings {
    shell.settings()
}

#[tauri::command]
async fn settings_set<R: Runtime>(
    window: WebviewWindow<R>,
    shell: Shared<'_>,
    settings: Settings,
) -> Reply<Settings> {
    let stored = blocking(&shell, move |shell| shell.set_settings(settings)).await?;
    window::protect(&window, &shell);
    Ok(stored)
}

#[cfg(test)]
mod tests;
