//! Native file dialogs. The paths they return stay in Rust.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;

use rfd::{AsyncFileDialog, FileHandle};
use tauri::{Runtime, WebviewWindow};
use vault_app::{AppError, ErrorCode, VaultRef};

/// The kinds of file that LorexisVault reads and writes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Vault,
    Recovery,
}

impl Kind {
    /// The extension for new files.
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Vault => "lvault",
            Self::Recovery => "lvrecovery",
        }
    }

    /// Extensions offered when opening. Recovery packages are age files.
    const fn readable(self) -> &'static [&'static str] {
        match self {
            Self::Vault => &["lvault"],
            Self::Recovery => &["lvrecovery", "age"],
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Vault => "LorexisVault vault",
            Self::Recovery => "LorexisVault recovery package",
        }
    }
}

type Choice = Pin<Box<dyn Future<Output = Option<FileHandle>> + Send>>;

/// Ask for an existing file. `None` means that the user cancelled.
pub async fn open<R: Runtime>(
    window: &WebviewWindow<R>,
    kind: Kind,
    title: &'static str,
) -> Result<Option<PathBuf>, AppError> {
    show(window, move |dialog| {
        let dialog = dialog.set_title(title);
        // macOS joins the filters and has no wildcard, so a filter there
        // would hide every other file.
        let dialog = if cfg!(target_os = "macos") {
            dialog
        } else {
            dialog
                .add_filter(kind.label(), kind.readable())
                .add_filter("All files", &["*"])
        };
        Box::pin(dialog.pick_file())
    })
    .await
}

/// Ask where to write a new file. `None` means that the user cancelled.
pub async fn save<R: Runtime>(
    window: &WebviewWindow<R>,
    kind: Kind,
    title: &'static str,
    name: &str,
) -> Result<Option<PathBuf>, AppError> {
    let file_name = format!("{name}.{}", kind.extension());
    let chosen = show(window, move |dialog| {
        let dialog = dialog
            .set_title(title)
            .set_file_name(file_name)
            .add_filter(kind.label(), &[kind.extension()]);
        let dialog = if cfg!(target_os = "macos") {
            dialog
        } else {
            dialog.add_filter("All files", &["*"])
        };
        Box::pin(dialog.save_file())
    })
    .await?;
    chosen.map(|path| destination(path, kind)).transpose()
}

/// Create the dialog on the main thread, as macOS requires, and wait for it on
/// the calling task, so the main thread stays free to run it.
async fn show<R: Runtime>(
    window: &WebviewWindow<R>,
    build: impl FnOnce(AsyncFileDialog) -> Choice + Send + 'static,
) -> Result<Option<PathBuf>, AppError> {
    const FAILED: AppError = AppError::new(ErrorCode::Internal);
    let (sender, mut receiver) = tauri::async_runtime::channel(1);
    let parent = window.clone();
    window
        .run_on_main_thread(move || {
            let _ = sender.try_send(build(AsyncFileDialog::new().set_parent(&parent)));
        })
        .map_err(|_| FAILED)?;
    let choice = receiver.recv().await.ok_or(FAILED)?;
    Ok(choice.await.map(|file| file.path().to_path_buf()))
}

/// Add the usual extension if the user typed none, and refuse a file that
/// exists. Nothing is ever overwritten, even if the dialog offered to.
fn destination(path: PathBuf, kind: Kind) -> Result<PathBuf, AppError> {
    let path = match path.extension() {
        Some(extension) if !extension.is_empty() => path,
        extension => {
            // A name that ends in a dot already has the separator.
            let dot = if extension.is_some() { "" } else { "." };
            let mut name = path.into_os_string();
            name.push(dot);
            name.push(kind.extension());
            PathBuf::from(name)
        }
    };
    // Also finds a link whose target is missing.
    match path.symlink_metadata() {
        Ok(_) => Err(AppError::new(ErrorCode::AlreadyExists)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(path),
        Err(_) => Err(AppError::new(ErrorCode::Io)),
    }
}

/// How a file is shown: its name without the extension, and its directory.
pub fn vault_ref(path: &Path) -> VaultRef {
    let text = |part: Option<&std::ffi::OsStr>| {
        part.map(|part| part.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    VaultRef {
        name: text(path.file_stem()),
        location: text(path.parent().map(Path::as_os_str)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::tests::scratch;

    #[test]
    fn adds_a_missing_extension_only() {
        let directory = scratch("extension");
        std::fs::create_dir_all(&directory).unwrap();
        for (typed, kind, expected) in [
            ("Personal", Kind::Vault, "Personal.lvault"),
            ("Personal.", Kind::Vault, "Personal.lvault"),
            ("Personal.lvault", Kind::Vault, "Personal.lvault"),
            ("copy.bak", Kind::Vault, "copy.bak"),
            ("Personal", Kind::Recovery, "Personal.lvrecovery"),
        ] {
            assert_eq!(
                destination(directory.join(typed), kind),
                Ok(directory.join(expected)),
                "{typed}"
            );
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn refuses_a_file_that_exists() {
        let directory = scratch("exists");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("Personal.lvault"), "").unwrap();
        // The dialog saw no such file under the name the user typed.
        for typed in ["Personal", "Personal.lvault"] {
            assert_eq!(
                destination(directory.join(typed), Kind::Vault),
                Err(AppError::new(ErrorCode::AlreadyExists))
            );
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn shows_the_name_and_the_directory() {
        let path = Path::new("some").join("where").join("Personal.lvault");
        let view = vault_ref(&path);
        assert_eq!(view.name, "Personal");
        assert_eq!(Path::new(&view.location), Path::new("some").join("where"));
    }
}
