//! Preferences and their file.

mod common;

use common::{Fixture, invalid_field};
use vault_app::{AutoLock, ClipboardClear, GeneratorOptions, SessionPhase, Settings, Theme};

fn changed() -> Settings {
    Settings {
        theme: Theme::Dark,
        auto_lock_minutes: AutoLock(120),
        clipboard_seconds: ClipboardClear(10),
        lock_on_minimize: true,
        hide_from_capture: false,
        generator: GeneratorOptions {
            length: 128,
            symbols: false,
            ..GeneratorOptions::default()
        },
    }
}

#[test]
fn settings_survive_a_restart() {
    let mut fixture = Fixture::empty();
    assert_eq!(fixture.service.settings(), Settings::default());
    for settings in [Settings::default(), changed()] {
        assert_eq!(fixture.service.set_settings(settings).unwrap(), settings);
        assert_eq!(fixture.service.settings(), settings);
    }
    fixture.restart();
    assert_eq!(fixture.service.settings(), changed());
    // Only the settings file remains.
    let names: Vec<_> = std::fs::read_dir(fixture.path("config"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, ["settings.json"]);
}

#[test]
fn out_of_range_settings_are_refused_and_not_applied() {
    let fixture = Fixture::empty();
    let base = Settings::default();
    let generator = |generator| Settings { generator, ..base };
    let options = GeneratorOptions::default();
    for (field, settings) in [
        (
            "autoLockMinutes",
            Settings {
                auto_lock_minutes: AutoLock(0),
                ..base
            },
        ),
        (
            "autoLockMinutes",
            Settings {
                auto_lock_minutes: AutoLock(121),
                ..base
            },
        ),
        (
            "clipboardSeconds",
            Settings {
                clipboard_seconds: ClipboardClear(9),
                ..base
            },
        ),
        (
            "clipboardSeconds",
            Settings {
                clipboard_seconds: ClipboardClear(301),
                ..base
            },
        ),
        (
            "generator",
            generator(GeneratorOptions {
                length: 7,
                ..options
            }),
        ),
        (
            "generator",
            generator(GeneratorOptions {
                lowercase: false,
                uppercase: false,
                digits: false,
                symbols: false,
                ..options
            }),
        ),
    ] {
        assert_eq!(invalid_field(fixture.service.set_settings(settings)), field);
        assert_eq!(fixture.service.settings(), base);
    }
    assert!(!fixture.path("config").join("settings.json").exists());
}

#[test]
fn unusable_files_fall_back_to_the_defaults() {
    let mut fixture = Fixture::new();
    let config = fixture.path("config");
    let out_of_range = serde_json::to_string(&changed())
        .unwrap()
        .replace("120", "65535");
    for contents in [
        "",
        "{",
        "[]",
        "\u{0}\u{1}",
        r#"{"theme":"dark","unknown":1}"#,
        r#"{"theme":"purple"}"#,
        &out_of_range,
    ] {
        std::fs::write(config.join("settings.json"), contents).unwrap();
        fixture.restart();
        assert_eq!(
            fixture.service.settings(),
            Settings::default(),
            "{contents}"
        );
        // The other file is unaffected.
        assert_eq!(fixture.service.session().phase, SessionPhase::Locked);
    }
    // Missing settings take their defaults.
    std::fs::write(config.join("settings.json"), r#"{"theme":"dark"}"#).unwrap();
    std::fs::write(config.join("last-vault.json"), "{").unwrap();
    fixture.restart();
    assert_eq!(fixture.service.settings().theme, Theme::Dark);
    assert_eq!(fixture.service.session().phase, SessionPhase::NoVault);
}

#[test]
fn an_unwritable_directory_stops_settings_but_not_vaults() {
    let fixture = Fixture::empty();
    // A file where the directory should be.
    std::fs::write(fixture.path("config"), b"x").unwrap();
    assert_eq!(
        common::code(fixture.service.set_settings(changed())),
        vault_app::ErrorCode::Io
    );
    assert_eq!(fixture.service.settings(), Settings::default());
    let view = fixture
        .service
        .create_vault(&fixture.vault(), common::secret(common::PASSPHRASE))
        .unwrap();
    assert_eq!(view.phase, SessionPhase::Unlocked);
}

#[cfg(unix)]
#[test]
fn configuration_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new();
    fixture.service.set_settings(changed()).unwrap();
    let config = fixture.path("config");
    let mode = |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode();
    assert_eq!(mode(&config) & 0o777, 0o700);
    for name in ["settings.json", "last-vault.json"] {
        assert_eq!(mode(&config.join(name)) & 0o777, 0o600);
    }
}
