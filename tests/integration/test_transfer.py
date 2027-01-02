"""Export, verification, restore, and the clean-up after a crash."""

import io
import os
import subprocess
import sys
from pathlib import Path

import pytest

from lorexisvault.core import KdfProfile, UnlockedVault, VaultError, VaultErrorKind
from lorexisvault.recovery import (
    RecoveryError,
    RecoveryErrorKind,
    TransferError,
    TransferErrorKind,
    encrypt_package,
    export_vault,
    find_work_dirs,
    remove_work_dir,
    restore_vault,
    transfer,
    verify_package,
)
from lorexisvault.recovery.package import Writer
from lorexisvault.recovery.transfer import CompareWriter, may_copy
from lorexisvault.recovery.workdir import is_known_file, is_work_dir_name, work_dir_name
from lorexisvault.storage import StorageError, StorageErrorKind, VaultStore
from lorexisvault.utilities.errors import IoKind
from lorexisvault.vault_format import FormatError, FormatErrorKind
from tests.helpers import FIXTURES, RUST, fails, rust_manifest

from .recovery import CONTENTS, MARKER, PROFILE, RECOVERY, VAULT, WRONG, read_every, source_vault
from .storage import files, load

EXISTS = TransferErrorKind.ALREADY_EXISTS
IO = TransferErrorKind.IO
NOT_A_WORK_DIR = TransferErrorKind.NOT_A_WORK_DIR
FIXTURE_PASSPHRASE = b"public synthetic recovery passphrase"


def recovery(kind: RecoveryErrorKind) -> tuple[TransferErrorKind, RecoveryError]:
    return TransferErrorKind.RECOVERY, RecoveryError(kind)


def vault(kind: VaultErrorKind) -> tuple[TransferErrorKind, VaultError]:
    return TransferErrorKind.VAULT, VaultError(kind)


@pytest.fixture(scope="module")
def made(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A directory with a vault and its package, to copy from."""
    directory = tmp_path_factory.mktemp("made")
    source_vault(directory / "source.lvault")
    export_vault(directory / "source.lvault", VAULT, RECOVERY, directory / "backup.age")
    return directory


@pytest.fixture
def source(made: Path, tmp_path: Path) -> Path:
    path = tmp_path / "source.lvault"
    path.write_bytes((made / "source.lvault").read_bytes())
    return path


@pytest.fixture
def package(made: Path, tmp_path: Path) -> Path:
    path = tmp_path / "backup.age"
    path.write_bytes((made / "backup.age").read_bytes())
    return path


def test_export_verify_and_restore_round_trip(source: Path) -> None:
    package, restored = source.with_name("backup.age"), source.with_name("restored.lvault")
    before = load(source)
    exported = export_vault(source, VAULT, RECOVERY, package)
    assert exported.vault_id == before.header.vault_id
    assert (exported.generation, exported.records) == (1, len(CONTENTS))
    assert exported.package_len == package.stat().st_size
    assert files(source.parent) == ["backup.age", "source.lvault"]
    assert verify_package(package, RECOVERY, VAULT) == exported

    summary = restore_vault(package, RECOVERY, VAULT, restored, PROFILE)
    assert summary.vault_id != exported.vault_id
    assert (summary.generation, summary.records) == (1, len(CONTENTS))
    assert summary.package_len == exported.package_len
    assert files(source.parent) == ["backup.age", "restored.lvault", "source.lvault"]
    # The same contents under fresh identifiers, none shared with the source.
    contents, ids = read_every(source)
    new_contents, new_ids = read_every(restored)
    assert contents == new_contents == sorted(CONTENTS)
    assert not ids & new_ids
    assert load(restored).header.vault_id == summary.vault_id
    assert load(restored).slot != before.slot
    assert load(source) == before


def test_a_package_from_the_rust_version_restores(tmp_path: Path) -> None:
    manifest = rust_manifest()
    vault_passphrase = manifest["vault_passphrase"].encode()
    package = tmp_path / "rust.age"
    package.write_bytes((RUST / "rust-cli-recovery.age").read_bytes())
    key = manifest["recovery_passphrase"].encode()
    summary = restore_vault(package, key, vault_passphrase, tmp_path / "new.lvault", PROFILE)
    (tmp_path / "old.lvault").write_bytes((RUST / "rust-cli.sqlite").read_bytes())
    restored = read_every(tmp_path / "new.lvault", vault_passphrase)[0]
    assert restored == read_every(tmp_path / "old.lvault", vault_passphrase)[0]
    assert summary.records == len(restored) == 3


def test_package_contains_no_plaintext(made: Path) -> None:
    data = (made / "backup.age").read_bytes()
    assert data.startswith(b"age-encryption.org/v1\n")
    for secret in (MARKER, b"SQLite format 3", VAULT, RECOVERY):
        assert secret not in data
    assert MARKER not in (made / "source.lvault").read_bytes()


def test_existing_targets_are_refused_before_any_other_work(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.write_bytes(b"existing synthetic file")
    (tmp_path / "other-journal").write_bytes(b"synthetic sidecar")
    missing = tmp_path / "missing"
    for path in (target, tmp_path / "other"):
        with fails(EXISTS):
            export_vault(missing, VAULT, RECOVERY, path)
        with fails(EXISTS):
            restore_vault(missing, RECOVERY, VAULT, path, PROFILE)
    for name in ("v.lvault-journal", "v.lvault-wal", "v.lvault-shm"):
        reserved = (TransferErrorKind.STORAGE, StorageError(StorageErrorKind.RESERVED_NAME))
        with fails(*reserved):
            export_vault(missing, VAULT, RECOVERY, tmp_path / name)
        with fails(*reserved):
            restore_vault(missing, RECOVERY, VAULT, tmp_path / name, PROFILE)
    assert target.read_bytes() == b"existing synthetic file"
    assert files(tmp_path) == ["other-journal", "target"]


def test_failed_exports_write_nothing(source: Path) -> None:
    package = source.with_name("backup.age")
    with fails(*vault(VaultErrorKind.UNLOCK_FAILED)):
        export_vault(source, WRONG, RECOVERY, package)
    with fails(*recovery(RecoveryErrorKind.INVALID_PASSPHRASE)):
        export_vault(source, VAULT, b"", package)
    with fails(TransferErrorKind.STORAGE, StorageError(StorageErrorKind.NOT_FOUND)):
        export_vault(source.with_name("missing.lvault"), VAULT, RECOVERY, package)
    assert files(source.parent) == ["source.lvault"]


def test_a_package_that_does_not_read_back_is_not_published(
    source: Path, monkeypatch: pytest.MonkeyPatch
) -> None:

    def other_contents(key: bytes, _: object, output: Writer) -> None:
        encrypt_package(key, io.BytesIO(b"something else"), output)

    monkeypatch.setattr(transfer, "encrypt_package", other_contents)
    with fails(IO, IoKind.INVALID_DATA):
        export_vault(source, VAULT, RECOVERY, source.with_name("backup.age"))
    assert files(source.parent) == ["source.lvault"]


def test_wrong_passphrases_fail_and_leave_no_files(package: Path) -> None:
    before = package.read_bytes()
    for keys, expected in (
        ((WRONG, VAULT), recovery(RecoveryErrorKind.DECRYPTION_FAILED)),
        ((RECOVERY, WRONG), vault(VaultErrorKind.UNLOCK_FAILED)),
        ((RECOVERY, b"\xff"), vault(VaultErrorKind.INVALID_PASSPHRASE)),
    ):
        with fails(*expected):
            verify_package(package, *keys)
        with fails(*expected):
            restore_vault(package, *keys, package.with_name("new.lvault"), PROFILE)
    assert files(package.parent) == ["backup.age"]
    assert package.read_bytes() == before


def test_tampered_package_fails(package: Path) -> None:
    data = bytearray(package.read_bytes())
    data[-40] ^= 1  # Inside the last chunk.
    for changed in (data, data[:-1]):
        package.write_bytes(changed)
        with fails(*recovery(RecoveryErrorKind.DECRYPTION_FAILED)):
            verify_package(package, RECOVERY, VAULT)
        with fails(*recovery(RecoveryErrorKind.DECRYPTION_FAILED)):
            restore_vault(package, RECOVERY, VAULT, package.with_name("new.lvault"), PROFILE)
    assert files(package.parent) == ["backup.age"]


def test_independent_fixture_is_only_structural(tmp_path: Path) -> None:
    """Its encrypted fields are placeholders. The age layer authenticates, and
    unlocking rejects the manifest as public data before key derivation."""
    package = tmp_path / "fixture.age"
    package.write_bytes((FIXTURES / "v1-recovery-synthetic.age").read_bytes())
    wrong_format = VaultError(VaultErrorKind.FORMAT, FormatError(FormatErrorKind.WRONG_FORMAT))
    with fails(TransferErrorKind.VAULT, wrong_format):
        verify_package(package, FIXTURE_PASSPHRASE, VAULT)
    with fails(TransferErrorKind.VAULT, wrong_format):
        restore_vault(package, FIXTURE_PASSPHRASE, VAULT, tmp_path / "new.lvault", PROFILE)
    assert files(tmp_path) == ["fixture.age"]


def test_restored_vault_survives_a_passphrase_change(package: Path) -> None:
    restored, second = package.with_name("new.lvault"), package.with_name("second.age")
    changed = b"synthetic changed transfer vault passphrase"
    restore_vault(package, RECOVERY, VAULT, restored, PROFILE)
    with VaultStore.open(restored) as store:
        base = store.load()
        session = UnlockedVault.unlock(base, VAULT)
        store.commit(base, session.change_passphrase(base, VAULT, changed, PROFILE).snapshot)
    assert read_every(restored, changed)[0] == sorted(CONTENTS)
    with fails(VaultErrorKind.UNLOCK_FAILED):
        UnlockedVault.unlock(load(restored), VAULT)
    summary = export_vault(restored, changed, RECOVERY, second)
    assert summary.vault_id == base.header.vault_id
    assert verify_package(second, RECOVERY, changed) == summary


def test_restore_rejects_an_invalid_profile_before_reading_the_package(tmp_path: Path) -> None:
    with pytest.raises(TransferError) as caught:
        restore_vault(
            tmp_path / "missing", RECOVERY, VAULT, tmp_path / "new", KdfProfile(1024, 1, 1)
        )
    assert isinstance(caught.value.detail, VaultError)
    assert caught.value.detail.kind is VaultErrorKind.FORMAT
    assert files(tmp_path) == []


def test_restore_reads_a_package_from_a_read_only_directory(made: Path, tmp_path: Path) -> None:
    """Windows ignores the attribute on directories, so there this shows only
    that a read-only package restores and nothing is written next to it."""
    media, out = tmp_path / "media", tmp_path / "out"
    media.mkdir()
    out.mkdir()
    package = media / "backup.age"
    package.write_bytes((made / "backup.age").read_bytes())
    package.chmod(0o400)
    media.chmod(0o500)
    try:
        if sys.platform != "win32" and os.geteuid() != 0:
            with fails(IO, IoKind.PERMISSION_DENIED):
                verify_package(package, RECOVERY, VAULT)
        summary = restore_vault(package, RECOVERY, VAULT, out / "new.lvault", PROFILE)
        assert summary.records == len(CONTENTS)
        assert (files(media), files(out)) == (["backup.age"], ["new.lvault"])
    finally:
        media.chmod(0o700)
        package.chmod(0o600)


@pytest.mark.parametrize(
    ("stage", "left"),
    [
        ("export-workdir", []),
        ("export-snapshot", ["snapshot.sqlite"]),
        ("export-encrypting", ["package.age", "snapshot.sqlite"]),
        ("export-before-publish", ["package.age", "snapshot.sqlite"]),
        ("export-published", ["package.age", "snapshot.sqlite"]),
        ("restore-workdir", []),
        ("restore-decrypting", ["snapshot.sqlite"]),
        ("restore-staged", ["vault.lvault"]),
        ("restore-published", ["vault.lvault"]),
    ],
)
def test_a_killed_process_leaves_only_detectable_leftovers(
    made: Path, tmp_path: Path, stage: str, left: list[str]
) -> None:
    exporting = stage.startswith("export")
    source = made / ("source.lvault" if exporting else "backup.age")
    before, neighbours = source.read_bytes(), files(made)
    target = tmp_path / "target.lvault"
    command = [sys.executable, "-m", "tests.integration.recovery", stage]
    root = Path(__file__).parents[2]
    command += [str(source), str(target)]
    done = subprocess.run(command, cwd=root, capture_output=True, text=True, check=False)
    assert done.returncode == 3, done.stderr

    assert source.read_bytes() == before
    assert files(made) == neighbours
    (work,) = find_work_dirs(tmp_path)
    assert files(work) == left
    if stage.endswith("crypting"):
        # A strict prefix, whose records are still encrypted.
        staged = (work / left[0]).read_bytes()
        assert 0 < len(staged) < (made / "source.lvault").stat().st_size
        assert MARKER not in staged
    assert target.exists() == stage.endswith("published")

    def finish() -> None:
        if exporting:
            export_vault(source, VAULT, RECOVERY, target)
        else:
            restore_vault(source, RECOVERY, VAULT, target, PROFILE)

    # A published target is complete. Otherwise the leftover does not block a
    # new attempt at the same path.
    if target.exists():
        with fails(EXISTS):
            finish()
    else:
        finish()
    if exporting:
        assert verify_package(target, RECOVERY, VAULT).records == len(CONTENTS)
    else:
        assert read_every(target)[0] == sorted(CONTENTS)
    assert find_work_dirs(tmp_path) == [work]
    remove_work_dir(work)
    assert files(tmp_path) == ["target.lvault"]


def work_dir(parent: Path, number: int, *names: str) -> Path:
    path = parent / f".lvault-{number:08x}-00000002-00000003.lvtmp"
    path.mkdir()
    for name in names:
        (path / name).write_bytes(b"synthetic leftover")
    return path


TEMPORARY = ".vault.lvault.lvault-tmp-4242-0badcafe-17.tmp"


def test_cleanup_removes_only_exact_working_directories(tmp_path: Path) -> None:
    known = work_dir(
        tmp_path,
        1,
        "snapshot.sqlite",
        "snapshot.sqlite-journal",
        "package.age",
        "vault.lvault",
        "vault.lvault-journal",
        TEMPORARY,
        f"{TEMPORARY}-journal",
    )
    empty = work_dir(tmp_path, 2)
    unexpected = work_dir(tmp_path, 3, "snapshot.sqlite", "notes.txt")
    nested = work_dir(tmp_path, 4)
    (nested / "snapshot.sqlite").mkdir()
    file = tmp_path / known.name.replace("-00000001-", "-00000005-")
    file.write_bytes(b"synthetic file")
    near = tmp_path / ".lvault-1-2-3.lvtmp"
    near.mkdir()
    assert find_work_dirs(tmp_path) == [known, empty, unexpected, nested]
    for refused in (unexpected, nested, near, file):
        with fails(NOT_A_WORK_DIR):
            remove_work_dir(refused)
    assert files(unexpected) == ["notes.txt", "snapshot.sqlite"]
    assert (nested / "snapshot.sqlite").is_dir()
    assert file.is_file()

    remove_work_dir(known)
    remove_work_dir(empty)
    assert find_work_dirs(tmp_path) == [unexpected, nested]
    with fails(IO, IoKind.NOT_FOUND):
        remove_work_dir(known)
    with fails(IO, IoKind.NOT_FOUND):
        find_work_dirs(tmp_path / "missing")


@pytest.mark.parametrize("kind", ["symlink", "junction"])
def test_cleanup_never_follows_links(tmp_path: Path, kind: str) -> None:
    elsewhere, place = tmp_path / "elsewhere", tmp_path / "place"
    elsewhere.mkdir()
    place.mkdir()
    outside = elsewhere / "snapshot.sqlite"
    outside.write_bytes(b"synthetic file outside")
    link = place / ".lvault-00000001-00000002-00000003.lvtmp"
    if kind == "junction":
        if sys.platform != "win32":
            pytest.skip("junctions exist only on Windows")
        else:
            import _winapi

            _winapi.CreateJunction(str(elsewhere), str(link))
    else:
        try:
            link.symlink_to(elsewhere, target_is_directory=True)
        except OSError:
            pytest.skip("this account may not create symbolic links")
        inner = work_dir(place, 7)
        (inner / "snapshot.sqlite").symlink_to(outside)
        with fails(NOT_A_WORK_DIR):
            remove_work_dir(inner)
        assert find_work_dirs(place) == [inner]
        (inner / "snapshot.sqlite").unlink()
        inner.rmdir()
    assert (link / "snapshot.sqlite").exists()
    assert find_work_dirs(place) == []
    with fails(NOT_A_WORK_DIR):
        remove_work_dir(link)
    assert outside.read_bytes() == b"synthetic file outside"


def test_working_directory_and_file_names_are_exact() -> None:
    for fields in ((0, 0, 0), (1, 999_999_999, 7), (2**32 - 1, 1, 2**32 - 1)):
        assert is_work_dir_name(work_dir_name(*fields))
    for name in (
        ".lvault-00000001-00000002-00000003.lvtmp ",
        ".lvault-00000001-00000002-0000003.lvtmp",
        ".lvault-00000001-00000002-000000003.lvtmp",
        ".lvault-0000000G-00000002-00000003.lvtmp",
        ".lvault-0000000A-00000002-00000003.lvtmp",
        ".lvault-00000001-00000002-00000003-00000004.lvtmp",
        ".lvault-00000001-00000002.lvtmp",
        "lvault-00000001-00000002-00000003.lvtmp",
        ".lvault-00000001-00000002-00000003.tmp",
        ".backup.age.123-0000abcd-4.lvtmp",
        ".lvault-.lvtmp",
    ):
        assert not is_work_dir_name(name)
    assert is_known_file(TEMPORARY)
    for name in (
        "snapshot.sqlite-wal",
        "vault.lvault-wal",
        "notes.txt",
        "Snapshot.sqlite",
        f"{TEMPORARY}-wal",
        TEMPORARY.replace("4242", "42x"),
        TEMPORARY.replace(".vault.", ".other."),
    ):
        assert not is_known_file(name)


def test_link_failures_fall_back_to_copying_except_an_existing_target(tmp_path: Path) -> None:
    assert may_copy(PermissionError(), tmp_path)
    assert may_copy(OSError(), tmp_path)
    assert not may_copy(FileExistsError(), tmp_path)


def test_compare_writer_detects_different_and_extra_bytes() -> None:
    CompareWriter(io.BytesIO(b"abc")).write(b"abc")
    for data in (b"abd", b"abcd"):
        with fails(IO, IoKind.INVALID_DATA):
            CompareWriter(io.BytesIO(b"abc")).write(data)


def test_errors_display_without_data() -> None:
    error = TransferError(*recovery(RecoveryErrorKind.DECRYPTION_FAILED))
    assert str(error) == "recovery package error: recovery package authentication failed"
    assert (
        str(TransferError(IO, IoKind.PERMISSION_DENIED)) == "file system error: permission denied"
    )
