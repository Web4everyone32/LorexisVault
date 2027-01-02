"""Fixtures for the application service. All secrets are synthetic."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

import pytest

from lorexisvault.application import (
    AppError,
    CustomFieldDraft,
    EntryDetail,
    EntryDraft,
    EntryKind,
    ErrorCode,
    FieldRef,
    ListQuery,
    SecretText,
    Service,
    SessionView,
)
from lorexisvault.core import KdfProfile, Staged, UnlockedVault
from lorexisvault.entries import Entry
from lorexisvault.storage import VaultStore
from lorexisvault.vault_format.v1 import VaultSnapshot

PASSPHRASE = "synthetic passphrase one"
NEXT = "synthetic passphrase two"
RECOVERY = "synthetic recovery phrase"
PASSWORD = "synthetic-password-alpha"
START = 1_800_000_000


class FakeClock:
    def __init__(self) -> None:
        self._monotonic, self._wall = 50.0, float(START)

    def monotonic(self) -> float:
        return self._monotonic

    def wall(self) -> float:
        return self._wall

    def pass_(self, seconds: float) -> None:
        """Time passes while the computer is awake."""
        self._monotonic += seconds
        self._wall += seconds

    def sleep(self, seconds: float) -> None:
        """Time passes while the monotonic clock is stopped."""
        self._wall += seconds

    def set_back(self, seconds: float) -> None:
        """The user sets the wall clock back."""
        self._wall -= seconds


class App:
    def __init__(self, directory: Path) -> None:
        self.dir = directory
        self.clock = FakeClock()
        self.restart()

    def restart(self) -> None:
        """Start the application again with the same configuration."""
        self.service = Service(self.path("config"), self.clock, KdfProfile.V1_MINIMUM)

    def path(self, name: str) -> Path:
        return self.dir / name

    @property
    def vault(self) -> Path:
        return self.path("main.lvault")

    def create(self, name: str, passphrase: str = PASSPHRASE) -> SessionView:
        return self.service.create_vault(self.path(name), SecretText(passphrase))

    def unlock(self, passphrase: str = PASSPHRASE) -> SessionView:
        return self.service.unlock(SecretText(passphrase))

    def add(self, draft: EntryDraft) -> EntryDetail:
        return self.service.save(draft)

    def reveal(self, entry_id: str, field: FieldRef) -> str:
        return self.service.reveal(entry_id, field).expose()

    def titles(self, query: ListQuery | None = None) -> list[str]:
        return [entry.title for entry in self.service.list(query or ListQuery()).entries]

    def elsewhere(self, change: Callable[[UnlockedVault, VaultSnapshot], Staged]) -> None:
        """Change the vault file as another program with the passphrase would."""
        with VaultStore.open(self.vault) as store:
            snapshot = store.load()
            vault = UnlockedVault.unlock(snapshot, PASSPHRASE.encode())
            store.commit(snapshot, change(vault, snapshot).snapshot)

    def add_elsewhere(self, title: str) -> None:
        encoded = Entry(title, START).encode()
        self.elsewhere(lambda vault, snapshot: vault.insert_record(snapshot, encoded)[1])

    def files(self) -> list[str]:
        return sorted(item.name for item in self.dir.iterdir())


@pytest.fixture
def empty(tmp_path: Path) -> App:
    """A service without a vault."""
    return App(tmp_path)


@pytest.fixture
def app(empty: App) -> App:
    """A service with the empty vault ``main.lvault`` open."""
    empty.create("main.lvault")
    return empty


def login(title: str) -> EntryDraft:
    """A login with a username and :data:`PASSWORD`."""
    return EntryDraft(
        kind=EntryKind.LOGIN,
        title=title,
        username="synthetic-user",
        url="",
        tags=[],
        favorite=False,
        password=SecretText(PASSWORD),
        notes=None,
        custom_fields=[],
    )


def note(title: str) -> EntryDraft:
    return replace(
        login(title),
        kind=EntryKind.NOTE,
        username="",
        password=None,
        notes=SecretText("synthetic note text"),
    )


def edit(detail: EntryDetail) -> EntryDraft:
    """A draft that changes nothing."""
    return EntryDraft(
        id=detail.id,
        revision=detail.revision,
        kind=detail.kind,
        title=detail.title,
        username=detail.username,
        url=detail.url,
        category=detail.category,
        tags=detail.tags,
        favorite=detail.favorite,
        password=None,
        notes=None,
        custom_fields=[
            CustomFieldDraft(item.name, item.hidden, None) for item in detail.custom_fields
        ],
    )


@contextmanager
def refused(code: ErrorCode, field: str | None = None) -> Iterator[None]:
    """Require an :class:`AppError` with this code and field."""
    with pytest.raises(AppError) as caught:
        yield
    assert (caught.value.kind, caught.value.field) == (code, field)


@contextmanager
def invalid(field: str) -> Iterator[None]:
    with refused(ErrorCode.INVALID_INPUT, field):
        yield
