# Module boundaries

The core, the command line tool and the desktop shell are one Python package, [lorexisvault](../../lorexisvault/). Add a module when it has an implemented responsibility and a real caller.

| Module | Responsibility |
| --- | --- |
| `crypto` | Adapts established cryptography, randomness of the system and owned secret buffers. Each sealing makes a fresh content key and IV. Callers give a validated context. |
| `vault_format` | Checks the headers of SQLite snapshots and recovery packages. Owns the SQL schema and the strict v1 COSE, context and manifest codecs. Never receives keys or passphrases. |
| `entries` | Encodes and validates logins and notes, and finds shared passwords. |
| `generator` | Generates passwords. |
| `core` | Owns unlocking and the unlocked state. Prepares passphrase changes, rotation and record changes as complete sets of rows. |
| `storage` | Reads and writes vault files in transactions, makes consistent snapshots, and keeps the separate file of sealed agent state. Never receives keys. |
| `recovery` | Writes encrypted recovery packages, and verifies and restores them. |
| `authorization` | Decides the requests of agents from policy state, and seals and shares that state between processes. Nothing uses it yet. |
| `application` | The session, entries, backup, recovery and settings of the desktop application. No types of a user interface. |
| `cli` | Parses arguments, handles the terminal, and maps errors to exit codes. |
| `desktop` | The window, the bridge to the interface, file dialogs, the clipboard and timers. No vault logic. The only module that imports Qt. |
| `utilities` | Small helpers for files, locks and text that several modules share. |

The interface is in [apps/desktop/src](../../apps/desktop/src/). Its calls to Python are all in `lib/bridge.ts` and `lib/contract.ts`.

Dependencies run from the clients (`cli`, and `desktop` through `application`) to `core`, `storage` and `recovery`, and from those to `crypto` and `vault_format`. Lower modules stay independent of user interfaces. Storage handles ciphertext and approved public fields, and never receives a passphrase or a vault key. Names that start with an underscore are internal. Avoid generic interfaces for cryptography or persistence until something concrete needs to be replaced.

Future applications and services in the [roadmap](../../ROADMAP.md) should have their own boundaries. Local vault operations must stay usable without them.
