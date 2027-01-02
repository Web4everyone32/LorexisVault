# Format fixtures

All keys, passphrases and contents here are public and made up.

| File | Content |
| --- | --- |
| `v1-structural.sqlite` | Written by SQLite from the canonical v1 schema. The encrypted fields hold markers that must fail to open |
| `age-v1-marker.txt` | Only the version line of age v1, which must fail as a recovery package |
| `v1-recovery-synthetic.age` | A binary age v1 package with one scrypt stanza at work factor 18, around `v1-structural.sqlite` |
| `v1-cose-synthetic.json` | An authenticated record and manifest, their inputs, and a wrapped vault key |
| `rust/` | Files written by the Rust version, 0.1.0-alpha.1, before its code was removed |

The first four come from generators in [tests/compatibility/independent](../compatibility/independent/), which share no code with the application. Each generator checks its file when it runs without arguments. Add `--regenerate` only to replace a file on purpose:

```sh
python tests/compatibility/independent/sqlite_schema.py
python tests/compatibility/independent/cose_fixture.py
python tests/compatibility/independent/age_fixture.py
```

The files in `rust/` cannot be made again. They prove that vaults of the first version still open, so do not change or delete them. [manifest.json](rust/manifest.json) holds their passphrases and the expected identifiers.
