use vault_format::{FormatError, preflight_recovery, preflight_snapshot};

const SNAPSHOT: &[u8] = include_bytes!("fixtures/v1-structural.sqlite");
const AGE_MARKER: &[u8] = include_bytes!("fixtures/age-v1-marker.txt");

#[test]
fn recognizes_the_sqlite_generated_v1_header() {
    assert_eq!(
        preflight_snapshot(&SNAPSHOT[..100], SNAPSHOT.len() as u64),
        Ok(())
    );
}

#[test]
fn rejects_a_truncated_header_or_missing_page() {
    assert_eq!(
        preflight_snapshot(&SNAPSHOT[..99], 99),
        Err(FormatError::Truncated)
    );
    assert_eq!(
        preflight_snapshot(SNAPSHOT, SNAPSHOT.len() as u64 - 1),
        Err(FormatError::InvalidSnapshot)
    );
}

#[test]
fn rejects_extra_bytes_beyond_the_declared_page_count() {
    assert_eq!(
        preflight_snapshot(SNAPSHOT, SNAPSHOT.len() as u64 + 4096),
        Err(FormatError::InvalidSnapshot)
    );
}

#[test]
fn rejects_another_app_or_a_future_schema() {
    let mut header = SNAPSHOT[..100].to_vec();
    header[68..72].fill(0);
    assert_eq!(
        preflight_snapshot(&header, SNAPSHOT.len() as u64),
        Err(FormatError::WrongFormat)
    );
    header.copy_from_slice(&SNAPSHOT[..100]);
    header[60..64].copy_from_slice(&2_u32.to_be_bytes());
    assert_eq!(
        preflight_snapshot(&header, SNAPSHOT.len() as u64),
        Err(FormatError::UnsupportedVersion)
    );
}

#[test]
fn rejects_wal_mode_or_stale_page_count() {
    let mut header = SNAPSHOT[..100].to_vec();
    header[18..20].fill(2);
    assert_eq!(
        preflight_snapshot(&header, SNAPSHOT.len() as u64),
        Err(FormatError::InvalidSnapshot)
    );
    header.copy_from_slice(&SNAPSHOT[..100]);
    header[92] ^= 1;
    assert_eq!(
        preflight_snapshot(&header, SNAPSHOT.len() as u64),
        Err(FormatError::InvalidSnapshot)
    );
}

#[test]
fn rejects_another_sqlite_page_layout() {
    for offset in [16, 20, 21, 47, 59, 72] {
        let mut header = SNAPSHOT[..100].to_vec();
        header[offset] ^= 1;
        assert_eq!(
            preflight_snapshot(&header, SNAPSHOT.len() as u64),
            Err(FormatError::InvalidSnapshot),
            "header offset {offset}"
        );
    }
}

#[test]
fn bounds_reported_file_sizes() {
    assert_eq!(
        preflight_snapshot(SNAPSHOT, (1 << 30) + 1),
        Err(FormatError::TooLarge)
    );
    assert_eq!(
        preflight_recovery(b"age-encryption.org/v1\n", (1 << 30) + (1 << 20) + 1),
        Err(FormatError::TooLarge)
    );
}

#[test]
fn recognizes_only_the_binary_age_v1_marker() {
    let marker = AGE_MARKER;
    assert_eq!(preflight_recovery(marker, 200), Ok(()));
    assert_eq!(
        preflight_recovery(marker, marker.len() as u64),
        Err(FormatError::Truncated)
    );
    assert_eq!(
        preflight_recovery(b"age-encryption.org/v2\n", 200),
        Err(FormatError::UnsupportedVersion)
    );
    assert_eq!(
        preflight_recovery(b"-----BEGIN AGE ENCRYPTED FILE-----", 200),
        Err(FormatError::WrongFormat)
    );
}
