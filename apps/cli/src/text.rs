//! Escaping of stored values and paths before they reach a terminal.

use std::path::Path;

/// Escape control characters in a stored value before showing it on a
/// terminal, so stored data cannot emit terminal control sequences.
pub fn display(text: &str) -> String {
    escape(text, false)
}

/// Like [`display`], but keeps tabs and line breaks for multi-line notes.
pub fn display_lines(text: &str) -> String {
    escape(text, true)
}

fn escape(text: &str, keep_lines: bool) -> String {
    text.chars()
        .flat_map(|c| {
            if keep_lines && matches!(c, '\n' | '\t') {
                vec![c]
            } else if c.is_control() || is_invisible_format(c) {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

/// Format characters that reorder or hide text: bidirectional controls,
/// zero-width characters, line and paragraph separators, and the byte order
/// mark. Escaping them keeps a title from being shown as something else.
pub fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

/// A path as text, escaped like [`display`], so a configured or given path
/// cannot emit terminal control sequences or hide its real characters.
pub fn path_text(path: &Path) -> String {
    display(&path.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_escapes_control_characters() {
        assert_eq!(display("a\u{1b}[2Jb\n"), "a\\u{1b}[2Jb\\n");
        assert_eq!(display("plain é"), "plain é");
        assert_eq!(display("a\u{202e}b\u{200b}c"), "a\\u{202e}b\\u{200b}c");
        assert_eq!(
            display_lines("one\n\ttwo\u{1b}]0;t\u{7}"),
            "one\n\ttwo\\u{1b}]0;t\\u{7}"
        );
    }

    #[test]
    fn paths_are_escaped() {
        assert_eq!(
            path_text(Path::new("/synthetic/a\u{1b}]0;x\u{7}b\u{202e}.lvault")),
            "/synthetic/a\\u{1b}]0;x\\u{7}b\\u{202e}.lvault"
        );
    }
}
