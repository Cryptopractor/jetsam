/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The escaping of paths as the programs print them, and as the library names
 * them in the words of a refusal: every control character, line separator
 * and bidirectional control, and whatever is not valid text, escaped,
 * reversibly.
 *
 * Authors: Chris Morrison
 *
 * Copyright (C) 2026 Xanagobe Development Operations
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see https://www.gnu.org/licenses/.
 * ************************************************************************* */

//! The escaping of paths: as the programs print them (re-exported as
//! `cli::escape_path` and `cli::escape_os_str`), and as the library names a
//! path in the words of a refusal (the folders of the system: see
//! `remove_empty::system_folders`), so that no name can break or forge a
//! line of output, reorder what a terminal shows, or drive the terminal.
//! Compiled with or without the programs.

// Public for the programs, which re-export it from `cli`; without them the
// library alone uses it.
#![cfg_attr(not(feature = "cli"), allow(unreachable_pub))]

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::path::Path;

/// The path `path` as the programs print it: [`escape_os_str`] of the path,
/// which says exactly how.
///
/// Every path that the programs print goes through here: the files of a
/// cleaning, and the path that an error or a refusal names.
#[must_use]
pub fn escape_path(path: &Path) -> String {
    escape_os_str(path.as_os_str())
}

/// The name `text` as the programs print it: every control character, line
/// separator and bidirectional control, and whatever is not valid text,
/// escaped, so that no name can break or forge a line of output, reorder
/// what a terminal shows, or drive the terminal; everything else unchanged.
/// The escaping is reversible: the printed text says exactly what the name
/// holds.
///
/// The name is read as the system holds it: on Unix as its bytes, decoded
/// as UTF-8; on Windows as its UTF-16 code units
/// (`std::os::windows::ffi::OsStrExt::encode_wide`), decoded as UTF-16;
/// on any other platform as the bytes of its encoding
/// ([`OsStr::as_encoded_bytes`]), read as on Unix. Then:
///
/// - Every control character is escaped: a C0 control (U+0000 to U+001F),
///   DEL (U+007F) or a C1 control (U+0080 to U+009F). Tab, line feed and
///   carriage return are written `\t`, `\n` and `\r`; every other C0
///   control, and DEL, is written `\xHH`, with two lowercase hexadecimal
///   digits (ESC is `\x1b`); a C1 control is written `\u{HH}`, in
///   lowercase hexadecimal (NEL is `\u{85}`).
/// - The line and paragraph separators (U+2028, U+2029), which some
///   terminals and editors take for line breaks, and the bidirectional
///   controls (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to
///   U+2069), which reorder what a terminal shows around them (a name can
///   seem to end in `.txt` and end in `.exe`), are written `\u{...}` as a
///   C1 control is (`\u{2028}`, `\u{202e}`).
/// - On Unix, a byte that is not part of valid UTF-8 is written `\xHH`
///   (`\xff`). U+FFFD therefore never stands for bytes that are not text,
///   and a real U+FFFD in a name is printed as itself, unambiguously. ESC
///   as a character and the byte 0x1b are the same byte, so `\x1b` is
///   unambiguous too.
/// - On Windows, an unpaired surrogate is written `\u{...}`, in lowercase
///   hexadecimal without leading zeros (`\u{d800}`).
/// - A backslash is written `\\` exactly when it would otherwise be read as
///   the start of an escape: when the character that follows it in the
///   output is `\`, `n`, `r`, `t`, `x` or `u`, or when what follows it is
///   itself escaped, since every escape begins with `\`. Otherwise it is
///   printed as it is, so that an ordinary Unix name stays unchanged, and
///   so does a Windows path such as `C:\Users\Public`, while
///   `C:\Users\x\new` is printed as `C:\Users\\x\\new`.
/// - Everything else, every other Unicode character and the separators
///   among them, is printed unchanged.
///
/// The printed text is read back by one rule: a backslash followed by `\`,
/// `n`, `r`, `t`, `x` or `u` begins an escape (`\\` is one backslash,
/// `\xHH` takes exactly two hexadecimal digits, and `\u{...}` runs to its
/// closing brace); a backslash followed by anything else, or at the end,
/// is itself. `\xHH` stands for the byte HH (on Windows, the code unit),
/// and `\u{...}` for the character of that number (on Windows, the code
/// unit, which for a surrogate is no character), so that reading back
/// gives the bytes (on Windows, the code units) of the name, whatever
/// they are.
#[must_use]
pub fn escape_os_str(text: &OsStr) -> String {
    // The units of the name, as the system holds it; the decision itself is
    // the same on every platform, and tested on every platform with the
    // units of both.
    #[cfg(unix)]
    let mut units = {
        use std::os::unix::ffi::OsStrExt as _;
        units_of_bytes(text.as_bytes())
    };
    #[cfg(windows)]
    let mut units = {
        use std::os::windows::ffi::OsStrExt as _;
        units_of_wide(text.encode_wide())
    };
    #[cfg(not(any(unix, windows)))]
    let mut units = units_of_bytes(text.as_encoded_bytes());
    escape_units(&mut units)
}

/// One unit of a name, as the escaping reads it: a character, or a piece
/// of the name that is not text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unit {
    /// A Unicode character.
    Text(char),
    /// A byte that is not part of valid UTF-8, in a name of Unix (or of any
    /// platform other than Windows).
    #[cfg(any(not(windows), test))]
    Byte(u8),
    /// An unpaired surrogate, in a name of Windows.
    #[cfg(any(windows, test))]
    Surrogate(u16),
}

impl Unit {
    /// The first character that the unit is printed as: a backslash for
    /// every unit that is escaped, and the character itself for any other
    /// (a backslash for a backslash, whether it is doubled or not).
    fn leader(self) -> char {
        match self {
            Self::Text(character) if is_escaped(character) => '\\',
            Self::Text(character) => character,
            #[cfg(any(not(windows), test))]
            Self::Byte(_) => '\\',
            #[cfg(any(windows, test))]
            Self::Surrogate(_) => '\\',
        }
    }
}

/// Whether `character` is escaped wherever it stands: a C0 control, DEL or
/// a C1 control, which are exactly the characters of the general category
/// Cc of Unicode, and the line and paragraph separators and the
/// bidirectional controls ([`is_reordering`]).
const fn is_escaped(character: char) -> bool {
    matches!(character, '\0'..='\x1f' | '\x7f' | '\u{80}'..='\u{9f}') || is_reordering(character)
}

/// Whether `character` is a line or paragraph separator (U+2028, U+2029) or
/// a bidirectional control (U+061C, U+200E, U+200F, U+202A to U+202E,
/// U+2066 to U+2069): not a control character of Unicode, but one that
/// breaks a line or reorders what a terminal shows.
const fn is_reordering(character: char) -> bool {
    matches!(
        character,
        '\u{2028}'
            | '\u{2029}'
            | '\u{61c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// The units of a name held as bytes (on Unix): each character of valid
/// UTF-8, and each byte that is not part of any.
#[cfg(any(not(windows), test))]
fn units_of_bytes(bytes: &[u8]) -> impl Iterator<Item = Unit> {
    // Each chunk is the longest run of valid UTF-8, followed by the bytes
    // that cannot begin or continue a character there (none at the end).
    bytes.utf8_chunks().flat_map(|chunk| {
        let invalid = chunk.invalid().iter().copied().map(Unit::Byte);
        chunk.valid().chars().map(Unit::Text).chain(invalid)
    })
}

/// The units of a name held as UTF-16 code units (on Windows): each
/// character, whether one unit or a pair of surrogates, and each surrogate
/// without its pair.
#[cfg(any(windows, test))]
fn units_of_wide(wide: impl IntoIterator<Item = u16>) -> impl Iterator<Item = Unit> {
    char::decode_utf16(wide).map(|decoded| match decoded {
        Ok(character) => Unit::Text(character),
        Err(unpaired) => Unit::Surrogate(unpaired.unpaired_surrogate()),
    })
}

/// The units of a name, written as [`escape_os_str`] documents: the
/// decision itself, a pure function of the units, the same on every
/// platform.
///
/// The units come through a trait object rather than a generic parameter,
/// so that the function is compiled once, whichever platform's units it is
/// given: the tests, which give it the units of both, then run every line
/// of one copy (a call through the object costs nothing that a path, which
/// was just removed or refused, would notice).
fn escape_units(units: &mut dyn Iterator<Item = Unit>) -> String {
    let mut text = String::new();
    let mut units = units.peekable();
    // Writing to a String cannot fail, so the results of write! are let go.
    while let Some(unit) = units.next() {
        match unit {
            Unit::Text('\\') => {
                // Doubled only where it would begin an escape: before a
                // backslash or an escape, both of which begin with one, and
                // before a letter that names an escape.
                let ambiguous = units.peek().is_some_and(|next| {
                    matches!(next.leader(), '\\' | 'n' | 'r' | 't' | 'x' | 'u')
                });
                text.push_str(if ambiguous { "\\\\" } else { "\\" });
            }
            Unit::Text(character) => escape_character(character, &mut text),
            #[cfg(any(not(windows), test))]
            Unit::Byte(byte) => {
                let _ = write!(text, "\\x{byte:02x}");
            }
            #[cfg(any(windows, test))]
            Unit::Surrogate(surrogate) => {
                let _ = write!(text, "\\u{{{surrogate:x}}}");
            }
        }
    }
    text
}

/// Writes `character`, which is not a backslash, to `text`: escaped if it
/// is one that is escaped (see [`escape_os_str`]), and as it is otherwise.
fn escape_character(character: char, text: &mut String) {
    let code = u32::from(character);
    // Writing to a String cannot fail, so the results of write! are let go.
    match character {
        '\t' => text.push_str("\\t"),
        '\n' => text.push_str("\\n"),
        '\r' => text.push_str("\\r"),
        '\0'..='\x1f' | '\x7f' => {
            let _ = write!(text, "\\x{code:02x}");
        }
        '\u{80}'..='\u{9f}' => {
            let _ = write!(text, "\\u{{{code:x}}}");
        }
        _ if is_reordering(character) => {
            let _ = write!(text, "\\u{{{code:x}}}");
        }
        _ => text.push(character),
    }
}

#[cfg(test)]
mod tests {
    //! Tests of the escaping: every name read back to itself, and the escaped
    //! characters exactly those documented.

    use super::*;

    /// What a piece of printed text stands for, as the reader of the
    /// escaping takes it (see [`escape_os_str`]).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Piece {
        /// A character: printed as itself, or a backslash printed doubled,
        /// or a tab, line feed or carriage return printed by its letter.
        Text(char),
        /// `\xHH`: a byte (on Windows, a code unit).
        Hex(u8),
        /// `\u{...}`: a character (on Windows, a code unit) by its number.
        Code(u32),
    }

    /// Reads printed text back into its pieces, by the one rule that the
    /// documentation of [`escape_os_str`] gives: a backslash followed by
    /// `\`, `n`, `r`, `t`, `x` or `u` begins an escape; followed by
    /// anything else, or at the end, it is itself.
    fn read_back(text: &str) -> Vec<Piece> {
        let mut pieces = Vec::new();
        let mut characters = text.chars().peekable();
        while let Some(character) = characters.next() {
            // The letter of the escape that this character begins, if any.
            let escape = if character == '\\' {
                characters.next_if(|next| matches!(next, '\\' | 'n' | 'r' | 't' | 'x' | 'u'))
            } else {
                None
            };
            let piece = match escape {
                None => Piece::Text(character),
                Some('\\') => Piece::Text('\\'),
                Some('n') => Piece::Text('\n'),
                Some('r') => Piece::Text('\r'),
                Some('t') => Piece::Text('\t'),
                Some('x') => {
                    let digits: String = characters.by_ref().take(2).collect();
                    assert_eq!(digits.len(), 2, "{text}");
                    Piece::Hex(u8::from_str_radix(&digits, 16).expect("hexadecimal"))
                }
                // \u{...}: an opening brace, and digits to the closing one.
                Some(_) => {
                    assert_eq!(characters.next(), Some('{'), "{text}");
                    let digits: String = characters
                        .by_ref()
                        .take_while(|&next| next != '}')
                        .collect();
                    Piece::Code(u32::from_str_radix(&digits, 16).expect("hexadecimal"))
                }
            };
            pieces.push(piece);
        }
        pieces
    }

    /// The bytes that printed text stands for, as a name of Unix.
    fn bytes_of(text: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        for piece in read_back(text) {
            let character = match piece {
                Piece::Hex(byte) => {
                    bytes.push(byte);
                    continue;
                }
                Piece::Text(character) => character,
                Piece::Code(code) => char::from_u32(code).expect("a character"),
            };
            bytes.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
        }
        bytes
    }

    /// The code units that printed text stands for, as a name of Windows.
    fn wide_of(text: &str) -> Vec<u16> {
        let mut wide = Vec::new();
        for piece in read_back(text) {
            match piece {
                Piece::Text(character) => {
                    wide.extend_from_slice(character.encode_utf16(&mut [0; 2]));
                }
                Piece::Hex(byte) => wide.push(u16::from(byte)),
                Piece::Code(code) => wide.push(u16::try_from(code).expect("a code unit")),
            }
        }
        wide
    }

    /// `bytes`, printed as a name of Unix is printed, having checked that
    /// the printing holds no character that is escaped, reads back to
    /// `bytes`, and is `bytes` itself where they are text with nothing to
    /// escape.
    fn shown_bytes(bytes: &[u8]) -> String {
        let shown = escape_units(&mut units_of_bytes(bytes));
        assert!(!shown.chars().any(is_escaped), "{bytes:?}: {shown}");
        assert_eq!(bytes_of(&shown), bytes, "{shown}");
        if let Ok(text) = std::str::from_utf8(bytes)
            && !text.contains('\\')
            && !text.chars().any(is_escaped)
        {
            assert_eq!(shown, text);
        }
        shown
    }

    /// `wide`, printed as a name of Windows is printed, having checked that
    /// the printing holds no character that is escaped, reads back to
    /// `wide`, and is `wide` itself where they are text with nothing to
    /// escape.
    fn shown_wide(wide: &[u16]) -> String {
        let shown = escape_units(&mut units_of_wide(wide.iter().copied()));
        assert!(!shown.chars().any(is_escaped), "{wide:?}: {shown}");
        assert_eq!(wide_of(&shown), wide, "{shown}");
        if let Ok(text) = String::from_utf16(wide)
            && !text.contains('\\')
            && !text.chars().any(is_escaped)
        {
            assert_eq!(shown, text);
        }
        shown
    }

    /// Names that are text are printed exactly as the documentation of
    /// [`escape_os_str`] says, whether they are held as bytes (Unix) or as
    /// code units (Windows).
    #[test]
    fn names_are_escaped_exactly() {
        for (name, expected) in [
            // Line breaks, a tab, an escape sequence: escaped.
            ("a\nb", r"a\nb"),
            ("a\rb", r"a\rb"),
            ("a\tb", r"a\tb"),
            ("\x1b[31m", r"\x1b[31m"),
            ("\0\x01\x1f\x7f", r"\x00\x01\x1f\x7f"),
            // C1 controls, by their numbers; the characters around them, and
            // around the C0 controls, are not escaped.
            ("a\u{85}b", r"a\u{85}b"),
            ("\u{80}\u{9b}\u{9f}", r"\u{80}\u{9b}\u{9f}"),
            ("\u{1e}\u{20}\u{7e}\u{a0}", "\\x1e\u{20}\u{7e}\u{a0}"),
            // A real U+FFFD is itself.
            ("a\u{FFFD}b", "a\u{FFFD}b"),
            // Backslashes: doubled before what would begin an escape, as
            // they are, elsewhere.
            (r"C:\Users\x\new", r"C:\Users\\x\\new"),
            (r"C:\Users\Public", r"C:\Users\Public"),
            (r"\\server\share", r"\\\server\share"),
            (r"dir\", r"dir\"),
            (r"\n\r\t\x\u", r"\\n\\r\\t\\x\\u"),
            (r"\N\R\T\X\U\{\}\0", r"\N\R\T\X\U\{\}\0"),
            ("\\\n", r"\\\n"),
            ("\\\u{85}", r"\\\u{85}"),
            ("\\\\\\", r"\\\\\"),
            // Ordinary names, and text of any script, are unchanged.
            ("plain/name.txt", "plain/name.txt"),
            ("", ""),
            ("Café 日本語 😀", "Café 日本語 😀"),
            // Line separators and bidirectional controls, by their numbers.
            ("a\u{2028}b\u{2029}c", r"a\u{2028}b\u{2029}c"),
            ("invoice\u{202e}txt.exe", r"invoice\u{202e}txt.exe"),
            (
                "\u{61c}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}",
                r"\u{61c}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}",
            ),
            (
                "\u{2066}\u{2067}\u{2068}\u{2069}\u{2065}\u{206a}\u{202f}",
                "\\u{2066}\\u{2067}\\u{2068}\\u{2069}\u{2065}\u{206a}\u{202f}",
            ),
            ("\\\u{2028}", r"\\\u{2028}"),
        ] {
            assert_eq!(shown_bytes(name.as_bytes()), expected, "{name:?}");
            let wide: Vec<u16> = name.encode_utf16().collect();
            assert_eq!(shown_wide(&wide), expected, "{name:?}");
        }
    }

    /// On Unix, a byte that is not part of valid UTF-8 is written `\xHH`,
    /// never U+FFFD, and the encodings of characters are read whole.
    #[test]
    fn invalid_bytes_are_escaped_exactly() {
        let cases: [(&[u8], &str); 9] = [
            (b"a\xffb", r"a\xffb"),
            (b"\x80", r"\x80"),
            (b"\xc2", r"\xc2"),
            (b"\xc2\x85", r"\u{85}"),
            (b"\xed\xa0\x80", r"\xed\xa0\x80"),
            (b"\xef\xbf\xbd", "\u{FFFD}"),
            (b"\\\xff", r"\\\xff"),
            (b"\xf0\x9f\x98", r"\xf0\x9f\x98"),
            (b"\xf0\x9f\x98\x80", "😀"),
        ];
        for (bytes, expected) in cases {
            assert_eq!(shown_bytes(bytes), expected, "{bytes:?}");
        }
    }

    /// On Windows, an unpaired surrogate is written `\u{...}`, and a pair is
    /// read as its character.
    #[test]
    fn unpaired_surrogates_are_escaped_exactly() {
        let cases: [(&[u16], &str); 7] = [
            (&[0x61, 0xD800, 0x62], r"a\u{d800}b"),
            (&[0xDC00], r"\u{dc00}"),
            (&[0xDFFF, 0xD800], r"\u{dfff}\u{d800}"),
            (&[0xD83D, 0xDE00], "😀"),
            (&[0xDBFF, 0xDFFF], "\u{10FFFF}"),
            (&[0x5C, 0xD800], r"\\\u{d800}"),
            (&[0x85, 0x1B], r"\u{85}\x1b"),
        ];
        for (wide, expected) in cases {
            assert_eq!(shown_wide(wide), expected, "{wide:?}");
        }
    }

    /// The characters escaped wherever they stand are exactly the control
    /// characters of Unicode (general category Cc), and the line and
    /// paragraph separators and the bidirectional controls that the
    /// documentation names by their numbers.
    #[test]
    fn the_escaped_characters_are_the_controls_and_the_reordering() {
        let reordering = [
            0x2028, 0x2029, 0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066,
            0x2067, 0x2068, 0x2069,
        ];
        for character in (0..=0x0010_FFFF_u32).filter_map(char::from_u32) {
            assert_eq!(
                is_escaped(character),
                character.is_control() || reordering.contains(&u32::from(character)),
                "{character:?}"
            );
        }
    }

    /// A small generator of pseudo-random numbers (splitmix64), seeded, so
    /// that the random tests are the same on every run and platform.
    struct Random(u64);

    impl Random {
        /// The next number.
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut mixed = self.0;
            mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            mixed ^ (mixed >> 31)
        }

        /// A number below `bound` (not zero).
        fn below(&mut self, bound: usize) -> usize {
            let bound = u64::try_from(bound).expect("a bound that fits");
            usize::try_from(self.next() % bound).expect("a number below the bound")
        }

        /// One of `choices` (not empty).
        fn pick<T: Copy>(&mut self, choices: &[T]) -> T {
            choices[self.below(choices.len())]
        }

        /// A byte.
        fn byte(&mut self) -> u8 {
            self.next().to_le_bytes()[0]
        }

        /// A UTF-16 code unit, a surrogate perhaps.
        fn unit(&mut self) -> u16 {
            let [low, high, ..] = self.next().to_le_bytes();
            u16::from_le_bytes([low, high])
        }

        /// A character of any plane (U+FFFD where the number drawn is a
        /// surrogate, which is no character).
        fn character(&mut self) -> char {
            let code = u32::try_from(self.below(0x0011_0000)).expect("below U+110000");
            char::from_u32(code).unwrap_or('\u{FFFD}')
        }
    }

    /// The characters that the escaping treats specially, or that stand
    /// beside what it does, from which the random names draw often.
    const SPECIAL: [char; 26] = [
        '\\', 'n', 'r', 't', 'x', 'u', '{', '}', '0', 'f', '\t', '\n', '\r', '\x1b', '\x7f', '\0',
        '\u{85}', '\u{9f}', '\u{a0}', '\u{FFFD}', '😀', '/', ' ', '\u{2028}', '\u{202e}',
        '\u{2069}',
    ];

    /// The number of random names of each kind.
    const RANDOM_NAMES: usize = 20_000;

    /// Random names of bytes, valid UTF-8 or not, read back to themselves,
    /// and are printed without a character that is escaped.
    #[test]
    fn random_byte_names_read_back() {
        let mut random = Random(0x6A65_7473_616D_0001);
        for _ in 0..RANDOM_NAMES {
            let mut bytes = Vec::new();
            for _ in 0..random.below(24) {
                match random.below(3) {
                    0 => bytes.push(random.byte()),
                    1 => {
                        let character = random.character();
                        bytes.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
                    }
                    _ => {
                        let character = random.pick(&SPECIAL);
                        bytes.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
                    }
                }
            }
            shown_bytes(&bytes);
        }
    }

    /// Random names of UTF-16 code units, with unpaired surrogates or not,
    /// read back to themselves, and are printed without a character that
    /// is escaped.
    #[test]
    fn random_wide_names_read_back() {
        let mut random = Random(0x6A65_7473_616D_0002);
        for _ in 0..RANDOM_NAMES {
            let mut wide = Vec::new();
            for _ in 0..random.below(24) {
                match random.below(4) {
                    0 => wide.push(random.unit()),
                    1 => wide.push(random.pick(&[0xD800, 0xDBFF, 0xDC00, 0xDFFF])),
                    2 => {
                        let character = random.character();
                        wide.extend_from_slice(character.encode_utf16(&mut [0; 2]));
                    }
                    _ => {
                        let character = random.pick(&SPECIAL);
                        wide.extend_from_slice(character.encode_utf16(&mut [0; 2]));
                    }
                }
            }
            shown_wide(&wide);
        }
    }

    /// A path is read as the system holds it: on Unix, its bytes.
    #[cfg(unix)]
    #[test]
    fn paths_are_read_as_the_system_holds_them() {
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new(OsStr::from_bytes(b"t/a\nb\xff.temp"));
        assert_eq!(escape_path(path), r"t/a\nb\xff.temp");
        assert_eq!(escape_os_str(OsStr::from_bytes(b"\x1b[2J")), r"\x1b[2J");
        assert_eq!(escape_path(Path::new("plain/name.txt")), "plain/name.txt");
    }

    /// A path is read as the system holds it: on Windows, its code units.
    #[cfg(windows)]
    #[test]
    fn paths_are_read_as_the_system_holds_them() {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        let name = OsString::from_wide(&[0x74, 0x5C, 0x61, 0xD800, 0x2E, 0x74]);
        assert_eq!(escape_path(Path::new(&name)), r"t\a\u{d800}.t");
        assert_eq!(escape_os_str(OsStr::new("\x1b[2J")), r"\x1b[2J");
        assert_eq!(
            escape_path(Path::new(r"C:\Users\x\new")),
            r"C:\Users\\x\\new"
        );
    }
}
