/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The options of the functions that judge and remove junk: one type, shared
 * by every function that takes options, so that options added later never
 * break a caller.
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

//! The options of the functions that judge and remove junk.
//!
//! One type, [`Options`], serves every function that takes options
//! ([`is_junk_name`](crate::is_junk_name), [`is_junk_file`](crate::is_junk_file),
//! [`remove_empty_dir`](crate::remove_empty_dir),
//! [`check_removable`](crate::check_removable), [`clean_dir`](crate::clean_dir)
//! and [`check_clean`](crate::check_clean)). It is `#[non_exhaustive]` and
//! built with methods, so that an option added in a later release breaks no
//! caller (the owner's decision 4 of 2nd December 2026: 0.4.0 breaks the
//! callers of the Rust crate once, and only once).

/// The options of a judgement, a removal or a cleaning: whether it is
/// recursive, and whether it allows the overridable unsafe files.
///
/// Every option is off by default: a removal that is not recursive, and
/// that deletes nothing that a rule calls unsafe but a `.tmp` file older
/// than the 30 days of its rule ([`Rule::junk_after_hours`](crate::data::Rule::junk_after_hours);
/// what the rules call junk by default changed in 0.4.0, as the README's
/// Changes say).
/// Options are built from [`Options::new`] (or [`Options::default`], the
/// same) with the methods [`recursive`](Options::recursive) and
/// [`allow_unsafe`](Options::allow_unsafe), and read back with
/// [`is_recursive`](Options::is_recursive) and
/// [`allows_unsafe`](Options::allows_unsafe):
///
/// ```
/// use jetsam::Options;
///
/// let options = Options::new().recursive(true).allow_unsafe(true);
/// assert!(options.is_recursive() && options.allows_unsafe());
/// assert_eq!(Options::new(), Options::default());
/// assert!(!Options::default().is_recursive());
/// ```
///
/// - **Recursive** ([`recursive`](Options::recursive)): a removal enters
///   every subfolder that is not unsafe, rather than only the junk and
///   describer folders ([`remove_empty_dir`](crate::remove_empty_dir)); a
///   cleaning cleans the whole tree, rather than the target's own files
///   alone ([`clean_dir`](crate::clean_dir)). The judgement of a name or a
///   file ([`is_junk_name`](crate::is_junk_name),
///   [`is_junk_file`](crate::is_junk_file)) ignores it.
/// - **Unsafe** ([`allow_unsafe`](Options::allow_unsafe); `unsafe` is a
///   reserved word of Rust): a regular file whose name only overridable
///   unsafe rules match ([`Rule::overridable`](crate::data::Rule::overridable):
///   the rules whose matches risk only the loss of a temporary or backup
///   copy) counts as junk, and so does a file that a rule judges by its age
///   once it is older than the rule's
///   [`overridable_after_hours`](crate::data::Rule::overridable_after_hours)
///   (`.tmp`, after 2 days rather than 30). A name that any unsafe rule that
///   is not overridable also matches stays refused (the judgement fails
///   closed: `.notes.txt.un~`, Vim's undo history, stays although the
///   overridable `*.*~` matches it too), an exact file name decides alone,
///   a name that the companion pattern `._*` also matches goes only if the
///   companion is released as well, and **no folder is ever affected**:
///   trash, snapshots and version stores stay refused whatever the option
///   says (inside a junk folder a folder named like one is no exception:
///   everything in a junk folder is junk, with or without the option). On
///   Windows, while the system's list of files to rename or delete at the
///   next restart cannot be read, the option is suspended, and what it
///   alone would let go stays.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Options {
    /// Whether a removal or a cleaning descends into every subfolder that
    /// is not unsafe.
    recursive: bool,
    /// Whether a regular file whose name only overridable unsafe rules
    /// match counts as junk.
    allow_unsafe: bool,
}

impl Options {
    /// Every option off: not recursive, and nothing unsafe allowed (the
    /// same as [`Options::default`]).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            recursive: false,
            allow_unsafe: false,
        }
    }

    /// The same options, recursive or not: a removal or a cleaning
    /// descends into every subfolder that is not unsafe. The judgement of a
    /// name or a file ignores it.
    #[must_use]
    pub const fn recursive(self, recursive: bool) -> Self {
        Self { recursive, ..self }
    }

    /// The same options, allowing the overridable unsafe files or not: with
    /// it, a regular file whose name only overridable unsafe rules match
    /// counts as junk (see [`Options`]). Named so because `unsafe` is a
    /// reserved word of Rust.
    #[must_use]
    pub const fn allow_unsafe(self, allow_unsafe: bool) -> Self {
        Self {
            allow_unsafe,
            ..self
        }
    }

    /// Whether a removal or a cleaning descends into every subfolder that
    /// is not unsafe.
    #[must_use]
    pub const fn is_recursive(self) -> bool {
        self.recursive
    }

    /// Whether a regular file whose name only overridable unsafe rules
    /// match counts as junk.
    #[must_use]
    pub const fn allows_unsafe(self) -> bool {
        self.allow_unsafe
    }
}

#[cfg(test)]
mod tests {
    //! Tests of the options.

    use super::*;

    /// Every option is off by default; each method sets its own option and
    /// keeps the other, and each getter reads its own.
    #[test]
    fn options_are_built_and_read() {
        assert_eq!(Options::new(), Options::default());
        let off = Options::new();
        assert!(!off.is_recursive() && !off.allows_unsafe());
        let recursive = off.recursive(true);
        assert!(recursive.is_recursive() && !recursive.allows_unsafe());
        let both = recursive.allow_unsafe(true);
        assert!(both.is_recursive() && both.allows_unsafe());
        let unsafe_only = both.recursive(false);
        assert!(!unsafe_only.is_recursive() && unsafe_only.allows_unsafe());
        assert_eq!(unsafe_only.allow_unsafe(false), Options::new());
        assert_eq!(
            format!("{both:?}"),
            "Options { recursive: true, allow_unsafe: true }"
        );
    }
}
