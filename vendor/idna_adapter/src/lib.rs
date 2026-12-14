// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 viogus

//! Clean-room `no_std` ASCII + Punycode adapter for `idna` (`1.1.x`) without `icu4x` tables.
//!
//! Lowercases ASCII characters passed to `map_normalize` (avoiding `idna_adapter 1.0.0`'s
//! `debug_assert!(!c.is_ascii_uppercase())` panic on `<ASCII-uppercase><non-ASCII>` labels under
//! `idna 1.1.0`), maps non-ASCII scalars to `U+FFFD` so non-ASCII hostnames fail closed, and keeps
//! ASCII, IPv4/IPv6 literals, and pre-encoded `xn--` Punycode hostnames working cleanly.

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

/// Bitmask for left- or dual-joining Bidi types (disabled in ASCII-only mode).
pub const LEFT_OR_DUAL_JOINING_MASK: JoiningTypeMask = JoiningTypeMask(0);
/// Bitmask for right- or dual-joining Bidi types (disabled in ASCII-only mode).
pub const RIGHT_OR_DUAL_JOINING_MASK: JoiningTypeMask = JoiningTypeMask(0);

/// Mask indicating RTL presence in a Bidi domain (never matches in ASCII-only mode).
pub const RTL_MASK: BidiClassMask = BidiClassMask(0);
/// Mask for permissible leading Bidi class in a Bidi label.
pub const FIRST_BC_MASK: BidiClassMask = BidiClassMask(0);
/// Mask for permissible trailing Bidi class in an LTR label.
pub const LAST_LTR_MASK: BidiClassMask = BidiClassMask(0);
/// Mask for permissible trailing Bidi class in an RTL label.
pub const LAST_RTL_MASK: BidiClassMask = BidiClassMask(0);
/// Mask for permissible middle Bidi class in an LTR label.
pub const MIDDLE_LTR_MASK: BidiClassMask = BidiClassMask(0);
/// Mask for permissible middle Bidi class in an RTL label.
pub const MIDDLE_RTL_MASK: BidiClassMask = BidiClassMask(0);

/// Unicode `Joining_Type` stub.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct JoiningType(u32);

impl JoiningType {
    /// Converts to a join-type bitmask.
    #[inline(always)]
    pub fn to_mask(self) -> JoiningTypeMask {
        JoiningTypeMask(0)
    }

    /// Returns `false` so ContextJ ZWNJ rules fail closed without `icu4x` joining tables.
    #[inline(always)]
    pub fn is_transparent(self) -> bool {
        false
    }
}

/// Bitmask over [`JoiningType`] values.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct JoiningTypeMask(u32);

impl JoiningTypeMask {
    /// Returns `false` so ContextJ ZWNJ rules fail closed without `icu4x` joining tables.
    #[inline(always)]
    pub fn intersects(self, _other: JoiningTypeMask) -> bool {
        false
    }
}

/// Unicode `Bidi_Class` stub.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct BidiClass(u32);

impl BidiClass {
    /// Converts to a `Bidi_Class` bitmask.
    #[inline(always)]
    pub fn to_mask(self) -> BidiClassMask {
        BidiClassMask(0)
    }

    /// Treats ASCII-mode characters as left-to-right.
    #[inline(always)]
    pub fn is_ltr(self) -> bool {
        true
    }

    /// Nonspacing marks are rejected cleanly via `map_normalize`.
    #[inline(always)]
    pub fn is_nonspacing_mark(self) -> bool {
        false
    }

    /// ASCII-only stub.
    #[inline(always)]
    pub fn is_european_number(self) -> bool {
        false
    }

    /// ASCII-only stub.
    #[inline(always)]
    pub fn is_arabic_number(self) -> bool {
        false
    }
}

/// Bitmask over [`BidiClass`] values.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct BidiClassMask(u32);

impl BidiClassMask {
    /// Never matches an RTL label in ASCII-only mode.
    #[inline(always)]
    pub fn intersects(self, _other: BidiClassMask) -> bool {
        false
    }
}

/// ASCII + Punycode-only adapter backend for `idna`.
#[non_exhaustive]
pub struct Adapter {}

#[cfg(feature = "compiled_data")]
impl Default for Adapter {
    fn default() -> Self {
        Self::new()
    }
}

impl Adapter {
    /// Constructs a new stateless adapter.
    #[cfg(feature = "compiled_data")]
    #[inline(always)]
    pub const fn new() -> Self {
        Self {}
    }

    /// Returns `false` so ContextJ joiners (`U+200C` / `U+200D`) fail closed in Punycode labels
    /// without `icu4x` virama tables.
    #[inline(always)]
    pub fn is_virama(&self, _c: char) -> bool {
        false
    }

    /// General-category mark stub (non-ASCII scalars already fail closed).
    #[inline(always)]
    pub fn is_mark(&self, _c: char) -> bool {
        false
    }

    /// Returns the stub `BidiClass` for `c`.
    #[inline(always)]
    pub fn bidi_class(&self, _c: char) -> BidiClass {
        BidiClass(0)
    }

    /// Returns the stub `JoiningType` for `c`.
    #[inline(always)]
    pub fn joining_type(&self, _c: char) -> JoiningType {
        JoiningType(0)
    }

    /// Lowercases ASCII characters (`idna 1.1` passes one trailing ASCII byte into `map_normalize`
    /// ahead of non-ASCII combining sequences) and maps any non-ASCII scalar to `U+FFFD` so
    /// non-ASCII domain inputs fail closed without `icu4x` tables or panics.
    #[inline(always)]
    pub fn map_normalize<'delegate, I: Iterator<Item = char> + 'delegate>(
        &'delegate self,
        iter: I,
    ) -> impl Iterator<Item = char> + 'delegate {
        iter.map(|c| {
            if c.is_ascii() {
                c.to_ascii_lowercase()
            } else {
                '\u{FFFD}'
            }
        })
    }

    /// Validates Punycode-decoded scalars by mapping C0/C1 controls, Bidi format controls
    /// (including `U+200F`, which `idna 1.1` asserts never reaches `Uts46::is_bidi`), UTS #46
    /// dot-equivalents, and `U+FFFD` to `U+FFFD` so invalid Punycode labels fail closed.
    #[inline(always)]
    pub fn normalize_validate<'delegate, I: Iterator<Item = char> + 'delegate>(
        &'delegate self,
        iter: I,
    ) -> impl Iterator<Item = char> + 'delegate {
        iter.map(|c| match c {
            '\u{0000}'..='\u{001F}'
            | '\u{007F}'..='\u{009F}'
            | '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{3002}'
            | '\u{FF0E}'
            | '\u{FF61}'
            | '\u{FFFD}' => '\u{FFFD}',
            _ => c,
        })
    }
}
