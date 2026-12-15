//! `-s` substitution rules. C: libarchive/tar/subst.c.  Owned by the regex seat: do not edit
//! outside that seat; the signatures below are the contract used by the rest of bsdtar.
#![allow(unused_variables)]

/// `struct substitution` (the list of `-s` rules). `Bsdtar` holds an `Option<Substitution>`.
#[derive(Default)]
pub struct Substitution {
    _rules: Vec<()>,
}

/// `add_substitution(bsdtar, rule_text)`: parse `<d>pattern<d>replacement<d>[gHhRrSsp]` and append
/// the rule; exits through `lafe_errc!` with the C messages on a bad rule.
pub fn add_substitution(subst: &mut Option<Substitution>, rule_text: &[u8]) {
    todo!()
}

/// `apply_substitution(bsdtar, name, &result, symlink_target, hardlink_target)`: returns the C
/// return value (0 = no rule matched, 1 = replaced, -1 = invalid) and the new name when set.
pub fn apply_substitution(
    subst: &Option<Substitution>,
    name: &[u8],
    symlink_target: bool,
    hardlink_target: bool,
) -> (i32, Option<Vec<u8>>) {
    todo!()
}

/// `cleanup_substitution`: dropping the `Option<Substitution>` is enough; kept for symmetry.
pub fn cleanup_substitution(subst: &mut Option<Substitution>) {
    *subst = None;
}
