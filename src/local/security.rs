//! Process-token evidence for applications that delegate work to another process.
//!
//! Connection authentication and execution authorization are separate decisions.
//! This module does not change [`crate::peer::SameUser`] or grant application
//! access. Consumers decide what the comparison permits and recheck it at their
//! own execution boundaries.

#[cfg(any(windows, test))]
mod attributes;
#[cfg(any(windows, test))]
mod dacl;
#[cfg(windows)]
mod windows;

/// The result of comparing the supported primary-token access fields.
///
/// This is evidence for an application policy, not proof that arbitrary process
/// sandboxes, mitigations or future Windows restrictions are equivalent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecurityContextComparison {
    /// The compared fields match, including the opaque-attribute generation
    /// when one is present. Unchanged token copies can have different token IDs.
    Equivalent,
    /// The compared access fields match, but different token generations carry
    /// only the known `TSA://ProcUnique` shape, or both attribute lists are empty.
    ///
    /// Attribute values can affect access rules. A consumer must explicitly
    /// trust the other process's access context before accepting this result.
    ProcessIdentityDiffers,
    /// The other compared access fields match, or differ only as
    /// [`Self::ProcessIdentityDiffers`] describes, but the default DACLs differ.
    /// Both hold only plain allow entries for the token's user, its logon
    /// session, `SYSTEM` and the local Administrators group.
    ///
    /// Cygwin and MSYS2 (Git Bash) set such a DACL, which every process they
    /// start inherits. It decides who may open an object created without a
    /// security descriptor where no entry is inherited. A consumer must
    /// explicitly trust the other process to create such objects.
    DefaultDaclDiffers,
    /// An access field differs or an unsupported claim, capability or attribute
    /// prevents establishing a compatible context.
    Incompatible,
}

/// Compare a Windows process's primary token with this process's primary token.
#[cfg(windows)]
#[doc(inline)]
pub use windows::compare_with_current_process;

#[cfg(any(windows, test))]
fn compare_token_generations(
    same_generation: bool,
    has_opaque_attributes: bool,
    compare: impl FnOnce() -> std::io::Result<bool>,
) -> std::io::Result<SecurityContextComparison> {
    if same_generation || !has_opaque_attributes {
        return Ok(SecurityContextComparison::Equivalent);
    }
    if compare()? {
        Ok(SecurityContextComparison::ProcessIdentityDiffers)
    } else {
        Ok(SecurityContextComparison::Incompatible)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_identity_differences_without_granting_equivalence() {
        assert_eq!(
            compare_token_generations(false, true, || Ok(true)).unwrap(),
            SecurityContextComparison::ProcessIdentityDiffers
        );
        assert_eq!(
            compare_token_generations(false, true, || Ok(false)).unwrap(),
            SecurityContextComparison::Incompatible
        );
        assert!(
            compare_token_generations(false, true, || Err(std::io::Error::other(
                "unavailable attributes"
            )))
            .is_err()
        );
    }

    #[test]
    fn unchanged_generations_and_tokens_without_attributes_need_no_reserved_query() {
        for (same_generation, has_attributes) in [(true, true), (true, false), (false, false)] {
            assert_eq!(
                compare_token_generations(same_generation, has_attributes, || {
                    panic!("the original comparison path must not read reserved attributes")
                })
                .unwrap(),
                SecurityContextComparison::Equivalent
            );
        }
    }
}
