//! Compare default DACLs. Only a DACL with a known, ordinary shape can differ
//! without making two token contexts incompatible.

use super::SecurityContextComparison;

/// The result for two tokens whose other access fields gave `matching`.
///
/// `trustees` are the SIDs an ordinary default DACL may name. `None` is a null
/// default DACL, which leaves new objects open to everyone.
pub(super) fn compare_default_dacls(
    matching: SecurityContextComparison,
    peer: Option<&[u8]>,
    current: Option<&[u8]>,
    trustees: &[Vec<u8>],
) -> SecurityContextComparison {
    if peer == current {
        return matching;
    }
    if [peer, current]
        .into_iter()
        .all(|dacl| dacl.is_some_and(|dacl| grants_only_to(dacl, trustees)))
    {
        SecurityContextComparison::DefaultDaclDiffers
    } else {
        SecurityContextComparison::Incompatible
    }
}

/// Does this ACL hold nothing but plain, uninherited allow entries for
/// `trustees`? Any other revision, entry type, flag or layout is not ordinary.
fn grants_only_to(dacl: &[u8], trustees: &[Vec<u8>]) -> bool {
    named_trustees(dacl).is_some_and(|named| {
        named
            .into_iter()
            .all(|sid| trustees.iter().any(|trustee| trustee == sid))
    })
}

/// The SID bytes of each entry of an ACL that has only
/// `ACCESS_ALLOWED_ACE` entries without flags.
fn named_trustees(dacl: &[u8]) -> Option<Vec<&[u8]>> {
    // ACL: revision, padding, size (u16), entry count (u16), padding (u16).
    let [2, _, _, _, count_low, count_high, _, _, entries @ ..] = dacl else {
        return None;
    };
    let mut entries = entries;
    let mut named = Vec::new();
    for _ in 0..u16::from_le_bytes([*count_low, *count_high]) {
        // ACCESS_ALLOWED_ACE: type 0, flags, size (u16), mask (u32), SID.
        let [0, 0, size_low, size_high, ..] = entries else {
            return None;
        };
        let size = usize::from(u16::from_le_bytes([*size_low, *size_high]));
        let (entry, rest) = entries.split_at_checked(size)?;
        named.push(entry.get(8..)?);
        entries = rest;
    }
    Some(named)
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 21, 7, 0, 0, 0];
    const SYSTEM: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    const EVERYONE: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];

    fn entry(kind: u8, flags: u8, sid: &[u8]) -> Vec<u8> {
        let size = u16::try_from(8 + sid.len()).unwrap().to_le_bytes();
        let mut entry = vec![kind, flags, size[0], size[1], 0, 0, 0, 0x10];
        entry.extend(sid);
        entry
    }

    fn acl(entries: &[Vec<u8>]) -> Vec<u8> {
        let size = 8 + entries.iter().map(Vec::len).sum::<usize>();
        let size = u16::try_from(size).unwrap().to_le_bytes();
        let count = u16::try_from(entries.len()).unwrap().to_le_bytes();
        let mut acl = vec![2, 0, size[0], size[1], count[0], count[1], 0, 0];
        acl.extend(entries.concat());
        acl
    }

    fn trustees() -> Vec<Vec<u8>> {
        vec![USER.to_vec(), SYSTEM.to_vec()]
    }

    #[test]
    fn equal_dacls_keep_the_result_of_the_other_fields() {
        let odd = acl(&[entry(0, 0, EVERYONE)]);
        for matching in [
            SecurityContextComparison::Equivalent,
            SecurityContextComparison::ProcessIdentityDiffers,
        ] {
            for dacl in [None, Some(odd.as_slice())] {
                assert_eq!(
                    compare_default_dacls(matching, dacl, dacl, &trustees()),
                    matching
                );
            }
        }
    }

    #[test]
    fn only_two_ordinary_dacls_can_differ() {
        let user = acl(&[entry(0, 0, USER)]);
        let both = acl(&[entry(0, 0, USER), entry(0, 0, SYSTEM)]);
        let everyone = acl(&[entry(0, 0, USER), entry(0, 0, EVERYONE)]);
        let compare = |peer, current| {
            compare_default_dacls(
                SecurityContextComparison::Equivalent,
                peer,
                current,
                &trustees(),
            )
        };
        assert_eq!(
            compare(Some(&user), Some(&both)),
            SecurityContextComparison::DefaultDaclDiffers
        );
        for other in [None, Some(everyone.as_slice())] {
            assert_eq!(
                compare(Some(&user), other),
                SecurityContextComparison::Incompatible
            );
            assert_eq!(
                compare(other, Some(&user)),
                SecurityContextComparison::Incompatible
            );
        }
    }

    #[test]
    fn every_entry_must_be_a_plain_grant_to_a_known_trustee() {
        let ordinary = |dacl: &[u8]| grants_only_to(dacl, &trustees());
        assert!(ordinary(&acl(&[entry(0, 0, USER), entry(0, 0, SYSTEM)])));
        assert!(!ordinary(&acl(&[entry(0, 0, USER), entry(1, 0, SYSTEM)])));
        assert!(!ordinary(&acl(&[entry(0, 0, USER), entry(0, 2, SYSTEM)])));
        assert!(!ordinary(&acl(&[entry(0, 0, EVERYONE), entry(0, 0, USER)])));
    }

    #[test]
    fn space_after_the_last_entry_is_allowed() {
        let mut dacl = acl(&[entry(0, 0, USER)]);
        dacl.extend([0; 16]);
        assert!(grants_only_to(&dacl, &trustees()));
    }

    #[test]
    fn malformed_and_unknown_acls_are_not_ordinary() {
        let valid = acl(&[entry(0, 0, USER)]);
        for length in 0..valid.len() {
            assert!(!grants_only_to(&valid[..length], &trustees()), "{length}");
        }
        let mut revision = valid.clone();
        revision[0] = 4;
        assert!(!grants_only_to(&revision, &trustees()));
        for size in [0, 7, 8, 19, 21, u8::MAX] {
            let mut resized = valid.clone();
            resized[10] = size;
            assert!(!grants_only_to(&resized, &trustees()), "{size}");
        }
        for count in [2, 0x0100] {
            let mut recounted = valid.clone();
            recounted[4..6].copy_from_slice(&u16::to_le_bytes(count));
            assert!(!grants_only_to(&recounted, &trustees()), "{count}");
        }
    }
}
