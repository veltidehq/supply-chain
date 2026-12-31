//! Unit tests of an upload's settings: the size limit, and the names and versions that it takes.

use super::*;

#[test]
fn the_limit_is_2_gib_unless_a_size_is_set() {
    for unset in [None, Some(""), Some("  ")] {
        assert_eq!(limit(unset), Ok(2 << 30), "{unset:?}");
    }
    assert_eq!(limit(Some("512Mi")), Ok(512 << 20));
    assert_eq!(limit(Some("1000")), Ok(1000));
    for refused in ["0", "0Gi", "2GB", "-1Gi", "much"] {
        let reason = limit(Some(refused)).unwrap_err();
        assert!(reason.contains(LIMIT_SETTING) && reason.contains(refused));
    }
}

#[test]
fn a_name_starts_with_a_letter_or_digit_and_holds_no_space() {
    for good in ["a", "team/web-build", "7zip_x@1.0+b"] {
        assert!(plain(good, 200), "{good}");
    }
    for bad in [
        "", "-o", "/etc", ".", "a b", "a\0", "é", "a?b", "a/", "a//b", "a/../b", "a/.",
    ] {
        assert!(!plain(bad, 200), "{bad:?}");
    }
    assert!(plain(&"x".repeat(200), 200) && !plain(&"x".repeat(201), 200));
}
