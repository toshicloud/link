//! Comparing a secret against the bytes a caller presented, without saying where the two first differ.
//!
//! A comparison that returns at the first mismatched byte leaks through its running time how much of a guess was
//! right, which turns a blind guess into one byte at a time. The comparison here reads every byte of both inputs
//! and folds the differences together, so no input changes the path taken.

use std::hint::black_box;

/// Whether `a` and `b` are equal, reading every byte of both.
///
/// The running time depends on the two lengths, which are public: a pairing secret is typically 32 bytes. No byte
/// of either input makes the comparison return early.
pub fn eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in a.iter().zip(b) {
        difference |= left ^ right;
    }
    black_box(difference) == 0
}

#[cfg(test)]
mod tests {
    use super::eq;

    #[test]
    fn equal_sequences_are_equal() {
        assert!(eq(b"", b""));
        assert!(eq(&[0u8; 32], &[0u8; 32]));
        assert!(eq(b"pairing", b"pairing"));
    }

    #[test]
    fn a_difference_anywhere_is_unequal() {
        let secret = [7u8; 32];
        for at in 0..secret.len() {
            let mut guess = secret;
            guess[at] ^= 0b0000_0001;
            assert!(!eq(&secret, &guess), "a flipped bit at {at} compared equal");
        }
    }

    #[test]
    fn a_sequence_of_another_length_is_unequal() {
        assert!(!eq(b"pairing", b"pairings"));
        assert!(!eq(b"pairings", b"pairing"));
        assert!(!eq(b"", b"\0"));
    }
}
