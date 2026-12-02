//! SHA-3 (FIPS 202) with no dependencies beyond `std`.
//!
//! ```
//! use sha3sum::{Algorithm, Hasher, hex_lower};
//! let mut h = Hasher::new(Algorithm::Sha3_256);
//! h.update(b"abc");
//! assert_eq!(
//!     hex_lower(&h.finalize()),
//!     "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
//! );
//! ```

#![deny(unsafe_op_in_unsafe_fn)]

mod keccak;
mod sha3;
mod x4;

pub use sha3::{Algorithm, Hasher, digest, hex_lower, push_hex_lower};
pub use x4::Hasher4;

#[cfg(test)]
mod tests;
