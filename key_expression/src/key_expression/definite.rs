// SPDX-License-Identifier: CC0-1.0

#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Unstructured};
use crypto::key::LegacyPublicKey;
use crypto::secp256k1::XOnlyPublicKey;

pub use self::error::ResolvePublicKeyExpressionError;
use super::{KeyExpressionWildcard, PublicKeyExpression};
use crate::bip32::{
    CannotDeriveHardenedChildError, ChildNumber, DeriveXpubError, KeyOrigin,
    MaximumDepthExceededError, RelativeDerivationPath,
};

/// A concrete public key obtained from a [`DefinitePublicKeyExpression`].
///
/// No script-specific conversions are applied. In particular, no parity is assumed for an
/// x-only key.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum DerivedPublicKey {
    /// A full public key, retaining its compressedness. Extended keys yield compressed keys.
    Full(LegacyPublicKey),
    /// An x-only public key.
    XOnly(XOnlyPublicKey),
}

/// A public key expression resolved to one concrete public key.
///
/// This is a checked form of [`PublicKeyExpression`], not additional BIP-0380 syntax. Use
/// [`PublicKeyExpression::resolve`] to resolve a fixed expression or substitute an index for `/*`.
/// Resolution rejects hardened public derivation and a resulting BIP-0032 depth above 255.
/// Hardened steps in the claimed origin are fine.
///
/// Construction performs the derivation once, retaining both the indexed expression and the
/// resulting key. [`Self::public_key`] therefore cannot fail or repeat the derivation.
///
/// # Examples
///
/// Derives `m/0'/1` from the extended public key at `m/0'` in BIP-0032 test vector 1.
///
/// ```
/// use bitcoin_key_expression::{
///     DerivedPublicKey, PublicKeyExpression, ResolvePublicKeyExpressionError,
/// };
///
/// let xpub = concat!(
///     "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhw",
///     "BZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw",
/// );
/// let expression: PublicKeyExpression = format!("[3442193e/0h]{xpub}/*").parse().unwrap();
/// let definite = expression.resolve(Some(1))?;
/// assert_eq!(definite.as_expression().to_string(), format!("[3442193e/0']{xpub}/1"));
/// assert_eq!(definite.effective_origin().unwrap().path.to_string(), "0'/1");
/// let child = "03501e454bf00751f24b1b489aa925215d66af2234e3891c3b21a52bedb3cd711c";
/// assert_eq!(definite.public_key(), DerivedPublicKey::Full(child.parse().unwrap()));
/// # Ok::<(), ResolvePublicKeyExpressionError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DefinitePublicKeyExpression {
    expression: PublicKeyExpression,
    public_key: DerivedPublicKey,
}

impl PublicKeyExpression {
    /// Checks the BIP-0032 depth without deriving a key or requiring an index.
    ///
    /// Counts the extended key's depth, the fixed suffix, and one step for either kind of
    /// wildcard. The claimed origin is not counted. This does not check for hardening.
    ///
    /// # Errors
    ///
    /// Returns an error if the resulting depth would exceed 255.
    pub fn check_derivation_depth(&self) -> Result<(), MaximumDepthExceededError> {
        if let Self::Xpub { key, derivation_path, wildcard, .. } = self {
            let steps =
                derivation_path.len() + usize::from(*wildcard != KeyExpressionWildcard::None);
            if steps > usize::from(u8::MAX - key.depth()) {
                return Err(MaximumDepthExceededError {});
            }
        }
        Ok(())
    }

    /// Resolves the public key, substituting `index` for a final `/*` if present.
    ///
    /// Pass `None` to resolve a fixed expression. Fixed expressions are resolved unchanged even
    /// if an index is supplied, so the same index can be applied to every key in a descriptor.
    ///
    /// # Errors
    ///
    /// Returns an error if a normal wildcard has no index or an index greater than `2^31 - 1`,
    /// if the wildcard or a suffix step is hardened, or if the resulting depth exceeds 255.
    pub fn resolve(
        mut self,
        index: Option<u32>,
    ) -> Result<DefinitePublicKeyExpression, ResolvePublicKeyExpressionError> {
        use ResolvePublicKeyExpressionError as Error;

        self.check_derivation_depth()
            .map_err(DeriveXpubError::MaximumDepthExceeded)
            .map_err(Error::DeriveXpub)?;
        let public_key = match &mut self {
            Self::Full { key, .. } => DerivedPublicKey::Full(*key),
            Self::XOnly { key, .. } => DerivedPublicKey::XOnly(*key),
            Self::Xpub { key, derivation_path, wildcard, .. } => {
                if derivation_path.contains_hardened_child() {
                    return Err(Error::DeriveXpub(DeriveXpubError::CannotDeriveHardenedChild(
                        CannotDeriveHardenedChildError {},
                    )));
                }
                match wildcard {
                    KeyExpressionWildcard::None => {}
                    KeyExpressionWildcard::Hardened => return Err(Error::HardenedWildcard),
                    KeyExpressionWildcard::Unhardened => {
                        let index = index.ok_or(Error::UnresolvedWildcard)?;
                        let child =
                            ChildNumber::from_normal_idx(index).map_err(Error::IndexOutOfRange)?;
                        *derivation_path = core::mem::take(derivation_path).into_child(child);
                        *wildcard = KeyExpressionWildcard::None;
                    }
                }
                let derived = key.derive_from_path(derivation_path).map_err(Error::DeriveXpub)?;
                DerivedPublicKey::Full(derived.to_public_key().into())
            }
        };
        Ok(DefinitePublicKeyExpression { expression: self, public_key })
    }
}

impl DefinitePublicKeyExpression {
    /// Returns the expression with any substituted index in its suffix, retaining the original
    /// key and claimed [`origin`](PublicKeyExpression::origin).
    pub fn as_expression(&self) -> &PublicKeyExpression { &self.expression }

    /// Recovers the indexed expression without cloning its origin or suffix.
    pub fn into_expression(self) -> PublicKeyExpression { self.expression }

    /// Returns the concrete key derived at construction.
    pub fn public_key(&self) -> DerivedPublicKey { self.public_key }

    /// Returns the claimed origin path followed by the indexed derivation suffix.
    ///
    /// Without an origin this is relative to the key in the expression, not necessarily a
    /// master key. A single key without an origin has an empty path.
    pub fn effective_derivation_path(&self) -> RelativeDerivationPath {
        let prefix = self.expression.origin().map(|o| o.path.as_ref()).unwrap_or_default();
        let suffix = self.expression.derivation_path().map(AsRef::as_ref).unwrap_or_default();
        prefix.iter().chain(suffix).copied().collect()
    }

    /// Returns the claimed origin extended by the indexed suffix.
    ///
    /// Without a claim, only a depth-zero extended key supplies a known starting fingerprint;
    /// otherwise this returns `None`. An explicit claim is not verified and need not refer to a
    /// master key. Check that separately before using it as a master origin in a PSBT.
    pub fn effective_origin(&self) -> Option<KeyOrigin> {
        let fingerprint = match self.expression.origin() {
            Some(origin) => origin.fingerprint,
            None => match &self.expression {
                PublicKeyExpression::Xpub { key, .. } if key.depth() == 0 => key.fingerprint(),
                _ => return None,
            },
        };
        Some(KeyOrigin { fingerprint, path: self.effective_derivation_path() })
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for DerivedPublicKey {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        if u.arbitrary()? {
            let key: LegacyPublicKey = u.arbitrary()?;
            Ok(Self::Full(key.with_compressedness(u.arbitrary()?)))
        } else {
            Ok(Self::XOnly(u.arbitrary()?))
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for DefinitePublicKeyExpression {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let expression = PublicKeyExpression::arbitrary(u)?;
        expression.resolve(None).map_err(|_| arbitrary::Error::IncorrectFormat)
    }
}

mod error {
    use core::convert::Infallible;
    use core::fmt;

    use internals::write_err;

    use crate::bip32::{DeriveXpubError, IndexOutOfRangeError};

    /// Error resolving a public key expression to a single public key.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum ResolvePublicKeyExpressionError {
        /// A normal wildcard was present but no index was supplied.
        UnresolvedWildcard,
        /// A hardened wildcard cannot be resolved from an extended public key.
        HardenedWildcard,
        /// The supplied index cannot replace a normal wildcard.
        IndexOutOfRange(IndexOutOfRangeError),
        /// The suffix requires hardened derivation or exceeds the BIP-0032 depth limit.
        DeriveXpub(DeriveXpubError),
    }

    impl From<Infallible> for ResolvePublicKeyExpressionError {
        fn from(never: Infallible) -> Self { match never {} }
    }

    internals::impl_std_error! {
        impl error::Error for ResolvePublicKeyExpressionError {
            fn source(&self) -> Option<&(dyn error::Error + 'static)> {
                match self {
                    Self::UnresolvedWildcard | Self::HardenedWildcard => None,
                    Self::IndexOutOfRange(e) => Some(e),
                    Self::DeriveXpub(e) => Some(e),
                }
            }
        }
    }

    impl fmt::Display for ResolvePublicKeyExpressionError {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            match self {
                Self::UnresolvedWildcard => f.write_str("missing derivation index for wildcard"),
                Self::HardenedWildcard => f.write_str("cannot derive hardened wildcard from xpub"),
                Self::IndexOutOfRange(e) => write_err!(f, "invalid wildcard index"; e),
                Self::DeriveXpub(e) => write_err!(f, "cannot derive extended public key"; e),
            }
        }
    }
}
