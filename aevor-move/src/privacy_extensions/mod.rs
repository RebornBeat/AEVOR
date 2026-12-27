//! Move language privacy annotation extensions.

use serde::{Deserialize, Serialize};
use aevor_core::privacy::PrivacyLevel;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivacyAnnotation { pub level: PrivacyLevel, pub field: String }

pub struct PrivateData;
pub struct ProtectedData;
pub struct PublicData;
pub struct MixedPrivacyModule;
pub struct SelectiveDisclosureModule;

#[cfg(test)]
mod tests {
    use aevor_core::privacy::PrivacyLevel;

    #[test]
    fn privacy_levels_are_ordered() {
        // Private > Protected > Public — higher means more confidential
        assert!(PrivacyLevel::Private > PrivacyLevel::Public);
    }
}
