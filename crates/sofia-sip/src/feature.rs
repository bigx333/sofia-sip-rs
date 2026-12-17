//! Feature-negotiation helpers ported from upstream `sip_feature.c`.

use crate::core::TokenList;
use crate::method::SipMethod;

/// Returns true when `method` occurs in an Allow token list.
///
/// Method tokens compare case-sensitively, matching upstream `sip_is_allowed()`:
/// uppercase `KUIK` and lowercase `kuik` are different extension methods.
#[must_use]
pub fn sip_is_allowed(allow: Option<&TokenList>, method: &SipMethod) -> bool {
    let Some(allow) = allow else {
        return false;
    };
    allow
        .items
        .iter()
        .any(|item| item.as_slice() == method.as_str().as_bytes())
}

fn list_has_token(list: &TokenList, feature: &[u8]) -> bool {
    list.items
        .iter()
        .any(|item| item.as_slice().eq_ignore_ascii_case(feature))
}

/// Returns true when a feature token occurs in any supplied Supported-like
/// list. An absent or empty feature token is always supported, matching
/// upstream `sip_has_feature()`.
#[must_use]
pub fn sip_has_feature<'a>(
    supported: impl IntoIterator<Item = &'a TokenList>,
    feature: Option<&[u8]>,
) -> bool {
    let Some(feature) = feature.filter(|feature| !feature.is_empty()) else {
        return true;
    };
    supported
        .into_iter()
        .any(|list| list_has_token(list, feature))
}

/// Checks whether one feature token is supported. Repeated upstream header
/// objects correspond naturally to multiple Rust `TokenList` values; pass
/// `std::iter::once(list)` for one field or an array of references for several.
#[must_use]
pub fn sip_has_supported<'a>(
    supported: impl IntoIterator<Item = &'a TokenList>,
    feature: Option<&[u8]>,
) -> bool {
    sip_has_feature(supported, feature)
}

/// Checks feature requirements against three kinds of supported-token sources.
///
/// `supported` is the Supported list, `by_require` the Require list, and
/// `by_proxy_require` the Proxy-Require list. Up to three required lists are
/// examined in order. Returns an `Unsupported` token list containing every
/// required feature absent from all supported sources, or `None` when all
/// requirements are satisfied. Feature tokens compare ASCII-case-insensitively,
/// matching upstream `sip_has_unsupported_any()`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn sip_has_unsupported_any(
    supported: Option<&TokenList>,
    by_require: Option<&TokenList>,
    by_proxy_require: Option<&TokenList>,
    require: Option<&TokenList>,
    require2: Option<&TokenList>,
    require3: Option<&TokenList>,
) -> Option<TokenList> {
    let supported_sources = [supported, by_require, by_proxy_require];
    let required_lists = [require, require2, require3];
    let mut unsupported = Vec::new();

    for required in required_lists.into_iter().flatten() {
        for feature in &required.items {
            let is_supported = supported_sources
                .into_iter()
                .flatten()
                .any(|list| list_has_token(list, feature.as_slice()));
            if is_supported {
                continue;
            }
            unsupported.push(feature.clone());
        }
    }

    (!unsupported.is_empty()).then_some(TokenList { items: unsupported })
}

/// Checks one Required list against Supported, as upstream `sip_has_unsupported()`.
#[must_use]
pub fn sip_has_unsupported(
    supported: Option<&TokenList>,
    require: Option<&TokenList>,
) -> Option<TokenList> {
    sip_has_unsupported_any(supported, None, None, require, None, None)
}

/// Checks one Required list against Supported plus features implicitly
/// supported by another Require list, as upstream `sip_has_unsupported2()`.
#[must_use]
pub fn sip_has_unsupported2(
    supported: Option<&TokenList>,
    support_by_require: Option<&TokenList>,
    require: Option<&TokenList>,
) -> Option<TokenList> {
    sip_has_unsupported_any(supported, support_by_require, None, require, None, None)
}
