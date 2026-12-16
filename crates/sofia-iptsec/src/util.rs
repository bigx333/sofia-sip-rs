use sofia_msg::parser_util::{msg_params_find, MsgParam};

pub(crate) fn unquote_bytes(value: &[u8]) -> Vec<u8> {
    if value.first() != Some(&b'"') {
        return value.to_vec();
    }

    let mut out = Vec::with_capacity(value.len().saturating_sub(2));
    let mut index = 1usize;
    while index < value.len() {
        match value[index] {
            b'"' => break,
            b'\\' if index + 1 < value.len() => {
                out.push(value[index + 1]);
                index += 2;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    out
}

pub(crate) fn unquote_string(value: &[u8]) -> String {
    String::from_utf8_lossy(&unquote_bytes(value)).into_owned()
}

pub(crate) fn quote_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for character in value.chars() {
        if matches!(character, '\\' | '"') {
            out.push('\\');
        }
        out.push(character);
    }
    out.push('"');
    out
}

pub(crate) fn param_value(params: &[MsgParam], name: &str) -> Option<String> {
    msg_params_find(params, name.as_bytes()).map(unquote_string)
}

pub(crate) fn param_bytes(params: &[MsgParam], name: &str) -> Option<Vec<u8>> {
    msg_params_find(params, name.as_bytes()).map(unquote_bytes)
}

pub(crate) fn constant_time_eq_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |diff, (left, right)| diff | (left ^ right))
        == 0
}

pub(crate) fn constant_time_eq_ignore_ascii_case(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    left.iter().zip(right).fold(0u8, |diff, (left, right)| {
        diff | (left.to_ascii_lowercase() ^ right.to_ascii_lowercase())
    }) == 0
}

pub(crate) fn random_bytes<const N: usize>() -> [u8; N] {
    use rand::RngCore;

    let mut bytes = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes
}
