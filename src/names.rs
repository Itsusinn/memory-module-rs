// This file is subject to MPL-2.0. See LICENSE.
//! Registration stems shared by the owned and raw APIs.
#![forbid(unsafe_code)]

use windows_sys::Win32::Foundation::ERROR_INVALID_NAME;

pub(crate) fn validate(units: impl IntoIterator<Item = u16>) -> Result<(), u32> {
    let mut length = 0;
    for unit in units {
        length += 1;
        if length > 200
            || unit > 127
            || !(unit as u8).is_ascii_alphanumeric() && unit != 45 && unit != 95
        {
            return Err(ERROR_INVALID_NAME);
        }
    }
    if length == 0 {
        return Err(ERROR_INVALID_NAME);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stems_have_identical_utf8_and_utf16_rules() {
        for (name, valid) in [
            ("module_1-x", true),
            ("", false),
            ("../bad", false),
            ("bad.dll", false),
            ("名称", false),
            ("nul\0", false),
        ] {
            assert_eq!(validate(name.encode_utf16()).is_ok(), valid);
        }
        assert!(validate([65; 200]).is_ok());
        assert_eq!(validate([65; 201]), Err(ERROR_INVALID_NAME));
    }
}
