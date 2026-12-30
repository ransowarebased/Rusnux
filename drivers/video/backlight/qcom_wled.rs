//! Qualcomm PMIC WLED backlight profiles (Linux `drivers/video/backlight/qcom-wled.c`).

use crate::backlight::WledProfile;

/// Placeholder PMI632 WLED profile.
// TODO(re): confirm PMI632 WLED SID, sink base address, and register offsets
// from stock DTB and `qcom-wled` driver.
pub const PMI632_WLED_PROFILE_STUB: WledProfile = WledProfile {
    name: "pmi632-wled",
    sid: 3,
    sink_base_addr: 0xD800,
    max_brightness: 4095,
    mod_en_offset: 0x46,
    brightness_lsb_offset: 0x4E,
    brightness_msb_offset: 0x4F,
};
