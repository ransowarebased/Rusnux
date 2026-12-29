//! Qualcomm `qca_cld3` WLAN driver scaffold (`wlan_msa_region@53300000`).
//!
//! Corresponds to the out-of-tree `wlan` (`7335936` bytes) module observed on stock `ginkgo`.
//! TODO(re): extract QMI WLFW/CE (Copy Engine)/HTC/WMI register offsets from vendor `wlan.ko`.

/// Verified WLAN MSA reserved-memory base from DTB #8 (`Documentation/ginkgo-dt-map.md`).
pub const WLAN_MSA_REGION_BASE: u64 = 0x5330_0000;
/// Verified WLAN MSA reserved-memory size in bytes (`2 MiB`) from DTB #8.
pub const WLAN_MSA_REGION_SIZE: u64 = 0x0020_0000;

/// Subset of `nl80211_commands` required for Android `wpa_supplicant` / Wi-Fi HAL bring-up.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nl80211Cmd {
    /// Unspecified command placeholder (`NL80211_CMD_UNSPEC`).
    Unspec = 0,
    /// Query wireless device capabilities (`NL80211_CMD_GET_WIPHY`).
    GetWiphy = 1,
    /// Query a network interface's attributes (`NL80211_CMD_GET_INTERFACE`).
    GetInterface = 5,
    /// Modify a network interface's attributes (`NL80211_CMD_SET_INTERFACE`).
    SetInterface = 6,
    /// Create a new virtual wireless interface (`NL80211_CMD_NEW_INTERFACE`).
    NewInterface = 7,
    /// Remove a virtual wireless interface (`NL80211_CMD_DEL_INTERFACE`).
    DelInterface = 8,
    /// Trigger an active or passive scan (`NL80211_CMD_TRIGGER_SCAN`).
    TriggerScan = 33,
    /// Deliver scan results to userspace (`NL80211_CMD_NEW_SCAN_RESULTS`).
    NewScanResults = 34,
    /// Associate with a BSS (`NL80211_CMD_CONNECT`).
    Connect = 46,
    /// Disassociate from the current BSS (`NL80211_CMD_DISCONNECT`).
    Disconnect = 48,
    /// Query station link statistics (`NL80211_CMD_GET_STATION`).
    GetStation = 17,
}

/// Lifecycle state of the `qca_cld3` WLAN driver scaffold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WlanState {
    /// Driver has not yet initialized firmware or host transports.
    Uninitialized,
    /// Firmware image and board data are being loaded.
    FwLoading,
    /// Firmware is booted and ready for control commands.
    Ready,
    /// A wireless scan is currently in progress.
    Scanning,
    /// Station association/authentication is in progress.
    Connecting,
    /// Station is associated and connected to an access point.
    Connected,
    /// Driver or firmware encountered an unrecoverable fault.
    Fault,
}

/// Firmware region and artifact names used when bringing up `qca_cld3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WlanFwLoadDesc {
    /// Physical base address of the WLAN MSA reserved-memory region.
    pub msa_region_base: u64,
    /// Size of the WLAN MSA reserved-memory region in bytes.
    pub msa_region_size: u64,
    /// Firmware image filename loaded into the WLAN subsystem.
    pub fw_name: &'static str,
    /// Board data file (BDF) calibration filename.
    pub board_data_name: &'static str,
}

impl WlanFwLoadDesc {
    /// Returns the default firmware load descriptor for SM6125 (`ginkgo`).
    pub const fn sm6125_ginkgo() -> Self {
        Self {
            msa_region_base: WLAN_MSA_REGION_BASE,
            msa_region_size: WLAN_MSA_REGION_SIZE,
            fw_name: "wlanmdsp.mbn",
            board_data_name: "bdwlan.bin", // TODO(re): verify exact BDF filename in `/vendor/firmware`
        }
    }
}

/// Stateful scaffold for the Qualcomm `qca_cld3` WLAN driver.
pub struct WlanQcaCld3 {
    state: WlanState,
    fw_desc: WlanFwLoadDesc,
    mac_addr: [u8; 6],
}

impl WlanQcaCld3 {
    /// Creates an uninitialized driver instance using the given firmware descriptor.
    pub const fn new(fw_desc: WlanFwLoadDesc) -> Self {
        Self {
            state: WlanState::Uninitialized,
            fw_desc,
            mac_addr: [0; 6],
        }
    }

    /// Returns the current [`WlanState`].
    pub const fn state(&self) -> WlanState {
        self.state
    }

    /// Returns the configured [`WlanFwLoadDesc`].
    pub const fn fw_desc(&self) -> WlanFwLoadDesc {
        self.fw_desc
    }

    /// Records the interface's 6-byte Ethernet MAC address.
    pub fn set_mac_addr(&mut self, mac: [u8; 6]) {
        self.mac_addr = mac;
    }

    /// Returns the configured 6-byte Ethernet MAC address.
    pub const fn mac_addr(&self) -> [u8; 6] {
        self.mac_addr
    }

    /// Updates the driver's lifecycle state to `next`.
    pub fn transition(&mut self, next: WlanState) {
        self.state = next;
    }
}
