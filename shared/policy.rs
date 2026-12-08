//! Wire-independent layouts for policy dataplane maps.
pub const APP_IP: u32 = 0xa9fe_f002;
pub const GATEWAY_IP: u32 = 0xa9fe_f001;
pub const GROUP_PORT: u16 = 4791;
// Two /11s in the private crypto namespace identify opposite ends of each /29 overlay.
pub const ESP_BASE: u32 = 0x6440_0000;
pub const ESP_ROLE: u32 = 1 << 21;
pub const ESP_VNI: u32 = ESP_ROLE - 1;

pub fn esp_prefix(client: bool) -> u32 {
    if client {
        ESP_BASE | ESP_ROLE
    } else {
        ESP_BASE
    }
}

pub fn esp_endpoint(overlay: u32) -> u32 {
    esp_prefix(overlay & 7 >= 3) | ((overlay >> 3) & ESP_VNI)
}
pub const XFRM_IF_ID: u32 = 1;
pub const CIPHER_MAC: [u8; 6] = [2, 0, 0, 2, 0, 2];
pub const CLEAR_MAC: [u8; 6] = [2, 0, 0, 1, 0, 2];
pub const GROUP: u32 = 0x4e70_0000;
pub const MAX_GENERATION: u64 = (1 << 40) - 1;

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct OutKey {
    pub interface: u32,
    pub peer: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Rule {
    pub generation: u64,
    pub vni: u32,
    pub local: u32,
    pub peer: u32,
    pub underlay_local: u32,
    pub underlay_remote: u32,
    pub transport: u32,
    pub mark: u32,
    pub app_ip: u32,
    pub output: u32,
    pub crypto_clear: u32,
    pub crypto_cipher: u32,
    pub enabled: u32,
    pub mac: [u8; 6],
    pub pad: [u8; 2],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FlowKey {
    pub interface: u32,
    pub peer: u32,
    pub local_port: u16,
    pub remote_port: u16,
}
