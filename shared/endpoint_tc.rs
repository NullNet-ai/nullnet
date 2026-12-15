//! Per-interface configuration shared by userspace and the TC classifiers.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EndpointConfig {
    pub gateway: u32,
    pub output: u32,
    pub carrier: u32,
}
