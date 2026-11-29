#![no_std]

pub const PORT: u16 = 8001;
pub const LIMIT: u64 = 100;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Bucket {
    pub tokens: u64,
    pub last_ns: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DropEvent {
    pub src_addr: u32,
    pub dst_port: u16,
    pub _pad: u16,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for Bucket {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for DropEvent {}
