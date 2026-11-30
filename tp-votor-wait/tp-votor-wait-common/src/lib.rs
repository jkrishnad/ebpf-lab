#![no_std]

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ThreadName {
    pub name: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WaitState {
    pub runs: u64,
    pub total_wait_ns: u64,
    pub max_wait_ns: u64,
    pub total_run_ns: u64, // time spent running on a CPU
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for ThreadName {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for WaitState {}
