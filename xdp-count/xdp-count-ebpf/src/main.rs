#![no_std]
#![no_main]

use core::{mem, net::IpAddr};

use aya_ebpf::{
    bindings::xdp_action::{self, XDP_PASS},
    macros::{map, xdp},
    maps::PerCpuArray,
    programs::XdpContext,
};
use aya_log_ebpf::info;
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{
        IpError::{self, InvalidProto},
        IpProto, Ipv4Hdr,
    },
    tcp::TcpHdr,
    udp::UdpHdr,
};

#[map]
static COUNT: PerCpuArray<u64> = PerCpuArray::with_max_entries(3, 0);

#[xdp]
pub fn xdp_count(ctx: XdpContext) -> u32 {
    match try_xdp_count(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();

    if start + len + offset > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

// to slove this we need to have the idea about the header layout
// [ Eth ][ Ip ][ Tcp / Udp ] this is the prder we need to follow size 0 for eth then Eth::LEN for IP and so on.
// the total process of this is
// 1 - get the eth header and check them if good pass.
// 2 - fetch the ipv4 headers and if they are good pass.
// 3 - here ipv4 hdr gives us the proto, ports actually holds the tcp or udp header.
// 4 - print the source address and source ports.
fn try_xdp_count(ctx: XdpContext) -> Result<u32, ()> {
    unsafe {
        let count = COUNT.get_ptr_mut(0).ok_or(())?;
        *count += 1
    }
    // checking if the ether header exist or not
    let ethhdr: *const EthHdr = ptr_at(&ctx, 0)?;
    match unsafe { (*ethhdr).ether_type() } {
        Ok(EtherType::Ipv4) => {}
        _ => return Ok(xdp_action::XDP_PASS),
    }

    let ipv4hdr: *const Ipv4Hdr = ptr_at(&ctx, EthHdr::LEN)?;
    let proto = unsafe { (*ipv4hdr).proto() }.map_err(|IpError::InvalidProto(_proto)| ())?;

    let tcp_counter = COUNT.get_ptr_mut(1).ok_or(())?;
    let udp_counter = COUNT.get_ptr_mut(2).ok_or(())?;

    match proto {
        IpProto::Tcp => {
            unsafe { *tcp_counter += 1 }
            let tcphdr: *const TcpHdr = ptr_at(&ctx, EthHdr::LEN + Ipv4Hdr::LEN)?;
            u16::from_be_bytes(unsafe { (*tcphdr).source })
        }
        IpProto::Udp => {
            unsafe { *udp_counter += 1 }
            let udphdr: *const UdpHdr = ptr_at(&ctx, EthHdr::LEN + Ipv4Hdr::LEN)?;
            u16::from_be_bytes(unsafe { (*udphdr).src })
        }
        _ => return Ok(xdp_action::XDP_PASS),
    };
    Ok(xdp_action::XDP_PASS)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
