#![no_std]
#![no_main]

use core::{cmp::min, mem};

use aya_ebpf::{
    bindings::xdp_action,
    helpers::generated::bpf_ktime_get_ns,
    macros::{map, xdp},
    maps::{LruHashMap, RingBuf},
    programs::XdpContext,
};
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpProto, Ipv4Hdr},
    udp::UdpHdr,
};
use tpu_guard_common::{Bucket, DropEvent, LIMIT, PORT};

#[map]
static BUCKETS: LruHashMap<u32, Bucket> = LruHashMap::with_max_entries(1024, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(16 * 4096, 0);

#[xdp]
pub fn tpu_guard(ctx: XdpContext) -> u32 {
    match try_tpu_guard(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}

fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();

    if start + offset + len > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

fn try_tpu_guard(ctx: XdpContext) -> Result<u32, ()> {
    let ethhdr: *const EthHdr = ptr_at(&ctx, 0)?;

    match unsafe { (*ethhdr).ether_type() } {
        Ok(EtherType::Ipv4) => {}
        _ => return Ok(xdp_action::XDP_PASS),
    };

    let iphdr: *const Ipv4Hdr = ptr_at(&ctx, EthHdr::LEN)?;
    let src_addr = u32::from_be_bytes(unsafe { (*iphdr).src_addr });
    let proto = match unsafe { (*iphdr).proto() } {
        Ok(p) => p,
        Err(_) => return Ok(xdp_action::XDP_PASS),
    };

    let dst_port = match proto {
        IpProto::Udp => {
            let udphdr: *const UdpHdr = ptr_at(&ctx, EthHdr::LEN + Ipv4Hdr::LEN)?;
            u16::from_be_bytes(unsafe { (*udphdr).dst })
        }
        _ => return Ok(xdp_action::XDP_PASS),
    };

    if dst_port != PORT {
        return Ok(xdp_action::XDP_PASS);
    }

    let now = unsafe { bpf_ktime_get_ns() };

    match BUCKETS.get_ptr_mut(&src_addr) {
        None => {
            let fresh = Bucket {
                tokens: LIMIT - 1,
                last_ns: now,
            };
            BUCKETS.insert(&src_addr, fresh, 0).map_err(|_| ())?;
            return Ok(xdp_action::XDP_PASS);
        }
        Some(b) => {
            // getting the bucket data by de-referencing
            let bucket = unsafe { &mut *b };

            let elapsed = min(now - bucket.last_ns, 1_000_000_000);
            // refilling the tokens
            let refill = elapsed * LIMIT / 1_000_000_000;
            if refill > 0 {
                bucket.tokens = min(bucket.tokens + refill, LIMIT);
                bucket.last_ns = now
            }
            if bucket.tokens > 0 {
                bucket.tokens -= 1;
                return Ok(xdp_action::XDP_PASS);
            } else {
                let event = DropEvent {
                    src_addr,
                    dst_port,
                    _pad: 0,
                };

                let _ = EVENTS.output(event, 0);
                return Ok(xdp_action::XDP_PASS);
            }
        }
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
