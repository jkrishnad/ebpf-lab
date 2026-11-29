use anyhow::Context as _;
use aya::{
    maps::RingBuf,
    programs::{Xdp, XdpMode},
};
use clap::Parser;
#[rustfmt::skip]
use log::{debug, warn};
use std::{mem::size_of, net::Ipv4Addr};

use tokio::{io::unix::AsyncFd, signal};
use tpu_guard_common::{DropEvent, LIMIT, PORT};

#[derive(Debug, Parser)]
struct Opt {
    #[clap(short, long, default_value = "eth0")]
    iface: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let opt = Opt::parse();

    env_logger::init();

    // Bump the memlock rlimit. This is needed for older kernels that don't use the
    // new memcg based accounting, see https://lwn.net/Articles/837122/
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    // This will include your eBPF object file as raw bytes at compile-time and load it at
    // runtime. This approach is recommended for most real-world use cases. If you would
    // like to specify the eBPF program at runtime rather than at compile-time, you can
    // reach for `Bpf::load_file` instead.
    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/tpu-guard"
    )))?;
    match aya_log::EbpfLogger::init(&mut ebpf) {
        Err(e) => {
            // This can happen if you remove all log statements from your eBPF program.
            warn!("failed to initialize eBPF logger: {e}");
        }
        Ok(logger) => {
            // SAFETY: The logger owns its file descriptor, which stays open and unchanged
            // while the AsyncFd owns it. We only flush the logger, never replace it.
            let mut logger = unsafe {
                tokio::io::unix::AsyncFd::register_with_interest(
                    logger,
                    tokio::io::Interest::READABLE,
                )
            }?;
            tokio::task::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }
    let Opt { iface } = opt;
    let program: &mut Xdp = ebpf.program_mut("tpu_guard").unwrap().try_into()?;
    program.load()?;
    program.attach(&iface, XdpMode::default())
        .context("failed to attach the XDP program with default mode - try changing XdpMode::default() to XdpMode::Skb")?;

    let ring = RingBuf::try_from(ebpf.take_map("EVENTS").unwrap())?;
    let mut ring = unsafe { AsyncFd::register(ring)? };

    println!("The port we are targetting: {}", PORT);
    println!("Limit for each IP: {}", LIMIT);

    let ctrl_c = signal::ctrl_c();
    println!("Waiting for Ctrl-C...");
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            guard = ring.readable_mut() =>{
                let mut guard = guard?;
                let rb = guard.get_inner_mut();
                // one wake-up can carry many events, so drain them all
                while let Some(item) = rb.next() {
                    let bytes: &[u8] = &item;

                    // never read past what the kernel wrote
                    if bytes.len() < size_of::<DropEvent>() {
                        continue;
                    }

                    // treat these 8 bytes as a DropEvent and copy them out
                    let event =
                        unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const DropEvent) };

                    println!(
                        "DROPPED  {:<16} port {}",
                        Ipv4Addr::from(event.src_addr),
                        event.dst_port
                    );
                }
                // wake me only when new events arrive
                guard.clear_ready();
            },
            _ = &mut ctrl_c=>{
                break
            }
        }
    }
    println!("Exiting...");

    Ok(())
}
