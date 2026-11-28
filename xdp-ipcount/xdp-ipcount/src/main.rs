use anyhow::Context as _;
use aya::{
    maps::HashMap,
    programs::{Xdp, XdpMode},
};
use clap::Parser;
#[rustfmt::skip]
use log::{debug, warn};
use tokio::signal;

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
        "/xdp-ipcount"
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
    let program: &mut Xdp = ebpf.program_mut("xdp_ipcount").unwrap().try_into()?;
    program.load()?;
    program.attach(&iface, XdpMode::default())
        .context("failed to attach the XDP program with default mode - try changing XdpMode::default() to XdpMode::Skb")?;

    let ip_counter: HashMap<_, u32, u64> = HashMap::try_from(ebpf.map_mut("IP_COUNT").unwrap())?;
    let mut ticker = tokio::time::interval(tokio::time::Duration::from_secs(1));

    let ctrl_c = signal::ctrl_c();
    println!("Waiting for Ctrl-C...");
    tokio::pin!(ctrl_c);

    let mut last_rows: Vec<(u32, u64)> = Vec::new();
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let mut rows: Vec<(u32, u64)> = ip_counter.iter().filter_map(Result::ok).collect();
                rows.sort_by(|a,b| b.1.cmp(&a.1));
                rows.truncate(10);

                if rows == last_rows {
                    continue; // nothing new, keep the board as it is
                }

                print!("\x1B[2J\x1B[H");
                println!("--- top senders on {iface} (Ctrl-C to quit) ---");
                for (ip, count) in rows.iter() {
                    println!("{:<16} {}", std::net::Ipv4Addr::from(*ip), count);
                }
                last_rows = rows;
            }
            _ = &mut ctrl_c => {
                break;
            }
        }
    }
    println!("Exiting...");

    Ok(())
}
