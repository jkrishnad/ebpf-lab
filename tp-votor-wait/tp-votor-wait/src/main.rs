use aya::{maps::HashMap, programs::TracePoint};
#[rustfmt::skip]
use log::{debug, warn};
use tokio::signal;
use tp_votor_wait_common::{ThreadName, WaitState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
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
        "/tp-votor-wait"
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
    let program: &mut TracePoint = ebpf.program_mut("sched_wakeup").unwrap().try_into()?;
    program.load()?;
    program.attach("sched", "sched_wakeup")?;

    let p: &mut TracePoint = ebpf.program_mut("sched_switch").unwrap().try_into()?;
    p.load()?;
    p.attach("sched", "sched_switch")?;

    let prefix = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "solVotor".to_string());

    // we remove entries after each print
    let mut stats: HashMap<_, ThreadName, WaitState> =
        HashMap::try_from(ebpf.map_mut("STATS").unwrap())?;

    // tick() changes the ticker
    let mut ticker = tokio::time::interval(tokio::time::Duration::from_secs(1));

    let ctrl_c = signal::ctrl_c();
    println!("Watching threads starting with '{prefix}'. Ctrl-C to quit.");
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                // everything the kernel collected since the last tick
                let rows: Vec<(ThreadName, WaitState)> =
                    stats.iter().filter_map(Result::ok).collect();

                println!("--- last 1s ---");
                for (key, s) in &rows {
                    // 16 raw name bytes to text, cut at the first 0 byte
                    let end = key.name.iter().position(|&b| b == 0).unwrap_or(16);
                    let name = String::from_utf8_lossy(&key.name[..end]);
                    if !name.starts_with(&prefix) || (s.runs == 0 && s.total_run_ns == 0) {
                        continue;
                    }
                    // runs can be 0 when we only saw it leave the CPU this second
                    let avg_wait_us = if s.runs > 0 { s.total_wait_ns / s.runs / 1_000 } else { 0 };
                    println!(
                        "{:<16} cpu {:>7} µs   runs {:>6}   avg wait {:>6} µs   max wait {:>7} µs",
                        name,
                        s.total_run_ns / 1_000,
                        s.runs,
                        avg_wait_us,
                        s.max_wait_ns / 1_000
                    );
                }

                // start fresh so the next print covers only the next second
                for (key, _) in rows {
                    let _ = stats.remove(&key);
                }
            }
            _ = &mut ctrl_c => {
                break;
            }
        }
    }
    println!("Exiting...");

    Ok(())
}
