# Notes

Things I learned while building these projects, written the way I understood them.

## eBPF and XDP

- eBPF is not one thing next to XDP. eBPF is the engine inside the kernel, and XDP is one of its program types, like tracepoints and kprobes. Same code style, different place it runs.
- XDP is not a kind of packet. It is a hook point, the first place my code sees an incoming packet. Every kind of traffic passes it (TCP, UDP, ping, ARP, IPv6). Outgoing traffic does not.
- AF_XDP is not a program type. It is a socket that an XDP program feeds, so user space gets packets without the kernel network stack.

## Reading packets

- A packet is layers inside layers. Ethernet first, then IP, then TCP or UDP. Each layer tells me what comes next (ethertype says IPv4, the IP protocol field says TCP or UDP).
- I only read as deep as my question needs. Count per IP, stop at the IP header. Count per port, go one more layer to UDP.
- Network headers are big endian, so `from_be_bytes`. With `le` a port or IP comes out backwards.
- Shred fields (slot, index) are little endian, the opposite, because Solana serializes that way.
- Every header read goes through a bounds check first, or the verifier refuses to load the program.

## Verdicts

- `XDP_PASS` means not my business, let the kernel handle it.
- `XDP_DROP` means I decided to kill this packet on purpose.
- `XDP_ABORTED` means my program failed. It also drops the packet, so it is never a normal answer.
- A program that only watches traffic passes everything it does not care about. My first versions dropped ARP and ping by mistake.

## Maps

- A map lives in the kernel. I declare it on the kernel side and open it by name on the user side. Both sides can read and write it.
- `with_max_entries(N, 0)` means N slots in total. The second number is flags, not a slot index.
- One map with numbered slots (total, tcp, udp) is cleaner than three separate maps.
- Per-CPU maps give each CPU its own copy, so counts are never lost when CPUs update at the same time. User space adds the copies up.
- A hash map is a dictionary. The kernel jumps straight to the key, no loop. Only user space loops, to print everything.
- When a plain hash map is full, new keys fail. An LRU map throws out the oldest entry instead. With size 1 I watched IPs kick each other out live.
- `*ptr` on a map value gives me a copy. To change the value inside the map I need `&mut *ptr`.

## Token bucket (tpu-guard)

- Every IP gets a bucket of tokens. Each packet spends one. No tokens left, the packet is dropped.
- Tokens refill with time, so a slow sender never runs out and only a flooder gets cut off.
- A new IP starts with `LIMIT - 1` because its first packet already uses the first token.
- The kernel does the dropping itself. The ring buffer only reports the drop to user space.

## Structs shared by both sides

- Anything that crosses between kernel and user space goes in the common crate with `#[repr(C)]`, so both sides see the same bytes.
- `Pod` is my promise that the struct is plain bytes, no pointers, so it is safe to copy blindly. Like a box with plain items and no house keys inside.

## Tracepoints (tp-votor-wait)

- A tracepoint record has no layers. It is one flat struct and every field is always there at a fixed offset.
- The layout is in `/sys/kernel/tracing/events/<category>/<name>/format`. That file is my header diagram. Offsets can change between kernels, so I read it first.
- The thread ID is given by the kernel when the thread is created. My program never makes IDs, it only reads them.
- To measure a time, I pick the two events around it. Became ready (`sched_wakeup`) to got the CPU (`sched_switch`) is the wait in the queue.
- Waiting is not working. Wait is time stuck in the queue, work is time on the CPU. A short job with a long wait is still a slow vote.

## User side

- The kernel program stays attached only while my user program runs. Ctrl-C ends it cleanly.
- The user side is mostly three patterns. Read a map every second with a ticker. Drain a ring buffer when it has data. Write config into a map before attaching.
- The ticker is just how often I look. Without it I read once and exit, or spin at 100% CPU.
- No `;` on the last line of a block means that line is the value. One extra `;` turned my ring buffer into `()`.

## Validators

- Under Alpenglow the votes run on the `solVotor*` threads. Waiting for a CPU there eats into a finality of about 150 ms.
- Agave attaches its own small XDP program only in zero-copy mode, so a second XDP program cannot sit next to it. TC is the way around that.

## Tooling

- Open the project in Zed through the VM (Open Remote), or rust-analyzer shows errors and no suggestions.
- `make fmt` formats everything. It uses nightly because of `rustfmt.toml`.
