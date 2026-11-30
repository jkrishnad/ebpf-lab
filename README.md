# ebpf-lab

Small eBPF programs written in Rust with [Aya](https://aya-rs.dev). One idea per project, each one adds something new.

What I learned along the way is in [NOTES.md](NOTES.md).

## Projects

- **[xdp-count](xdp-count)**. Counts incoming packets as total, TCP and UDP. Uses `PerCpuArray`.
- **[xdp-ipcount](xdp-ipcount)**. Live top 10 of the IPs sending to this machine. Uses `LruHashMap`.
- **[tpu-guard](tpu-guard)**. Rate limits each IP on one UDP port with a token bucket, drops the excess in XDP and reports every drop. Uses `LruHashMap`, `RingBuf` and `XDP_DROP`.
- **[tp-votor-wait](tp-votor-wait)**. Shows how long each Alpenglow vote thread (`solVotor*`) waits for a CPU and how much CPU it uses. Uses two tracepoints (`sched_wakeup`, `sched_switch`) and `LruHashMap`.

## Running

Everything runs inside a Linux VM ([Lima](https://lima-vm.io), VM name `ebpf-dev`). Inside a project folder:

```shell
make run              # build and run (XDP projects attach to lo)
make run IFACE=eth0   # XDP projects: attach to another interface
```

`make` works both from the Mac (it goes into the VM) and from a shell inside the VM.

## eBPF program types

eBPF is a small virtual machine inside the Linux kernel. A program type decides **where** your code runs.

- **XDP**. Runs on every packet as soon as the network card hands it over, before the kernel's network stack. Can pass, drop, bounce back or redirect the packet. Incoming traffic only.
- **TC (traffic control)**. Runs a bit later in the network stack and sees both incoming and outgoing packets. Several programs can sit on one interface.
- **Tracepoints**. Fixed hooks the kernel developers placed on important events, like a thread being scheduled or a disk request finishing. Stable across kernel versions.
- **Kprobes and fentry**. Hook almost any function inside the kernel. Powerful, but tied to the kernel version.
- **Uprobes**. Hook a function inside a normal program, for example a function inside a validator binary.
- **Cgroup and socket programs**. Rules per container or per socket, and fast socket to socket redirects.

## eBPF maps

Maps are memory that lives in the kernel. The eBPF program and user space both read and write them. The kernel side declares a map, user space opens it by name.

- **Array**. Fixed numbered slots, all created at load time. Good for a few known counters or config values.
- **PerCpuArray**. An array where every CPU has its own copy of each slot, so CPUs never fight over the same counter. User space adds the copies together.
- **HashMap**. Any key you choose, entries added and removed while running, up to a max size. Good when keys are not known ahead of time.
- **LruHashMap**. A hash map that throws out the least recently used entry when full, so a flood of new keys cannot fill it.
- **PerCpuHashMap**. A hash map with one copy per CPU.
- **LpmTrie**. Longest prefix match on IP ranges, like `10.0.0.0/8`. Good for firewall rules by subnet.
- **RingBuf**. A queue from kernel to user space. The kernel pushes one record per event and user space drains it. Good for events instead of totals.
- **PerfEventArray**. The older per-CPU version of a ring buffer.
- **XskMap, DevMap, CpuMap**. Redirect targets for XDP: an AF_XDP socket, another interface, or another CPU.
- **ProgramArray**. Jump from one eBPF program into another (tail calls).
