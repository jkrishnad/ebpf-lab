#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::generated::bpf_ktime_get_ns,
    macros::{map, tracepoint},
    maps::LruHashMap,
    programs::TracePointContext,
};
use tp_votor_wait_common::{ThreadName, WaitState};

const WAKEUP_PID: usize = 24;
const SWITCH_PREV_COMM: usize = 8;
const SWITCH_PREV_PID: usize = 24;
const SWITCH_PREV_STATE: usize = 32;
const SWITCH_NEXT_COMM: usize = 40;
const SWITCH_NEXT_PID: usize = 56;

// prev_state low 8 bits are the sleep states (S, D, T ...).
// All zero means the thread left the CPU while still ready to run: it was preempted or it yielded.
// Either way it is back in the queue.
const STATE_MASK: i64 = 0xff;

#[map]
static WAKEUP_TS: LruHashMap<u32, u64> = LruHashMap::with_max_entries(10_240, 0); // pid -> became ready at

#[map]
static RUN_START: LruHashMap<u32, u64> = LruHashMap::with_max_entries(10_240, 0); // pid -> got the CPU at

#[map]
static STATS: LruHashMap<ThreadName, WaitState> = LruHashMap::with_max_entries(1_024, 0);

// function when thread became ready
#[tracepoint]
pub fn sched_wakeup(ctx: TracePointContext) -> u32 {
    match try_sched_wakeup(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_sched_wakeup(ctx: TracePointContext) -> Result<u32, u32> {
    let pid: i32 = unsafe { ctx.read_at(WAKEUP_PID) }.map_err(|_| 1u32)?;
    if pid == 0 {
        return Ok(0); // idle task
    }
    let now = unsafe { bpf_ktime_get_ns() };
    WAKEUP_TS.insert(&(pid as u32), &now, 0).map_err(|_| 1u32)?;
    Ok(0)
}

// function when one thread leaves a CPU, another gets it
#[tracepoint]
pub fn sched_switch(ctx: TracePointContext) -> u32 {
    match try_sched_switch(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_sched_switch(ctx: TracePointContext) -> Result<u32, u32> {
    let now = unsafe { bpf_ktime_get_ns() };

    let prev_pid: i32 = unsafe { ctx.read_at(SWITCH_PREV_PID) }.map_err(|_| 1u32)?;
    let prev_pid = prev_pid as u32;
    if prev_pid != 0 {
        // how long did it just run?
        if let Some(start) = unsafe { RUN_START.get(&prev_pid) } {
            let run = now.saturating_sub(*start);
            let _ = RUN_START.remove(&prev_pid);
            let name: [u8; 16] = unsafe { ctx.read_at(SWITCH_PREV_COMM) }.map_err(|_| 1u32)?;
            add_run(&ThreadName { name }, run)?;
        }

        // Then it is ready again right now, so its queue wait starts now.
        let prev_state: i64 = unsafe { ctx.read_at(SWITCH_PREV_STATE) }.map_err(|_| 1u32)?;
        if prev_state & STATE_MASK == 0 {
            WAKEUP_TS.insert(&prev_pid, &now, 0).map_err(|_| 1u32)?;
        }
    }

    // the thread GETTING the CPU
    let next_pid: i32 = unsafe { ctx.read_at(SWITCH_NEXT_PID) }.map_err(|_| 1u32)?;
    let next_pid = next_pid as u32;
    if next_pid == 0 {
        return Ok(0); // idle task, nothing to measure
    }
    // start its CPU-time clock
    RUN_START.insert(&next_pid, &now, 0).map_err(|_| 1u32)?;

    // queue wait from "ready" to now
    if let Some(ready_at) = unsafe { WAKEUP_TS.get(&next_pid) } {
        let wait = now.saturating_sub(*ready_at);
        let _ = WAKEUP_TS.remove(&next_pid);
        let name: [u8; 16] = unsafe { ctx.read_at(SWITCH_NEXT_COMM) }.map_err(|_| 1u32)?;
        add_wait(&ThreadName { name }, wait)?;
    }
    Ok(0)
}

// get-or-insert, same dance as the tpu-guard bucket
#[inline(always)]
fn add_wait(key: &ThreadName, wait: u64) -> Result<(), u32> {
    match STATS.get_ptr_mut(key) {
        Some(p) => {
            let s = unsafe { &mut *p };
            s.runs += 1;
            s.total_wait_ns += wait;
            if wait > s.max_wait_ns {
                s.max_wait_ns = wait;
            }
        }
        None => {
            let fresh = WaitState {
                runs: 1,
                total_wait_ns: wait,
                max_wait_ns: wait,
                total_run_ns: 0,
            };
            STATS.insert(key, &fresh, 0).map_err(|_| 1u32)?;
        }
    }
    Ok(())
}

#[inline(always)]
fn add_run(key: &ThreadName, run: u64) -> Result<(), u32> {
    match STATS.get_ptr_mut(key) {
        Some(p) => {
            let s = unsafe { &mut *p };
            s.total_run_ns += run;
        }
        None => {
            // seen leaving the CPU before we saw it wait: runs stays 0 for now
            let fresh = WaitState {
                runs: 0,
                total_wait_ns: 0,
                max_wait_ns: 0,
                total_run_ns: run,
            };
            STATS.insert(key, &fresh, 0).map_err(|_| 1u32)?;
        }
    }
    Ok(())
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
