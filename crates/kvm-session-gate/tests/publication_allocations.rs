//! Counting allocator exists only in this standalone test binary. Production
//! runtime code is unchanged. Counting is thread-local to exclude test-harness
//! allocations on other threads.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static COUNT: Cell<usize> = const { Cell::new(0) };
}

fn record() {
    let _ = COUNTING.try_with(|enabled| {
        if enabled.get() {
            let _ = COUNT.try_with(|count| count.set(count.get() + 1));
        }
    });
}

struct CountingAllocator;

// SAFETY: every operation delegates unchanged pointers/layouts to System;
// instrumentation uses const-initialized TLS Cells and never allocates.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record();
        // SAFETY: forwarded under the caller's GlobalAlloc contract.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record();
        // SAFETY: forwarded under the caller's GlobalAlloc contract.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record();
        // SAFETY: forwarded under the caller's GlobalAlloc contract.
        unsafe { System.realloc(pointer, layout, size) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: forwarded under the caller's GlobalAlloc contract.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

use kvm_session_gate::{Gate, Reservation};
use std::sync::{mpsc, Barrier};
use std::time::Duration;

// Test-only allocator helper adapted from scripts/probes/std-publication-allocations.rs
// and the foundation counting allocator under the repository MIT OR Apache-2.0 license.
fn measured<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    COUNT.with(|count| count.set(0));
    COUNTING.with(|enabled| enabled.set(true));
    let result = operation();
    COUNTING.with(|enabled| enabled.set(false));
    (result, COUNT.with(Cell::get))
}

fn positive_control() {
    let (allocation, count) = measured(|| Vec::<u64>::with_capacity(black_box(64)));
    black_box(&allocation);
    assert!(count > 0);
}

struct Frame {
    guard: Reservation,
    sequence: u64,
}

#[test]
fn warmed_publication_retains_and_drops_real_reservations_without_allocation() {
    const WARMUP: u64 = 128;
    const SAMPLES: u64 = 10_000;
    positive_control();
    let gate = Gate::new().unwrap();
    let epoch = gate.open().unwrap();
    let (sender, receiver) = mpsc::sync_channel::<Frame>(8);
    let ready = Barrier::new(2);
    let completed = Barrier::new(2);
    let (sender_allocations, receiver_allocations) = std::thread::scope(|scope| {
        let receive_ready = &ready;
        let receive_completed = &completed;
        let consumer = scope.spawn(move || {
            positive_control();
            let mut allocations = 0;
            let mut valid = true;
            for sequence in 0..WARMUP + SAMPLES {
                receive_ready.wait();
                let (accepted, count) = measured(|| {
                    let Ok(frame) = receiver.recv_timeout(Duration::from_secs(1)) else {
                        return false;
                    };
                    let accepted = frame.sequence == sequence && frame.guard.is_current();
                    // A real worker must retain this guard through its effect
                    // and result. This probe measures no native effect.
                    drop(frame);
                    accepted
                });
                valid &= accepted;
                if sequence >= WARMUP {
                    allocations += count;
                }
                receive_completed.wait();
            }
            assert!(valid);
            allocations
        });
        let mut allocations = 0;
        let mut valid = true;
        for sequence in 0..WARMUP + SAMPLES {
            ready.wait();
            let (published, count) = measured(|| {
                let Ok(guard) = gate.reserve(epoch) else {
                    return false;
                };
                sender
                    .try_send(Frame {
                        guard,
                        sequence: black_box(sequence),
                    })
                    .is_ok()
            });
            valid &= published;
            if sequence >= WARMUP {
                allocations += count;
            }
            completed.wait();
        }
        let received_allocations = consumer.join().unwrap();
        assert!(valid);
        (allocations, received_allocations)
    });
    assert_eq!(sender_allocations, 0);
    assert_eq!(receiver_allocations, 0);
    assert_eq!(gate.snapshot().in_flight, 0);
    gate.close(epoch).unwrap();
    assert!(gate.is_drained(epoch));
}
