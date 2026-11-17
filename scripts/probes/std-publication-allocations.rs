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

// Instrumentation adapted from this repository's foundation allocation test,
// blob ae228396e62f4b2f575f6aec7a95be0496e09534, MIT OR Apache-2.0.
// This standalone experiment is not a production channel or timing benchmark.
use std::sync::{mpsc, Barrier};
use std::time::Duration;

fn measured<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    COUNT.with(|count| count.set(0));
    COUNTING.with(|enabled| enabled.set(true));
    let outcome = operation();
    COUNTING.with(|enabled| enabled.set(false));
    (outcome, COUNT.with(Cell::get))
}

fn positive_control() {
    let (allocation, count) = measured(|| Vec::<u64>::with_capacity(black_box(64)));
    black_box(&allocation);
    assert!(count > 0, "thread-local allocator must detect allocations");
}

#[test]
fn observe_channel_construction_success_full_and_disconnected_paths() {
    positive_control();
    let ((sender, receiver), construction) = measured(|| mpsc::sync_channel::<u64>(8));
    let (sent, success) = measured(|| sender.try_send(42));
    assert_eq!(sent, Ok(()));
    assert_eq!(receiver.recv_timeout(Duration::from_secs(1)), Ok(42));
    for value in 0..8 {
        sender.try_send(value).unwrap();
    }
    let (full, full_count) = measured(|| sender.try_send(9));
    assert_eq!(full, Err(mpsc::TrySendError::Full(9)));
    drop(receiver);
    let (disconnected, disconnected_count) = measured(|| sender.try_send(10));
    assert_eq!(disconnected, Err(mpsc::TrySendError::Disconnected(10)));
    println!("capacity=8 allocation_calls: construction={construction} first_successful_try_send={success} full_try_send={full_count} disconnected_try_send={disconnected_count}");
}

#[test]
fn observe_two_thread_publication_with_scaffolding_outside_counting() {
    const WARMUP: u64 = 128;
    const SAMPLES: u64 = 10_000;
    positive_control();
    let (sender, receiver) = mpsc::sync_channel::<u64>(8);
    let ready = Barrier::new(2);
    let completed = Barrier::new(2);
    std::thread::scope(|scope| {
        let receiver_ready = &ready;
        let receiver_completed = &completed;
        let consumer = scope.spawn(move || {
            positive_control();
            let mut warmup_allocations = 0;
            let mut sample_allocations = 0;
            let mut valid = true;
            for expected in 0..WARMUP + SAMPLES {
                receiver_ready.wait();
                let (received, count) = measured(|| receiver.recv_timeout(Duration::from_secs(1)));
                valid &= received == Ok(expected);
                if expected < WARMUP {
                    warmup_allocations += count;
                } else {
                    sample_allocations += count;
                }
                receiver_completed.wait();
            }
            (valid, warmup_allocations, sample_allocations)
        });
        let mut warmup_allocations = 0;
        let mut sample_allocations = 0;
        let mut valid = true;
        for value in 0..WARMUP + SAMPLES {
            ready.wait();
            let (sent, count) = measured(|| sender.try_send(black_box(value)));
            valid &= sent.is_ok();
            if value < WARMUP {
                warmup_allocations += count;
            } else {
                sample_allocations += count;
            }
            completed.wait();
        }
        let (received_valid, receiver_warmup, receiver_samples) = consumer.join().unwrap();
        assert!(
            valid && received_valid,
            "channel must preserve every ordered value"
        );
        println!("capacity=8 warmup_operations={WARMUP} measured_operations={SAMPLES} sender_allocation_calls: warmup={warmup_allocations} measured={sample_allocations}; receiver_allocation_calls: warmup={receiver_warmup} measured={receiver_samples}");
    });
}
