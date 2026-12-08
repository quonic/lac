// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// Work that can take long runs on threads of its own, so that the event loop
// never waits for it: reading files to hash them, and asking the TPM. Each
// worker takes jobs from a queue, one at a time, and puts what came of them
// on another; an eventfd that the event loop watches says that results are
// there. The worker sees only what a job carries. Everything in the Daemon
// stays with the main thread.

import "core:container/queue"
import "core:sync"
import "core:sys/linux"
import "core:thread"

Worker :: struct($Job, $Result: typeid) {
	lock:    sync.Mutex,
	wake:    sync.Cond,
	jobs:    queue.Queue(Job),
	results: [dynamic]Result,
	// Readable while results wait to be taken.
	ready:   linux.Fd,
	// Does one job. `state` is the worker's own, for as long as it runs.
	run:     proc(state: rawptr, job: ^Job) -> Result,
	state:   rawptr,
}

// Starts a worker thread named `name`. Its eventfd is watched under `tag`.
worker_start :: proc(d: ^Daemon, w: ^Worker($Job, $Result), name: string, tag: u64) {
	errno: linux.Errno
	w.ready, errno = linux.eventfd(0, {.CLOEXEC, .NONBLOCK})
	if errno != .NONE {
		die_linux("create eventfd", errno)
	}
	queue.init(&w.jobs)
	if errno = watch(d, w.ready, tag); errno != .NONE {
		die_linux("watch eventfd", errno)
	}
	if thread.create_and_start_with_poly_data(w, worker_loop, name = name) == nil {
		die("start a worker thread")
	}
}

@(private = "file")
worker_loop :: proc(w: ^Worker($Job, $Result)) {
	for {
		sync.mutex_lock(&w.lock)
		for queue.len(w.jobs) == 0 {
			sync.cond_wait(&w.wake, &w.lock)
		}
		job := queue.pop_front(&w.jobs)
		sync.mutex_unlock(&w.lock)

		result := w.run(w.state, &job)
		free_all(context.temp_allocator)

		sync.mutex_lock(&w.lock)
		append(&w.results, result)
		sync.mutex_unlock(&w.lock)
		one: u64 = 1
		linux.write(w.ready, ([^]u8)(&one)[:size_of(one)])
	}
}

// Queues a job. What it refers to belongs to the worker from now on.
worker_submit :: proc(w: ^Worker($Job, $Result), job: Job) {
	sync.mutex_lock(&w.lock)
	queue.push_back(&w.jobs, job)
	sync.mutex_unlock(&w.lock)
	sync.cond_signal(&w.wake)
}

// The results that are there, oldest first. They last until the temporary
// allocator is next emptied; what they refer to is the caller's.
worker_take :: proc(w: ^Worker($Job, $Result)) -> []Result {
	count: u64
	linux.read(w.ready, ([^]u8)(&count)[:size_of(count)])
	sync.mutex_lock(&w.lock)
	taken := make([]Result, len(w.results), context.temp_allocator)
	copy(taken, w.results[:])
	clear(&w.results)
	sync.mutex_unlock(&w.lock)
	return taken
}
