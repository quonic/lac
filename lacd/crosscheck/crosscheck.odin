// SPDX-License-Identifier: AGPL-3.0-or-later

// Comparisons between two accounts of the same thing: what the kernel side
// of lac lists, and what the files any user can read list. They should
// agree. Where they keep disagreeing, one of them is not telling the truth,
// and lacd reports it.
//
// Nothing here reads anything; lacd gathers the lists and passes them in.
package crosscheck

// A process. Process ids are reused, so the start time is part of who it is.
Task :: struct {
	tgid:     u32,
	start_ns: u64,
}

// Processes that /proc did not list although the kernel listed them, as the
// same process, both before and after /proc was read. A process that started
// or ended while the lists were taken is in at most one of the two.
unlisted_tasks :: proc(before, after: []Task, listed: []u32, allocator := context.allocator) -> []Task {
	in_proc := make(map[u32]struct{}, context.temp_allocator)
	for pid in listed {
		in_proc[pid] = {}
	}
	earlier := make(map[Task]struct{}, context.temp_allocator)
	for task in before {
		earlier[task] = {}
	}

	result := make([dynamic]Task, allocator)
	for task in after {
		if task in earlier && task.tgid not_in in_proc {
			append(&result, task)
		}
	}
	return result[:]
}

// Entries of /proc that the kernel listed neither before nor after /proc was
// read.
unknown_pids :: proc(before, after: []Task, listed: []u32, allocator := context.allocator) -> []u32 {
	known := make(map[u32]struct{}, context.temp_allocator)
	for task in before {
		known[task.tgid] = {}
	}
	for task in after {
		known[task.tgid] = {}
	}

	result := make([dynamic]u32, allocator)
	for pid in listed {
		if pid not_in known {
			append(&result, pid)
		}
	}
	return result[:]
}

Module_Problem :: enum {
	// Listed elsewhere but not in /proc/modules.
	Not_In_Proc_Modules,
	// Listed elsewhere but not under /sys/module.
	Not_In_Sysfs,
	// Listed elsewhere but not among the kernel's symbols.
	Not_In_Kernel_List,
	// lac saw it loaded and has not seen it removed, or it was loaded when
	// lacd started, yet no list has it.
	Loaded_But_Unlisted,
}

Module_Mismatch :: struct {
	name:    string,
	problem: Module_Problem,
}

// Compares the accounts of which modules are loaded: /proc/modules, the
// modules under /sys/module, and the modules the kernel's symbol table names,
// which the kernel side of lac lists. `loaded` holds the modules lac itself
// saw being loaded and not removed since, and those loaded when lacd started.
module_mismatches :: proc(
	proc_modules, sysfs, kernel, loaded: []string,
	allocator := context.allocator,
) -> []Module_Mismatch {
	set :: proc(names: []string) -> map[string]struct{} {
		result := make(map[string]struct{}, context.temp_allocator)
		for name in names {
			result[name] = {}
		}
		return result
	}
	in_proc, in_sysfs, in_kernel := set(proc_modules), set(sysfs), set(kernel)

	// Each name once, in the order the lists give them.
	listed := make([dynamic]string, context.temp_allocator)
	seen := make(map[string]struct{}, context.temp_allocator)
	for list in ([][]string{proc_modules, sysfs, kernel}) {
		for name in list {
			if name not_in seen {
				seen[name] = {}
				append(&listed, name)
			}
		}
	}

	result := make([dynamic]Module_Mismatch, allocator)
	for name in listed {
		if name not_in in_proc {
			append(&result, Module_Mismatch{name, .Not_In_Proc_Modules})
		}
		if name not_in in_sysfs {
			append(&result, Module_Mismatch{name, .Not_In_Sysfs})
		}
		if name not_in in_kernel {
			append(&result, Module_Mismatch{name, .Not_In_Kernel_List})
		}
	}
	for name in loaded {
		if name not_in seen {
			append(&result, Module_Mismatch{name, .Loaded_But_Unlisted})
		}
	}
	return result[:]
}

// The findings that were also made the time before. The lists are not taken
// at one instant, so a single disagreement can be a process or module that
// was coming or going; one that is still there the next time is not.
persisting :: proc(previous, current: []$T, allocator := context.allocator) -> []T {
	result := make([dynamic]T, allocator)
	for finding in current {
		for earlier in previous {
			if finding == earlier {
				append(&result, finding)
				break
			}
		}
	}
	return result[:]
}

// Whether `current` holds a finding that `previous` did not: one that does
// not count yet, and that the next comparison will confirm or not.
any_new :: proc(previous, current: []$T) -> bool {
	outer: for finding in current {
		for earlier in previous {
			if finding == earlier {
				continue outer
			}
		}
		return true
	}
	return false
}

// How long after a new finding the lists are compared again, in
// nanoseconds. Long enough for a process or module that was coming or going
// to have finished doing so.
RECHECK_DELAY :: 1_000_000_000

// When to compare the lists again ahead of the next heartbeat, which
// compares them anyway, or 0 for not before then. Times are in nanoseconds
// on one clock. A finding counts once it has been made twice in a row; a new
// one is checked again after RECHECK_DELAY rather than a whole heartbeat
// later, so a lasting disagreement is reported within one heartbeat interval
// and the delay of starting.
recheck_due :: proc(now, heartbeat_due: i64, found_new: bool) -> i64 {
	if !found_new || now + RECHECK_DELAY >= heartbeat_due {
		return 0
	}
	return now + RECHECK_DELAY
}
