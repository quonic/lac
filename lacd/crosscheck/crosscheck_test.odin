// SPDX-License-Identifier: AGPL-3.0-or-later
package crosscheck

import "core:testing"

@(test)
agreeing_lists_have_no_findings :: proc(t: ^testing.T) {
	tasks := []Task{{1, 10}, {40, 500}, {41, 600}}
	listed := []u32{1, 40, 41}

	testing.expect_value(t, len(unlisted_tasks(tasks, tasks, listed, context.temp_allocator)), 0)
	testing.expect_value(t, len(unknown_pids(tasks, tasks, listed, context.temp_allocator)), 0)
}

@(test)
a_process_missing_from_proc_is_found :: proc(t: ^testing.T) {
	tasks := []Task{{1, 10}, {40, 500}, {41, 600}}
	listed := []u32{1, 41}

	found := unlisted_tasks(tasks, tasks, listed, context.temp_allocator)
	testing.expect_value(t, len(found), 1)
	if len(found) == 1 {
		testing.expect_value(t, found[0], Task{40, 500})
	}
}

@(test)
a_process_that_came_or_went_meanwhile_is_not_a_finding :: proc(t: ^testing.T) {
	// 40 ended and 42 started while /proc was being read; either may or may
	// not be in /proc's list.
	before := []Task{{1, 10}, {40, 500}}
	after := []Task{{1, 10}, {42, 700}}

	testing.expect_value(t, len(unlisted_tasks(before, after, []u32{1}, context.temp_allocator)), 0)
	testing.expect_value(t, len(unknown_pids(before, after, []u32{1, 40, 42}, context.temp_allocator)), 0)
}

@(test)
a_reused_process_id_is_a_different_process :: proc(t: ^testing.T) {
	// 40 ended and its id went to a new process, which /proc had not listed
	// yet.
	before := []Task{{40, 500}}
	after := []Task{{40, 900}}

	testing.expect_value(t, len(unlisted_tasks(before, after, nil, context.temp_allocator)), 0)
}

@(test)
a_proc_entry_the_kernel_does_not_list_is_found :: proc(t: ^testing.T) {
	tasks := []Task{{1, 10}}

	found := unknown_pids(tasks, tasks, []u32{1, 77}, context.temp_allocator)
	testing.expect_value(t, len(found), 1)
	if len(found) == 1 {
		testing.expect_value(t, found[0], 77)
	}
}

@(test)
agreeing_module_lists_have_no_findings :: proc(t: ^testing.T) {
	names := []string{"dummy", "ifb"}

	found := module_mismatches(names, names, names, []string{"ifb"}, context.temp_allocator)
	testing.expect_value(t, len(found), 0)
}

@(test)
module_lists_that_disagree_are_found :: proc(t: ^testing.T) {
	proc_modules := []string{"dummy", "only_in_proc"}
	sysfs := []string{"dummy", "only_in_sysfs"}
	kernel := []string{"dummy", "only_in_proc", "only_in_sysfs"}
	loaded := []string{"dummy", "only_in_sysfs", "seen_loading"}

	found := module_mismatches(proc_modules, sysfs, kernel, loaded, context.temp_allocator)
	want := []Module_Mismatch {
		{"only_in_proc", .Not_In_Sysfs},
		{"only_in_sysfs", .Not_In_Proc_Modules},
		{"seen_loading", .Loaded_But_Unlisted},
	}
	testing.expect_value(t, len(found), len(want))
	for mismatch, i in want {
		if i < len(found) {
			testing.expect_value(t, found[i], mismatch)
		}
	}
}

@(test)
a_module_the_kernel_lists_but_proc_and_sysfs_do_not_is_found :: proc(t: ^testing.T) {
	// Taken off both readable lists, as a module hiding itself in only
	// those places would be. It is in the kernel's list, and the kernel side
	// saw it or found it at startup.
	readable := []string{"dummy"}
	kernel := []string{"dummy", "hidden"}

	found := module_mismatches(readable, readable, kernel, []string{"hidden"}, context.temp_allocator)
	testing.expect_value(t, len(found), 2)
	if len(found) == 2 {
		testing.expect_value(t, found[0], Module_Mismatch{"hidden", .Not_In_Proc_Modules})
		testing.expect_value(t, found[1], Module_Mismatch{"hidden", .Not_In_Sysfs})
	}
}

@(test)
a_module_the_kernel_does_not_list_is_found :: proc(t: ^testing.T) {
	readable := []string{"dummy", "listed_only_here"}
	kernel := []string{"dummy"}

	found := module_mismatches(readable, readable, kernel, nil, context.temp_allocator)
	testing.expect_value(t, len(found), 1)
	if len(found) == 1 {
		testing.expect_value(t, found[0], Module_Mismatch{"listed_only_here", .Not_In_Kernel_List})
	}
}

@(test)
a_module_found_at_startup_that_no_list_has_is_found :: proc(t: ^testing.T) {
	names := []string{"dummy"}

	found := module_mismatches(names, names, names, []string{"dummy", "gone_quietly"}, context.temp_allocator)
	testing.expect_value(t, len(found), 1)
	if len(found) == 1 {
		testing.expect_value(t, found[0], Module_Mismatch{"gone_quietly", .Loaded_But_Unlisted})
	}
}

@(test)
only_findings_made_twice_persist :: proc(t: ^testing.T) {
	previous := []Module_Mismatch{{"a", .Not_In_Sysfs}, {"b", .Not_In_Sysfs}}
	current := []Module_Mismatch{{"b", .Not_In_Sysfs}, {"b", .Not_In_Proc_Modules}, {"c", .Not_In_Sysfs}}

	found := persisting(previous, current, context.temp_allocator)
	testing.expect_value(t, len(found), 1)
	if len(found) == 1 {
		testing.expect_value(t, found[0], Module_Mismatch{"b", .Not_In_Sysfs})
	}
}
