#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# End-to-end tests, run as root inside the test VM by tools/vmtest. Prints
# one "ok"/"not ok" line per test and finishes with LAC_VM_RESULT=pass|fail.
#
# usage: guest.sh <build-dir>
set -u

build=${1:?usage: guest.sh <build-dir>}

# This loads BPF programs and pokes at other processes; keep it off the host.
if ! grep -qw virtme_hostname /proc/cmdline; then
	echo "guest.sh: not inside a virtme-ng guest; run tools/vmtest instead" >&2
	exit 2
fi

work=$(mktemp -d)
events=$work/events.jsonl
socket=$work/lacd.sock
failed=0

ok() { echo "ok - $1"; }
not_ok() { echo "not ok - $1"; failed=1; }
check() { # check <description> <command...>
	local description=$1
	shift
	if "$@"; then ok "$description"; else not_ok "$description"; fi
}

count() { grep -c -- "$1" "$events"; }
seen() { grep -q -- "$1" "$events"; }
sha256() { sha256sum "$1" | cut -d' ' -f1; }

# Waits up to four seconds for a line matching $1 in file $2 (default: the
# records lacd printed).
wait_for() {
	for _ in $(seq 40); do
		grep -q -- "$1" "${2:-$events}" 2>/dev/null && return 0
		sleep 0.1
	done
	return 1
}

# An attach-level access by the poke fixture, which is in no session, to
# process $2 of session $1.
poke_event() {
	echo "\"access\":\"attach\",\"mode\":[0-9]*,\"session\":$1,\"target_tgid\":$2,\"actor_session\":0,.*\"actor_comm\":\"poke\"}"
}

# reported <description> <session> <target pid> <poke action> [<pid to poke>]
# Passes if the poke adds an event for the target.
reported() {
	local description=$1 pattern before
	pattern=$(poke_event "$2" "$3")
	before=$(count "$pattern")
	"$build/poke" "$4" "${5:-$3}" || not_ok "fixture: poke $4 ${5:-$3}"
	for _ in $(seq 20); do
		if [ "$(count "$pattern")" -gt "$before" ]; then
			ok "$description"
			return
		fi
		sleep 0.1
	done
	not_ok "$description"
}

# Three copies of one library, so that each way of loading it is a file of
# its own with the same known hash.
for name in libpreload.so libplugin.so libvanishing.so; do
	cp "$build/libinject.so" "$work/$name"
done
inject_hash=$(sha256 "$build/libinject.so")
# A device node like /dev/zero, but somewhere that allows executable mappings.
mknod "$work/device" c 1 5

"$build/lacd" --socket "$socket" --heartbeat 1 >"$events" 2>"$work/lacd.err" &
lacd=$!
check "lacd loads and attaches" wait_for '"type":"ready"'
check "lacd says whether it could list the eBPF programs loaded before it" \
	seen '"type":"existing_bpf_progs","listed":true,"count":[0-9]'
check "lacd prints a platform record" seen '"type":"platform","secure_boot":'
check "the platform record lists modules that carry taint flags" seen '"tainted_modules":\['

LD_PRELOAD=$work/libpreload.so "$build/game" "$socket" \
	"$work/libplugin.so" "$work/libvanishing.so" "$work/device" \
	>"$work/game.out" 2>"$work/game.err" &
game=$!
sleep 300 &
bystander=$!

session= pid= early_tid= forked= execed=
if wait_for '^session=' "$work/game.out"; then
	eval "$(tr ' ' '\n' <"$work/game.out" | grep -E '^(session|pid|early_tid|forked|execed)=[0-9]+$')"
fi
if [ -n "$session" ] && seen "\"type\":\"session\",\"session\":$session,\"tgid\":$pid,"; then
	ok "a game registers over the socket"
else
	not_ok "a game registers over the socket"
	cat "$work/game.err"
fi

# --- lacd watching itself ---

check "lacd is itself the first session" \
	seen "\"type\":\"session\",\"session\":1,\"tgid\":$lacd,.*\"role\":\"lacd\""
reported "access to lacd itself is reported" 1 "$lacd" vmread
check "lacd's own program is reported with its hash" \
	wait_for "\"type\":\"mapping\",\"session\":1,\"tgid\":$lacd,\"path\":\"[^\"]*/lacd\",.*\"sha256\":\"$(sha256 "$build/lacd")\""
check "lacd prints heartbeats" wait_for '"type":"heartbeat","count":3,'
check "a heartbeat says that the hooks and the lists were checked" \
	seen '"type":"heartbeat",.*"hooks_checked":5,"hooks_silent":\[\],"links_checked":1[0-9],"links_lost":\[\],"processes_checked":true,"modules_checked":true,"mismatches":0}'

# --- Access from other processes ---

for action in vmread procmem ptrace; do
	reported "$action against the game is reported" "$session" "$pid" "$action"
done
reported "a thread started before registration is covered" "$session" "$pid" ptrace "$early_tid"
reported "a child process of the game is covered" "$session" "$forked" vmread
reported "a child that ran another program is covered" "$session" "$execed" vmread

check "access from inside the session is marked as such" \
	wait_for "\"session\":$session,\"target_tgid\":$pid,\"actor_session\":$session,.*\"actor_comm\":\"game\"}"

for action in vmread procmem ptrace; do
	"$build/poke" "$action" "$bystander" || not_ok "fixture: poke $action on the bystander"
done
sleep 0.3
if seen "\"target_tgid\":$bystander,"; then
	not_ok "access to an unregistered process is not reported"
else
	ok "access to an unregistered process is not reported"
fi

# --- Who the actor was ---

"$build/poke" vmread "$pid" linger &
lingering=$!
check "an actor's program is named and hashed" \
	wait_for "\"type\":\"actor\",\"tgid\":$lingering,.*\"exe\":\"[^\"]*/poke\",\"sha256\":\"$(sha256 "$build/poke")\""
check "the process that started the actor is named and hashed" \
	seen "\"type\":\"actor\",\"tgid\":$lingering,.*\"ancestors\":\[{\"tgid\":$$,\"exe\":\"[^\"]*/bash\",\"sha256\":\"$(sha256 "$(command -v bash)")\""
wait "$lingering"

# An actor that is gone before lacd can look: hold lacd still meanwhile.
kill -STOP "$lacd"
"$build/poke" vmread "$pid" &
vanished=$!
wait "$vanished"
kill -CONT "$lacd"
check "an actor that already exited is still reported, with its parent" \
	wait_for "\"type\":\"actor\",\"tgid\":$vanished,.*\"exe\":null,\"sha256\":null,\"hash_error\":\"gone\",\"ancestors\":\[{\"tgid\":$$,\"exe\":\"[^\"]*/bash\""

# --- Executable memory in the game ---

mapping() { # mapping <pid> <file name> <rest of the record>
	echo "\"type\":\"mapping\",\"session\":$session,\"tgid\":$1,\"path\":\"[^\"]*$2\",.*$3"
}
check "the game's own program is reported with its hash" \
	wait_for "$(mapping "$pid" /game "\"sha256\":\"$(sha256 "$build/game")\"")"
check "a library preloaded before registration is reported with its hash" \
	wait_for "$(mapping "$pid" /libpreload.so "\"deleted\":false,.*\"sha256\":\"$inject_hash\"")"
check "a library loaded later is reported with its hash" \
	wait_for "$(mapping "$pid" /libplugin.so "\"deleted\":false,.*\"sha256\":\"$inject_hash\"")"
check "a library deleted after loading is still hashed" \
	wait_for "$(mapping "$pid" /libvanishing.so "\"deleted\":true,.*\"sha256\":\"$inject_hash\"")"
check "a file that exists only in memory is reported and not read" \
	wait_for "$(mapping "$pid" memfd:lac-test "\"memory_backed\":true,.*\"sha256\":null,\"hash_error\":\"memory-backed\"")"
check "a mapped device is reported and not opened" \
	wait_for "$(mapping "$pid" /device "\"sha256\":null,\"hash_error\":\"not a regular file\"")"
check "memory made executable after writing is reported" \
	wait_for "\"kind\":\"exec_map\",\"session\":$session,\"tgid\":$pid,.*\"via\":\"mprotect\",\"anonymous\":true,\"writable\":false"
check "executable memory without a file is counted" \
	wait_for "\"type\":\"anon_exec\",\"session\":$session,\"tgid\":$pid,\"regions\":1,\"bytes\":4096,\"writable_regions\":0"
check "a change hidden by the rate limit is found afterwards" \
	wait_for "\"type\":\"anon_exec\",\"session\":$session,\"tgid\":$pid,\"regions\":2,\"bytes\":8192,\"writable_regions\":1"
check "the program a child switched to is reported" \
	wait_for "$(mapping "$execed" "" "\"sha256\":\"$(sha256 "$(command -v sleep)")\"")"

if seen '"kind":"access_check".*"actor_comm":"lacd"'; then
	not_ok "lacd's own inspection of the game is not reported"
else
	ok "lacd's own inspection of the game is not reported"
fi

# --- Processes joining and leaving ---

process() { echo "\"kind\":\"process\",\"session\":$session,\"change\":\"$1\",\"tgid\":$2,"; }
check "a new process in the session is reported" seen "$(process fork "$forked")"
check "a process switching programs is reported" seen "$(process exec "$execed")"

# --- Performance events aimed at the game ---

perf_event() { # perf_event <session> <target pid> <kind of event>
	echo "\"kind\":\"perf\",\"session\":$1,\"target_tgid\":$2,\"pmu\":\"$3\",.*\"actor_session\":0,.*\"actor_comm\":\"poke\"}"
}
"$build/poke" perf "$pid" || not_ok "fixture: poke perf"
check "a performance counter on the game is reported" wait_for "$(perf_event "$session" "$pid" software)"
"$build/poke" watch "$pid" || not_ok "fixture: poke watch"
check "a hardware breakpoint in the game is reported" wait_for "$(perf_event "$session" "$pid" breakpoint)"
cp "$build/libinject.so" "$work/probed"
"$build/poke" uprobe "$work/probed" || not_ok "fixture: poke uprobe"
check "a user-space probe is reported whatever it is aimed at" wait_for "$(perf_event 0 0 uprobe)"
"$build/poke" perf "$bystander" || not_ok "fixture: poke perf on the bystander"
sleep 0.3
if seen '"kind":"perf","session":0,.*"pmu":"software"'; then
	not_ok "a performance counter on an unregistered process is not reported"
else
	ok "a performance counter on an unregistered process is not reported"
fi

# --- Kernel modules ---

modules=$(realpath "/lib/modules/$(uname -r)/kernel/drivers/net")
module_load() { # module_load <name> <taints> <from file> <path, quoted, or null> <loader>
	echo "\"kind\":\"module_load\",\"name\":\"$1\",\"taints\":$2,\"from_file\":$3,\"path\":$4,.*\"actor_comm\":\"$5\"}"
}
module() { # module <name> <path, quoted, or null> <rest of the record>
	echo "\"type\":\"module\",\"name\":\"$1\",\"path\":$2,$3"
}
xz -dc "$modules/dummy.ko.xz" >"$work/dummy.ko"
xz -dc "$modules/nlmon.ko.xz" >"$work/nlmon.ko"
# Without the marker at its very end, the kernel does not take a module as
# signed.
head -c -28 "$work/dummy.ko" >"$work/unsigned.ko"
echo "not a module" >"$work/decoy"

insmod "$work/dummy.ko" || not_ok "fixture: insmod dummy.ko"
check "a module loaded from a file is reported with its path" \
	wait_for "$(module_load dummy 0 true "\"$work/dummy.ko\"" insmod)"
check "the file a module came from is hashed" \
	wait_for "$(module dummy "\"$work/dummy.ko\"" "\"sha256\":\"$(sha256 "$work/dummy.ko")\"")"
rmmod dummy
check "a module being removed is reported" \
	wait_for '"kind":"module_free","name":"dummy",.*"actor_comm":"rmmod"}'

insmod "$modules/ifb.ko.xz" || not_ok "fixture: insmod ifb.ko.xz"
check "a compressed module is reported with the file as it is on disk" \
	wait_for "$(module_load ifb 0 true "\"$modules/ifb.ko.xz\"" insmod)"
check "a compressed module's file is hashed" \
	wait_for "$(module ifb "\"$modules/ifb.ko.xz\"" "\"sha256\":\"$(sha256 "$modules/ifb.ko.xz")\"")"
rmmod ifb

# An unsigned module, whose file changes before lacd gets to look at it.
kill -STOP "$lacd"
insmod "$work/unsigned.ko" || not_ok "fixture: insmod unsigned.ko (sig_enforce=$(cat /sys/module/module/parameters/sig_enforce))"
echo "added afterwards" >>"$work/unsigned.ko"
kill -CONT "$lacd"
unsigned_taint=8192 # TAINT_UNSIGNED_MODULE
check "an unsigned module is reported as tainting" \
	wait_for "$(module_load dummy "$unsigned_taint" true "\"$work/unsigned.ko\"" insmod)"
check "a module file that changed after loading is not hashed" \
	wait_for "$(module dummy "\"$work/unsigned.ko\"" '"sha256":null,"hash_error":"changed"')"
check "the kernel allowing an unsigned module is reported" \
	wait_for '"kind":"kernel_access","access":"unsigned_module",.*"actor_comm":"insmod"}'
wait_for '"type":"kernel_state","tainted":[0-9]'
tainted=$(grep '"type":"kernel_state"' "$events" | tail -n 1 | sed 's/.*"tainted":\([0-9]*\).*/\1/')
if [ -n "$tainted" ] && [ $((tainted & unsigned_taint)) -ne 0 ]; then
	ok "a change in the kernel's taint flags is reported"
else
	not_ok "a change in the kernel's taint flags is reported (tainted=${tainted:-none})"
fi
rmmod dummy

# From memory, after offering the kernel a file that is not the module.
"$build/poke" initmod "$work/nlmon.ko" "$work/decoy" || not_ok "fixture: poke initmod"
check "a module loaded from memory is not attributed to a file" \
	wait_for "$(module_load nlmon 0 false null poke)"
check "a module loaded from memory is reported as having no file" \
	wait_for "$(module nlmon null '"sha256":null,"hash_error":"memory-backed"')"
rmmod nlmon

# --- Kernel memory and other eBPF programs ---

kernel_access() { echo "\"kind\":\"kernel_access\",\"access\":\"$1\",\"actor_tgid\":$2,"; }
(
	exec 3</dev/mem
	exec 4</dev/mem
	sleep 1
) &
devmem=$!
check "opening /dev/mem is reported" wait_for "$(kernel_access dev_mem "$devmem")"
check "the program that opened it is named and hashed" \
	wait_for "\"type\":\"actor\",\"tgid\":$devmem,.*\"exe\":\"[^\"]*/bash\",\"sha256\":\"$(sha256 "$(command -v bash)")\""
wait "$devmem"
check "a process opening /dev/mem repeatedly is reported once" \
	[ "$(count "$(kernel_access dev_mem "$devmem")")" -eq 1 ]
(
	exec 3</proc/kcore
	sleep 1
) &
check "opening /proc/kcore is reported" wait_for "$(kernel_access kcore "$!")"

# A second lacd stands in for some other loader of eBPF programs.
"$build/lacd" --socket "$work/second.sock" >"$work/second.out" 2>&1 &
second=$!
check "another eBPF program being loaded is reported" \
	wait_for "\"kind\":\"bpf_prog\",\"prog_type\":\"lsm\",.*\"name\":\"lac_mmap_file\",\"actor_tgid\":$second,.*\"actor_comm\":\"lacd\"}"
check "the loader of an eBPF program is named and hashed" \
	wait_for "\"type\":\"actor\",\"tgid\":$second,.*\"exe\":\"[^\"]*/lacd\",\"sha256\":\"$(sha256 "$build/lacd")\""
wait_for '"type":"ready"' "$work/second.out"
check "eBPF programs loaded before lacd started are listed" \
	grep -q '"type":"existing_bpf_prog",.*"prog_type":"lsm",.*"name":"lac_mmap_file"' "$work/second.out"
check "lacd does not list its own programs among them" \
	[ "$(grep -c '"type":"existing_bpf_prog",.*"name":"lac_mmap_file"' "$work/second.out")" -eq 1 ]
kill "$second"
wait "$second" 2>/dev/null

# Idle connections must not keep a game from registering.
"$build/poke" idle "$socket" >"$work/idle.out" 2>"$work/idle.err" &
idle=$!
if wait_for '^idle' "$work/idle.out"; then
	"$build/game" "$socket" >"$work/game2.out" 2>"$work/game2.err" &
	game2=$!
	check "a game registers while 200 idle connections are open" wait_for '^session=3 ' "$work/game2.out"
	cat "$work/game2.err"
	kill "$game2"
else
	not_ok "fixture: poke idle"
	cat "$work/idle.err"
fi
kill "$idle"

# Give the game's process id to an unrelated process and check that it is not
# treated as the game.
kill "$game"
wait "$game" 2>/dev/null
check "a process ending is reported" wait_for "$(process exit "$pid")"
recycled=
for _ in $(seq 10); do
	echo $((pid - 1)) >/proc/sys/kernel/ns_last_pid
	sleep 300 &
	if [ "$!" -eq "$pid" ]; then
		recycled=$!
		break
	fi
	kill "$!"
done
if [ -z "$recycled" ]; then
	not_ok "test setup: could not recycle process id $pid"
else
	before=$(count "\"target_tgid\":$pid,")
	"$build/poke" vmread "$recycled" || not_ok "fixture: poke vmread on the recycled id"
	sleep 0.3
	if [ "$(count "\"target_tgid\":$pid,")" -eq "$before" ]; then
		ok "a recycled process id is not treated as the game"
	else
		not_ok "a recycled process id is not treated as the game"
	fi
	kill "$recycled"
fi

# Sequence numbers start at 0 and have no gaps when nothing was dropped.
total=$(count '"type":"event"')
last=$(grep '"type":"event"' "$events" | tail -n 1 | sed 's/.*"seq":\([0-9]*\).*/\1/')
if [ "$total" -gt 0 ] && [ "$((last + 1))" -eq "$total" ]; then
	ok "sequence numbers are contiguous ($total events)"
else
	not_ok "sequence numbers are contiguous ($total events, last seq ${last:-none})"
fi

# Everything above started, stopped, loaded and removed things while lacd
# compared the kernel's lists once a second; none of it may look like a
# disagreement, and no hook may have gone quiet.
beats=$(count '"type":"heartbeat"')
if seen '"type":"mismatch"' || seen '"mismatches":[1-9]'; then
	not_ok "ordinary activity is not taken for a disagreement between lists ($beats heartbeats)"
else
	ok "ordinary activity is not taken for a disagreement between lists ($beats heartbeats)"
fi
if seen '"hooks_silent":\["' || seen '"links_lost":\["' || seen '_checked":false'; then
	not_ok "every heartbeat found the hooks in place"
else
	ok "every heartbeat found the hooks in place"
fi

kill "$lacd" "$bystander" 2>/dev/null

if [ "$failed" -ne 0 ]; then
	echo "--- lacd stderr ---"
	cat "$work/lacd.err"
	echo "--- game stderr ---"
	cat "$work/game.err"
	echo "--- records ---"
	cat "$events"
	echo "LAC_VM_RESULT=fail"
	exit 1
fi
echo "--- sample records ---"
grep '"type":"actor"' "$events" | head -n 2
grep '"type":"mapping"' "$events" | grep -E 'libvanishing|memfd|libpreload'
grep -E '"type":"anon_exec"|"kind":"exec_map"' "$events" | head -n 6
grep '"kind":"process"' "$events" | head -n 3
grep -E '"kind":"(perf|module_load|kernel_access)"|"type":"(module|kernel_state)"' "$events"
grep '"kind":"bpf_prog"' "$events" | head -n 3
grep -E '"type":"heartbeat"' "$events" | tail -n 2
grep '"type":"existing_bpf_prog"' "$work/second.out" | head -n 3
echo "LAC_VM_RESULT=pass"
