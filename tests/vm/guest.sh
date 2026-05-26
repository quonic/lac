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

"$build/lacd" --socket "$socket" >"$events" 2>"$work/lacd.err" &
lacd=$!
check "lacd loads and attaches" wait_for '"type":"ready"'
check "lacd prints a platform record" seen '"type":"platform","secure_boot":'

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

if seen '"actor_comm":"lacd"'; then
	not_ok "lacd's own inspection of the game is not reported"
else
	ok "lacd's own inspection of the game is not reported"
fi

# --- Processes joining and leaving ---

process() { echo "\"kind\":\"process\",\"session\":$session,\"change\":\"$1\",\"tgid\":$2,"; }
check "a new process in the session is reported" seen "$(process fork "$forked")"
check "a process switching programs is reported" seen "$(process exec "$execed")"

# Idle connections must not keep a game from registering.
"$build/poke" idle "$socket" >"$work/idle.out" 2>"$work/idle.err" &
idle=$!
if wait_for '^idle' "$work/idle.out"; then
	"$build/game" "$socket" >"$work/game2.out" 2>"$work/game2.err" &
	game2=$!
	check "a game registers while 200 idle connections are open" wait_for '^session=2 ' "$work/game2.out"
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
echo "LAC_VM_RESULT=pass"
