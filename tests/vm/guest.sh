#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# End-to-end tests, run as root inside the test VM by tools/vmtest. Prints
# one "ok"/"not ok" line per test and finishes with LAC_VM_RESULT=pass|fail.
#
# usage: guest.sh <build-dir> [<steam-linux-runtime-dir> [<ek-roots-dir>]]
#
# <ek-roots-dir> holds the certificates of the authority that issued the
# software TPM's EK certificates, if it has any.
set -u

build=${1:?usage: guest.sh <build-dir> [<steam-linux-runtime-dir> [<ek-roots-dir>]]}
steam_runtime=${2:-}
ek_roots=${3:-}

# This loads BPF programs and pokes at other processes; keep it off the host.
if ! grep -qw virtme_hostname /proc/cmdline; then
	echo "guest.sh: not inside a virtme-ng guest; run tools/vmtest instead" >&2
	exit 2
fi

work=$(mktemp -d)
# What each lacd prints goes to a file named lacd.<name>.jsonl, which the
# schema check at the end looks at.
events=$work/lacd.main.jsonl
# Under /run, as it is on a real machine, and so not among the files a
# container is shown without being told to.
socket=$(mktemp -d /run/lac-test.XXXXXX)/lacd.sock
failed=0

ok() { echo "ok - $1"; }
not_ok() { echo "not ok - $1"; failed=1; }
check() { # check <description> <command...>
	local description=$1
	shift
	if "$@"; then ok "$description"; else not_ok "$description"; fi
}

# Called in place of lac-verify; see schema.sh.
. "$(dirname "$0")/schema.sh"
schema_init "$(realpath "$build")/lac-verify"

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
for name in libpreload.so libplugin.so libvanishing.so libbrief.so libbriefdeleted.so libbriefchanged.so libkept.so; do
	cp "$build/libinject.so" "$work/$name"
done
inject_hash=$(sha256 "$build/libinject.so")
# A device node like /dev/zero, but somewhere that allows executable mappings.
mknod "$work/device" c 1 5

# lacd is started with the part of root's power that its service unit leaves
# it, so that what passes here passes there.
capabilities=$(sed -n 's/^CapabilityBoundingSet=//p' "$(dirname "$0")/../../packaging/lacd.service.in" |
	tr 'A-Z ' 'a-z,' | sed 's/cap_/+/g')
[ -n "$capabilities" ] || not_ok "test setup: the service unit names no capabilities"
as_service=(setpriv --bounding-set "-all,$capabilities")

# Modules loaded before lacd starts, as the initramfs loads them before the
# service. The file macvlan was loaded from is then replaced with vxcan's, as
# if it had been loaded from another file than the one there now.
modprobe vxcan && modprobe macvlan || not_ok "fixture: modprobe vxcan macvlan"
vxcan_file=$(modinfo -n vxcan) macvlan_file=$(modinfo -n macvlan)
cp "$macvlan_file" "$work/macvlan.ko.orig" && cp "$vxcan_file" "$macvlan_file" ||
	not_ok "fixture: replace $macvlan_file"
modules_before=$(wc -l </proc/modules)

"${as_service[@]}" "$build/lacd" --socket "$socket" --heartbeat 1 --ima-log >"$events" 2>"$work/lacd.err" &
lacd=$!
check "lacd loads and attaches" wait_for '"type":"ready"'
check "the socket is read-write for everyone, and no more ($(stat -c %A "$socket"))" \
	[ "$(stat -c %a "$socket")" = 666 ]
check "a module loaded before lacd is reported, with its file and that the file has its build ID" \
	wait_for "\"type\":\"existing_module\",\"name\":\"vxcan\",\"taint\":\"\",\"build_id\":\"[0-9a-f]\{40\}\",\"path\":\"[^\"]*/vxcan.ko[^\"]*\",\"sha256\":\"$(sha256 "$vxcan_file")\",\"build_id_matches\":true}"
check "a module whose file is not the one it was loaded from is reported as such" \
	wait_for '"type":"existing_module","name":"macvlan",.*"build_id_matches":false}'
cp "$work/macvlan.ko.orig" "$macvlan_file"
listed=$(sed -n 's/.*"type":"existing_modules","listed":true,"count":\([0-9]*\)}.*/\1/p' "$events")
check "every module loaded when lacd started is reported ($modules_before in /proc/modules, ${listed:-none} reported)" \
	[ "${listed:-0}" -eq "$modules_before" -a "$(count '"type":"existing_module",')" -eq "$modules_before" ]
check "lacd says whether it could list the eBPF programs loaded before it" \
	seen '"type":"existing_bpf_progs","listed":true,"count":[0-9]'
check "lacd prints a platform record" seen '"type":"platform","secure_boot":'
check "the platform record lists modules that carry taint flags" seen '"tainted_modules":\['
# tools/vmtest gives the guest an Intel IOMMU and a PCI device that no driver
# takes, QEMU's "edu" device (1234:11e8), to switch to passthrough.
iommu=
[ -e /sys/class/iommu/dmar0 ] && iommu=1
if [ -n "$iommu" ]; then
	check "the platform record states the IOMMU and how its groups are set" \
		seen '"iommu":{"units":\["dmar0"\],"groups":{"DMA-FQ":[0-9]*},"passthrough":\[\],"dma_protection":null}'
else
	check "the platform record states that there is no IOMMU" \
		seen '"iommu":{"units":\[\],"groups":{},"passthrough":\[\],'
fi

LD_PRELOAD=$work/libpreload.so "$build/game" "$socket" \
	"$work/libplugin.so" "$work/libvanishing.so" "$work/device" \
	"$work/libbrief.so" "$work/libbriefdeleted.so" "$work/libbriefchanged.so" "$work/libkept.so" \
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
# The kernel side has 32 hooks on x86. A kernel without what one of them
# attaches to gets the others, and the heartbeats name the one left out.
hooks=32
left_out=$(grep -m 1 '"type":"heartbeat",' "$events" | sed -n 's/.*"links_left_out":\[\([^]]*\)\].*/\1/p')
check "only hooks that a kernel can do without are left out (${left_out:-none})" \
	eval '! echo "$left_out" | tr , "\n" | grep -qv "^\(\"lac_uprobe_register\"\|\"lac_bpf_map_mmap\"\|\"lac_bpf_end_32\"\|\)$"'
hooks=$((hooks - $(echo "$left_out" | tr , '\n' | grep -c .)))
check "lacd attaches every other hook" seen "\"type\":\"ready\",\"programs\":$hooks,"
check "a heartbeat says that the hooks and the lists were checked" \
	seen "\"type\":\"heartbeat\",.*\"hooks_checked\":5,\"hooks_silent\":\[\],\"links_checked\":$hooks,\"links_lost\":\[\],\"links_left_out\":\[$left_out\],\"processes_checked\":true,\"modules_checked\":true,\"mismatches\":0}"

# --- Access from other processes ---

for action in vmread procmem ptrace; do
	reported "$action against the game is reported" "$session" "$pid" "$action"
done
reported "a thread started before registration is covered" "$session" "$pid" ptrace "$early_tid"
reported "a child process of the game is covered" "$session" "$forked" vmread
reported "a child that ran another program is covered" "$session" "$execed" vmread

check "access from inside the session is marked as such" \
	wait_for "\"session\":$session,\"target_tgid\":$pid,\"actor_session\":$session,.*\"actor_comm\":\"game\"}"

# Looking at a process is what "ps" does, to every process, every time.
bash -c 'for _ in 1 2 3; do [ -e "/proc/$1/exe" ]; done; sleep 0.2' looker "$pid" &
looker=$!
wait "$looker"
looked="\"access\":\"read\",\"mode\":[0-9]*,\"session\":$session,\"target_tgid\":$pid,\"actor_session\":0,\"actor_tgid\":$looker,"
check "a process looking at the game is reported" wait_for "$looked"
check "a process looking again is not reported again" [ "$(count "$looked")" -eq 1 ]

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
check "an actor that already exited is still reported, with its program and parent" \
	wait_for "\"type\":\"actor\",\"tgid\":$vanished,.*\"exe\":\"[^\"]*/poke\",\"sha256\":\"$(sha256 "$build/poke")\",\"ancestors\":\[{\"tgid\":$$,\"exe\":\"[^\"]*/bash\""

# One whose program is replaced by another file before lacd looks.
cp "$build/poke" "$work/replaced"
kill -STOP "$lacd"
"$work/replaced" vmread "$pid" &
replaced=$!
wait "$replaced"
cp "$build/game" "$work/replacement"
mv "$work/replacement" "$work/replaced"
kill -CONT "$lacd"
check "an actor whose program was replaced afterwards is not hashed" \
	wait_for "\"type\":\"actor\",\"tgid\":$replaced,.*\"exe\":\"$work/replaced\",\"sha256\":null,\"hash_error\":\"changed\","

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
check "a file mapped and unmapped before lacd looks is reported with its hash" \
	wait_for "$(mapping "$pid" /libbrief.so "\"unmapped\":true,\"sha256\":\"$inject_hash\"")"
check "a file still mapped when lacd looks is reported once" \
	[ "$(count "$(mapping "$pid" /libplugin.so "")")" -eq 1 ]
check "a briefly mapped file that was deleted afterwards is not hashed" \
	wait_for "$(mapping "$pid" /libbriefdeleted.so "\"unmapped\":true,\"sha256\":null,\"hash_error\":\"gone\"")"
check "a briefly mapped file that changed afterwards is not hashed" \
	wait_for "$(mapping "$pid" /libbriefchanged.so "\"unmapped\":true,\"sha256\":null,\"hash_error\":\"changed\"")"
check "memory made executable after writing is reported" \
	wait_for "\"kind\":\"exec_map\",\"session\":$session,\"tgid\":$pid,.*\"via\":\"mprotect\",\"anonymous\":true,\"writable\":false"
check "executable memory without a file is counted" \
	wait_for "\"type\":\"anon_exec\",\"session\":$session,\"tgid\":$pid,\"regions\":1,\"bytes\":4096,\"writable_regions\":0"
check "a change hidden by the rate limit is found afterwards" \
	wait_for "\"type\":\"anon_exec\",\"session\":$session,\"tgid\":$pid,\"regions\":2,\"bytes\":8192,\"writable_regions\":1"
check "the program a child switched to is reported" \
	wait_for "$(mapping "$execed" "" "\"sha256\":\"$(sha256 "$(command -v sleep)")\"")"

# --- Changes to a file the game has mapped executable ---

kept=$work/libkept.so
check "a library kept mapped is reported" \
	wait_for "$(mapping "$pid" /libkept.so "\"unmapped\":false,\"sha256\":\"$inject_hash\"")"
kept_ino=$(stat -c %i "$kept")
file_write() { # file_write <change> <writer's name>
	echo "\"kind\":\"mapped_file_write\",\"session\":$session,\"change\":\"$1\",\"dev\":[0-9]*,\"ino\":$kept_ino,.*\"actor_comm\":\"$2\"}"
}
rehashed() { wait_for "$(mapping "$pid" /libkept.so "\"sha256\":\"$(sha256 "$kept")\"")"; }

printf 'x' | dd of="$kept" oflag=append conv=notrunc status=none
check "opening a mapped library for writing is reported" wait_for "$(file_write open dd)"
check "writing to a mapped library is reported with the writer" wait_for "$(file_write write dd)"
check "lacd hashes a mapped library again after a write" rehashed
fallocate -l 65536 "$kept"
check "fallocate on a mapped library is reported" wait_for "$(file_write write fallocate)"
check "lacd hashes it again after fallocate" rehashed
truncate -s 32768 "$kept"
check "truncating a mapped library is reported" wait_for "$(file_write truncate truncate)"
"$build/poke" mapwrite "$kept" || not_ok "fixture: poke mapwrite"
check "a writable shared mapping of a mapped library is reported" \
	wait_for "$(file_write shared_mapping poke)"
check "lacd hashes it again after a write through a mapping" rehashed
# What a package manager does: write a new file and rename it over the old.
cp "$build/libinject.so" "$work/libkept.new"
mv "$work/libkept.new" "$kept"
sleep 0.3
if seen "\"kind\":\"mapped_file_write\",.*\"actor_comm\":\"\(cp\|mv\)\"}"; then
	not_ok "replacing a mapped library by rename is not reported"
else
	ok "replacing a mapped library by rename is not reported"
fi

# Its threads are named lacd-hash and lacd-tpm.
if seen '"kind":"access_check".*"actor_comm":"lacd'; then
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

# Placing a user-space probe, whichever way it is done.
uprobe_event() { # uprobe_event <session> <file> <offset> <placer's program>
	echo "\"kind\":\"uprobe\",\"session\":$1,\"dev\":[0-9]*,\"ino\":$(stat -c %i "$2"),\"offset\":$3,.*\"actor_comm\":\"$4\"}"
}
check "a probe opened as a perf event is reported with its file and offset" \
	wait_for "$(uprobe_event 0 "$work/probed" 0 poke)"
tracing=/sys/kernel/tracing
mountpoint -q "$tracing" || mount -t tracefs tracefs "$tracing"
tracefs_probe() { # tracefs_probe <name> <file> <offset>: defines and enables a probe
	sh -c 'echo "p:$2 $3:$4" >>"$1/uprobe_events" && echo 1 >"$1/events/uprobes/$2/enable"' \
		tracefs "$tracing" "$@"
}
tracefs_probe lac_probed "$work/probed" 0 || not_ok "fixture: a probe through tracefs"
check "a probe placed through tracefs is reported with its file and offset" \
	wait_for "$(uprobe_event 0 "$work/probed" 0 sh)"
"$build/poke" uprobe-multi "$work/probed" 32 || not_ok "fixture: poke uprobe-multi"
check "a probe placed by a uprobe_multi link is reported with its file and offset" \
	wait_for "$(uprobe_event 0 "$work/probed" 32 poke)"
check "a link that probes a file in two places is reported once" \
	[ "$(count "$(uprobe_event 0 "$work/probed" '\(32\|48\)' poke)")" -eq 1 ]
# The game's own program, at its entry point, where an instruction starts.
entry=$(od -An -t u8 -j 24 -N 8 "$build/game" | tr -d ' ')
entry=$(readelf -lW "$build/game" | awk -v at="$entry" '$1 == "LOAD" {
	offset = strtonum($2); start = strtonum($3)
	if (at >= start && at < start + strtonum($5)) { print at - start + offset; exit }
}')
tracefs_probe lac_game "$build/game" "$entry" || not_ok "fixture: a probe on the game through tracefs"
check "a probe on a file the game maps names the game's session and the file" \
	wait_for "\"kind\":\"uprobe\",\"session\":$session,\"dev\":[0-9]*,\"ino\":$(stat -c %i "$build/game"),\"offset\":$entry,\"path\":\"[^\"]*/game\",.*\"actor_comm\":\"sh\"}"
for name in lac_probed lac_game; do
	echo 0 >"$tracing/events/uprobes/$name/enable"
	echo "-:$name" >>"$tracing/uprobe_events"
done
"$build/poke" perf "$bystander" || not_ok "fixture: poke perf on the bystander"
sleep 0.3
if seen '"kind":"perf","session":0,.*"pmu":"software"'; then
	not_ok "a performance counter on an unregistered process is not reported"
else
	ok "a performance counter on an unregistered process is not reported"
fi

# Events on whole CPUs, which see every process that runs there.
cpu_wide() { # cpu_wide <actor pid>
	echo "\"kind\":\"perf\",\"session\":0,\"target_tgid\":0,.*\"cpu\":[0-9]*,\"sample_type\":12289,\"exclude_user\":false,.*\"actor_tgid\":$1,"
}
"$build/poke" perf-cpu regs &
sampler=$!
wait "$sampler" || not_ok "fixture: poke perf-cpu regs"
check "a sampling event on a whole CPU that takes user registers and stack is reported" \
	wait_for "$(cpu_wide "$sampler")"
check "one on each of the $(nproc) CPUs is reported once" [ "$(count "$(cpu_wide "$sampler")")" -eq 1 ]
"$build/poke" perf-cpu count &
counter=$!
wait "$counter" || not_ok "fixture: poke perf-cpu count"
sleep 0.3
if seen "\"kind\":\"perf\",.*\"actor_tgid\":$counter,"; then
	not_ok "an event on a whole CPU that only counts is not reported"
else
	ok "an event on a whole CPU that only counts is not reported"
fi
# One opened before a game starts.
"$build/poke" perf-cpu regs hold >"$work/holding.out" &
holder=$!
wait_for '^holding' "$work/holding.out" || not_ok "fixture: poke perf-cpu regs hold"
# And files of a user's own that are named as perf events are, held open:
# whatever they point to would be read as a perf event, and some of it looks
# like one that sees into user space.
setpriv --reuid 65534 --regid 65534 --clear-groups bash -c '
	dir=$(mktemp -d /dev/shm/perf-names.XXXXXX) || exit 1
	for i in $(seq 100); do
		mkdir -p "$dir/$i/dir/[perf_event]" "$dir/$i/fifo" &&
			: >"$dir/$i/[perf_event]" && mkfifo "$dir/$i/fifo/[perf_event]" || exit 1
		exec {fd}<"$dir/$i/dir/[perf_event]" {fd}<"$dir/$i/[perf_event]" \
			{fd}<>"$dir/$i/fifo/[perf_event]" || exit 1
	done
	echo holding
	exec sleep 300' >"$work/names.out" &
named=$!
wait_for '^holding' "$work/names.out" || not_ok "fixture: files named as perf events"
LAC_SOCKET=$socket "$build/lac" run -- sh -c 'echo $$ >"$1"' observed "$work/observed.pid"
observed=$(sed -n 's/.*"type":"session","session":\([0-9]*\),"tgid":'"$(cat "$work/observed.pid")"',.*/\1/p' "$events")
[ -n "$observed" ] || not_ok "fixture: lac run to see an event opened earlier"
existing_perf="\"type\":\"existing_perf\",\"session\":$observed,.*\"sample_type\":12289,\"exclude_user\":false,.*\"actor_tgid\":$holder,"
check "an event on a whole CPU opened before a game started is listed for it" seen "$existing_perf"
check "and listed once although it is open on every CPU" [ "$(count "$existing_perf")" -eq 1 ]
check "the listing says it was made" \
	seen "\"type\":\"existing_perf_events\",\"session\":$observed,\"listed\":true,\"count\":1}"
if seen "\"type\":\"existing_perf\",.*\"actor_tgid\":$named,"; then
	not_ok "a file that is only named as a perf event is not listed"
else
	ok "a file that is only named as a perf event is not listed"
fi
kill "$holder" "$named"
if seen '"kind":"perf",.*"actor_comm":"lacd"}'; then
	not_ok "lacd's own performance events are not reported"
else
	ok "lacd's own performance events are not reported"
fi

# --- Kernel modules ---

modules=$(realpath "/lib/modules/$(uname -r)/kernel/drivers/net")
module_load() { # module_load <name> <taints> <from file> <path, quoted, or null> <loader>
	echo "\"kind\":\"module_load\",\"name\":\"$1\",\"taints\":$2,\"from_file\":$3,\"path\":$4,.*\"actor_comm\":\"$5\"}"
}
module() { # module <name> <path, quoted, or null> <rest of the record>
	echo "\"type\":\"module\",\"name\":\"$1\",\"path\":$2,$3"
}
# Distributions compress modules with xz or zstd.
module_file() { ls "$modules/$1.ko"* | head -n 1; }
decompress() {
	case $1 in
	*.xz) xz -dc "$1" ;;
	*.zst) zstd -dcq "$1" ;;
	*) cat "$1" ;;
	esac
}
decompress "$(module_file dummy)" >"$work/dummy.ko"
decompress "$(module_file nlmon)" >"$work/nlmon.ko"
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

ifb=$(module_file ifb)
insmod "$ifb" || not_ok "fixture: insmod $ifb"
check "a compressed module is reported with the file as it is on disk" \
	wait_for "$(module_load ifb 0 true "\"$ifb\"" insmod)"
check "a compressed module's file is hashed" \
	wait_for "$(module ifb "\"$ifb\"" "\"sha256\":\"$(sha256 "$ifb")\"")"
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
	wait_for '"kind":"kernel_access","access":"unsigned_module","allowed":true,.*"actor_comm":"insmod"}'
wait_for '"type":"kernel_state","tainted":[0-9]'
tainted=$(grep '"type":"kernel_state"' "$events" | tail -n 1 | sed 's/.*"tainted":\([0-9]*\).*/\1/')
if [ -n "$tainted" ] && [ $((tainted & unsigned_taint)) -ne 0 ]; then
	ok "a change in the kernel's taint flags is reported"
else
	not_ok "a change in the kernel's taint flags is reported (tainted=${tainted:-none})"
fi
rmmod dummy

# One rewritten in place, keeping its inode and size.
cp "$work/dummy.ko" "$work/rewritten.ko"
kill -STOP "$lacd"
insmod "$work/rewritten.ko" || not_ok "fixture: insmod rewritten.ko"
# Later than the copy by more than the kernel's clock tick for file times.
sleep 0.1
printf 'X' | dd of="$work/rewritten.ko" bs=1 seek=64 conv=notrunc status=none
kill -CONT "$lacd"
check "a module file rewritten in place after loading is not hashed" \
	wait_for "$(module dummy "\"$work/rewritten.ko\"" '"sha256":null,"hash_error":"changed"')"
rmmod dummy

# From a path longer than 255 bytes.
long=$work/$(printf 'a%.0s' {1..100})/$(printf 'b%.0s' {1..100})/$(printf 'c%.0s' {1..100})
mkdir -p "$long"
cp "$work/dummy.ko" "$long/dummy.ko"
insmod "$long/dummy.ko" || not_ok "fixture: insmod from a long path"
check "a module from a path longer than 255 bytes is reported with its path" \
	wait_for "$(module_load dummy 0 true "\"$long/dummy.ko\"" insmod)"
check "a module file at a path longer than 255 bytes is hashed" \
	wait_for "$(module dummy "\"$long/dummy.ko\"" "\"sha256\":\"$(sha256 "$work/dummy.ko")\"")"
rmmod dummy

# From a path longer than PATH_MAX, which is reached one directory at a time.
poke=$(realpath "$build/poke")
(
	mkdir "$work/deep" && cd "$work/deep" || exit 1
	for _ in $(seq 17); do
		mkdir "$(printf 'd%.0s' {1..250})" && cd "$(printf 'd%.0s' {1..250})" || exit 1
	done
	cp "$work/dummy.ko" dummy.ko && "$poke" finitmod dummy.ko
) || not_ok "fixture: poke finitmod from a path longer than PATH_MAX"
check "a module from a path longer than PATH_MAX is reported without it" \
	wait_for "$(module_load dummy 0 true null poke)"
check "a module file whose path is too long says so" \
	wait_for "$(module dummy null '"sha256":null,"hash_error":"path-too-long"')"
rmmod dummy
rm -rf "$work/deep"

# From memory, after offering the kernel a file that is not the module.
"$build/poke" initmod "$work/nlmon.ko" "$work/decoy" || not_ok "fixture: poke initmod"
check "a module loaded from memory is not attributed to a file" \
	wait_for "$(module_load nlmon 0 false null poke)"
check "a module loaded from memory is reported as having no file" \
	wait_for "$(module nlmon null '"sha256":null,"hash_error":"memory-backed"')"
rmmod nlmon

# --- Kernel memory and other eBPF programs ---

kernel_access() { # kernel_access <access> <actor> [<allowed>]
	echo "\"kind\":\"kernel_access\",\"access\":\"$1\",\"allowed\":${3:-true},\"actor_tgid\":$2,"
}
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
# The program of one that is gone before lacd can look comes from the kernel
# side, which notes it before the operation is let through.
kill -STOP "$lacd"
head -c 1 /dev/mem >/dev/null 2>&1 &
briefly=$!
wait "$briefly"
kill -CONT "$lacd"
head_exe=$(realpath "$(command -v head)")
check "a process that opened /dev/mem and exited is named and hashed" \
	wait_for "\"type\":\"actor\",\"tgid\":$briefly,.*\"exe\":\"$head_exe\",\"sha256\":\"$(sha256 "$head_exe")\""

# A second lacd stands in for some other loader of eBPF programs.
"${as_service[@]}" "$build/lacd" --socket "$work/second.sock" >"$work/lacd.second.jsonl" 2>"$work/second.err" &
second=$!
check "another eBPF program being loaded is reported" \
	wait_for "\"kind\":\"bpf_prog\",\"prog_type\":\"lsm\",.*\"name\":\"lac_mmap_file\",\"actor_tgid\":$second,.*\"actor_comm\":\"lacd\"}"
check "the loader of an eBPF program is named and hashed" \
	wait_for "\"type\":\"actor\",\"tgid\":$second,.*\"exe\":\"[^\"]*/lacd\",\"sha256\":\"$(sha256 "$build/lacd")\""
wait_for '"type":"ready"' "$work/lacd.second.jsonl"
check "eBPF programs loaded before lacd started are listed" \
	grep -q '"type":"existing_bpf_prog",.*"prog_type":"lsm",.*"name":"lac_mmap_file"' "$work/lacd.second.jsonl"
check "lacd does not list its own programs among them" \
	[ "$(grep -c '"type":"existing_bpf_prog",.*"name":"lac_mmap_file"' "$work/lacd.second.jsonl")" -eq 1 ]
kill "$second"
wait "$second" 2>/dev/null

# --- Signed reports ---

# A second game, which fetches what lacd has about it and has it checked the
# way its server would.
coproc REPORTER { "$build/reporter" "$socket" 2>"$work/reporter.err"; }
rsession= rpid=
if read -r -t 4 line <&"${REPORTER[0]}"; then
	eval "$(tr ' ' '\n' <<<"$line" | sed -n 's/^session=\([0-9]*\)$/rsession=\1/p; s/^pid=\([0-9]*\)$/rpid=\1/p')"
fi
[ -n "$rpid" ] || not_ok "fixture: reporter"

ask() { # ask <request...>: true if the reporter stored a reply
	local answer
	echo "$*" >&"${REPORTER[1]}"
	read -r -t 15 answer <&"${REPORTER[0]}" || return 1
	asked=$answer
	[ "${answer%% *}" = ok ]
}
new_nonce() { head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
verdict() { sed -n "1s/.*\"$1\":\"\{0,1\}\([^,\"}]*\).*/\1/p" "$work/verdict"; }

# The receiver keeps what it knows in a state file, and lac-verify hands out
# the nonces: request leaves one in $snonce, and the record to ask after in
# $request_after.
state=$work/receiver.state
request() {
	"$lac_verify" nonce --state "$state" >"$work/request" || return 1
	snonce=$(sed -n 's/.*"nonce":"\([0-9a-f]*\)".*/\1/p' "$work/request")
	request_after=$(sed -n 's/.*"after":\([0-9]*\)}$/\1/p' "$work/request")
	[ -n "$snonce" ] && [ -n "$request_after" ]
}
stateful() { "$lac_verify" "$1" --state "$state" "${@:2}" >"$work/verdict"; }

# Fetches every record the receiver does not have yet, in as many replies as
# it takes, checking each reply and that it carries on where the one before
# stopped. Leaves the last verdict's numbers in $after, $key and $chain.
after=0 key= chain= replies=0
fetch_all() {
	while :; do
		replies=$((replies + 1))
		request || return 1
		ask report "$request_after" "$snonce" "$work/reply" || return 1
		stateful report <"$work/reply" || return 1
		[ "$(verdict continuous)" = true ] && [ "$(verdict lost)" = 0 ] || return 1
		tail -n +2 "$work/verdict" >>"$work/records"
		after=$(verdict last) key=$(verdict key) chain=$(verdict chain)
		[ "$after" = "$(verdict latest)" ] && return 0
		[ "$replies" -lt 50 ] || return 1
	done
}
in_report() { grep -q -- "$1" "$work/records"; }

check "a game fetches its records and they verify" fetch_all
check "the reports are signed with the key lacd announced" \
	seen "\"type\":\"key\",\"alg\":\"ed25519\",\"key\":\"$key\""
check "and it says the key is in lacd's memory, not the TPM's" \
	seen "\"type\":\"key\",\"alg\":\"ed25519\",\"key\":\"$key\",\"in_tpm\":false}"
check "a report starts with what lacd knows about the machine" \
	[ "$(head -n 1 "$work/records" | cut -c1-30)" = '{"version":1,"type":"platform"' ]
check "a report holds what happened before the game registered" \
	in_report '"kind":"module_load","name":"nlmon"'
check "a report holds the game's own session" \
	in_report "\"type\":\"session\",\"session\":$rsession,\"tgid\":$rpid,"
if in_report "\"session\":$session,"; then
	not_ok "a report leaves out what is about another game"
else
	ok "a report leaves out what is about another game"
fi
# Who reached into the other game: each one that attached is described.
others=$(sed -n "s/.*\"access\":\"attach\",\"mode\":[0-9]*,\"session\":$session,.*\"actor_session\":0,\"actor_tgid\":\([0-9]*\),.*\"actor_start_ns\":\([0-9]*\),.*/\1 \2/p" "$events" | sort -u)
described=0 leaked=0
while read -r tgid start; do
	seen "\"type\":\"actor\",\"tgid\":$tgid,\"start_ns\":$start," && described=$((described + 1))
	in_report "\"type\":\"actor\",\"tgid\":$tgid,\"start_ns\":$start," && leaked=$((leaked + 1))
done <<<"$others"
check "a report leaves out who reached into another game" [ "$described" -gt 0 -a "$leaked" -eq 0 ]

"$build/poke" vmread "$rpid" || not_ok "fixture: poke vmread on the reporter"
wait_for "\"session\":$rsession,\"target_tgid\":$rpid,.*\"actor_comm\":\"poke\"}"
poker=$(sed -n "s/.*\"session\":$rsession,\"target_tgid\":$rpid,.*\"actor_tgid\":\([0-9]*\),.*\"actor_start_ns\":\([0-9]*\),\"actor_comm\":\"poke\"}/\1,\"start_ns\":\2,/p" "$events" | tail -n 1)
poke_actor="\"type\":\"actor\",\"tgid\":$poker"
wait_for "$poke_actor" || not_ok "fixture: the poke is described"
before=$after
check "a later report continues the earlier one" fetch_all
check "what was done to the game since is in it" \
	in_report "\"access\":\"attach\",\"mode\":[0-9]*,\"session\":$rsession,\"target_tgid\":$rpid,"
check "and who did it" in_report "$poke_actor"

# One more reply, to see that a changed one does not pass.
nonce=$(new_nonce)
last_beat=$(grep '"type":"heartbeat"' "$events" | tail -n 1 | sed 's/.*"uptime_ns":\([0-9]*\),.*/\1/')
ask report "$before" "$nonce" "$work/reply" || not_ok "fixture: report"
verify() { "$lac_verify" report "$@" >"$work/verdict"; }
check "an unchanged reply verifies" verify --nonce "$nonce" --after "$before" <"$work/reply"
rejected() { # rejected <problem> <lac-verify arguments...>: reads the reply on stdin
	local problem=$1
	shift
	! verify "$@" && grep -q "\"valid\":false,\"problem\":\"$problem\"" "$work/verdict"
}
# The statement says when lacd built the reply, on the clock of its
# heartbeats: after the last heartbeat lacd printed before it was asked.
statement_uptime=$(sed -n 's/^{"type":"statement","version":2,.*,"uptime_ns":\([0-9]*\),.*/\1/p' "$work/reply")
check "a reply's statement gives lacd's clock, after the heartbeat before it ($last_beat < $statement_uptime)" \
	eval '[ -n "$statement_uptime" ] && [ -n "$last_beat" ] && [ "$statement_uptime" -gt "$last_beat" ]'
check "and the verdict passes it on" [ "$(verdict uptime_ns)" = "$statement_uptime" ]
sed '/^{"type":"statement"/s/"uptime_ns":/"uptime_ns":1/' "$work/reply" >"$work/changed"
check "a reply whose clock was changed is rejected" \
	rejected "bad signature" --nonce "$nonce" --after "$before" <"$work/changed"
sed "s/\"actor_comm\":\"poke\"/\"actor_comm\":\"bash\"/" "$work/reply" >"$work/changed"
check "a reply with a changed record is rejected" \
	rejected "records do not match the signed chain" --nonce "$nonce" --after "$before" <"$work/changed"
sed '1d' "$work/reply" >"$work/changed"
check "a reply with a record removed is rejected" \
	rejected "record numbers do not add up" --nonce "$nonce" --after "$before" <"$work/changed"
check "a reply to an older question is rejected" \
	rejected "not an answer to this nonce" --nonce "$(new_nonce)" --after "$before" <"$work/reply"
check "a reply that does not continue the last one is rejected" \
	rejected "chain does not continue the last report" \
	--nonce "$nonce" --after "$before" --chain "$chain" <"$work/reply"

coproc STRANGER { "$build/reporter" "$socket" unregistered 2>/dev/null; }
read -r -t 4 line <&"${STRANGER[0]}"
echo "report 0 $(new_nonce) $work/stranger" >&"${STRANGER[1]}"
read -r -t 4 line <&"${STRANGER[0]}"
check "a process that has not registered gets no report" [ "$line" = "failed EPERM" ]
kill "$STRANGER_PID"

# --- What a receiver can require ---

# require <expected exit status> <after> [<lac-verify options...>]: fetches a
# report of the records after <after> and checks it with --require iommu.
require() {
	local status=$1 after=$2 nonce
	shift 2
	nonce=$(new_nonce)
	ask report "$after" "$nonce" "$work/reply" || return 1
	"$lac_verify" report --nonce "$nonce" --after "$after" --require iommu "$@" \
		<"$work/reply" >"$work/verdict"
	[ $? = "$status" ] && [ "$(verdict valid)" = true ]
}
unmet() { grep -q "^{.*\"unmet\":\[$1\]}$" "$work/verdict"; }
if [ -n "$iommu" ]; then
	check "a report from a machine whose IOMMU confines every device meets --require iommu" \
		require 0 0
	check "and the verdict says nothing is unmet" unmet ''

	edu=$(grep -l 0x11e8 /sys/bus/pci/devices/*/device | head -n 1)
	edu=$(basename "$(dirname "$edu")")
	group=$(basename "$(readlink "/sys/bus/pci/devices/$edu/iommu_group")")
	if echo identity >"/sys/kernel/iommu_groups/$group/type"; then
		check "a device switched to passthrough while lacd runs is reported" \
			wait_for "\"type\":\"kernel_state\",.*\"identity\":1},\"passthrough\":\[{\"device\":\"$edu\",\"id\":\"1234:11e8\",\"class\":\"0x00ff00\"}\]"
		check "a later report that holds the switch does not meet --require iommu" \
			require 3 "$after" --key "$key" --chain "$chain"
		check "and the verdict names it" unmet '"iommu"'
		echo DMA-FQ >"/sys/kernel/iommu_groups/$group/type" || not_ok "fixture: switch $edu back"
	else
		not_ok "fixture: switch $edu to passthrough"
	fi
else
	check "a report from a machine without an IOMMU does not meet --require iommu" require 3 0
	check "and the verdict names it" unmet '"iommu"'
fi
unknown_requirement() { ! "$lac_verify" report --nonce "$(new_nonce)" --require hsi </dev/null 2>/dev/null; }
check "lac-verify refuses a requirement it does not know" unknown_requirement

# --- The TPM vouching for lacd's key ---

if [ -e /dev/tpmrm0 ]; then
	field() { sed -n "s/.*\"$1\":\"\([0-9a-f]*\)\".*/\1/p" "$2"; }
	attested() { "$lac_verify" attest "$@" >"$work/verdict"; }

	nonce=$(new_nonce)
	ask attest "$nonce" "$work/attestation" || not_ok "fixture: attest ($asked)"
	check "an attestation of lacd's key verifies" \
		attested --nonce "$nonce" --key "$key" <"$work/attestation"
	ak=$(verdict ak)

	# --- What the receiver can require of an attestation ---
	# lacd quotes every register the TPM has; swtpm has 24.
	check "an attestation meets --require pcrs=0-23, and its verdict says so" \
		eval 'attested --nonce "$nonce" --key "$key" --require pcrs=0-23 <"$work/attestation" &&
			grep -q "^{\"valid\":true,.*\"unmet\":\[\]}$" "$work/verdict"'
	check "--require replayed needs --event-log" \
		eval '"$lac_verify" attest --nonce "$nonce" --key "$key" --require replayed <"$work/attestation" >/dev/null 2>&1
			[ $? -eq 2 ]'
	check "a report's requirement is not an attestation's" \
		eval '"$lac_verify" attest --nonce "$nonce" --key "$key" --require iommu <"$work/attestation" >/dev/null 2>&1
			[ $? -eq 2 ]'

	# The same, checked without any of lac's code: the TPM's signature
	# with openssl, and the register values against the kernel's.
	{
		printf '3059301306072a8648ce3d020106082a8648ce3d030107034200'
		field ak "$work/attestation"
	} | xxd -r -p >"$work/ak.der"
	field quote "$work/attestation" | xxd -r -p >"$work/quote"
	der_integer() {
		local value=$1
		while [ "${value:0:2}" = 00 ]; do value=${value:2}; done
		[ $((16#${value:0:1})) -ge 8 ] && value=00$value
		printf '02%02x%s' $((${#value} / 2)) "$value"
	}
	signature=$(field signature "$work/attestation")
	pair=$(der_integer "${signature:0:64}")$(der_integer "${signature:64:64}")
	printf '30%02x%s' $((${#pair} / 2)) "$pair" | xxd -r -p >"$work/signature.der"
	check "openssl accepts the TPM's signature on the quote" \
		openssl dgst -sha256 -verify "$work/ak.der" -keyform DER \
		-signature "$work/signature.der" "$work/quote" >/dev/null
	same=1
	# Not register 10, which IMA extends whenever it measures a file.
	for register in 0 7 23; do
		kernel=$(tr 'A-F' 'a-f' </sys/class/tpm/tpm0/pcr-sha256/$register)
		grep -q "\"$register\":\"$kernel\"" "$work/verdict" || same=0
	done
	check "the attested register values are the ones the kernel shows" [ "$same" -eq 1 ]
	check "an attestation is of version 7" grep -q '"type":"attestation","version":7,' "$work/attestation"
	check "an attestation carries the kernel command line" \
		[ "$(field cmdline "$work/attestation")" = "$(head -c -1 /proc/cmdline | od -An -v -tx1 | tr -d ' \n')" ]

	# The certificates sent apart from it: one piece for each list, an
	# empty one where the machine has none.
	LAC_SOCKET=$socket "$build/lac" run -- "$build/lac" certificates >"$work/certificates" 2>"$work/certificates.err"
	every_list() {
		for list in chain supplied supplied_chain; do
			grep -q "^{\"type\":\"certificates\",\"version\":1,\"list\":\"$list\",\"offset\":0," "$1" || return 1
		done
	}
	check "lac certificates prints a piece of every list ($(cat "$work/certificates.err"))" \
		every_list "$work/certificates"
	check "an attestation verifies with them" \
		eval 'attested --nonce "$nonce" --key "$key" --certificates "$work/certificates" <"$work/attestation" &&
			! grep -q certificates_problem "$work/verdict"'
	check "and the verdict names the lists it was given" \
		grep -q '"certificates_given":\["chain","supplied","supplied_chain"\]' "$work/verdict"
	grep '"list":"chain"' "$work/certificates" >"$work/certificates.chain"
	check "a list not passed on is not named, though the machine sent it empty" \
		eval 'attested --nonce "$nonce" --key "$key" --certificates "$work/certificates.chain" <"$work/attestation" &&
			grep -q "\"certificates_given\":\[\"chain\"\]" "$work/verdict"'
	: >"$work/certificates.none"
	check "an empty --certificates file names none" \
		eval 'attested --nonce "$nonce" --key "$key" --certificates "$work/certificates.none" <"$work/attestation" &&
			grep -q "\"certificates_given\":\[\]" "$work/verdict"'
	check "without --certificates, the verdict does not say" \
		eval 'attested --nonce "$nonce" --key "$key" <"$work/attestation" && ! grep -q certificates_given "$work/verdict"'
	head -n 1 "$work/certificates" | sed 's/"sha256":"0/"sha256":"1/; t; s/"sha256":"./"sha256":"0/' >"$work/certificates.changed"
	tail -n +2 "$work/certificates" >>"$work/certificates.changed"
	check "certificates that do not match their digest are noticed, and the attestation stays valid" \
		eval 'attested --nonce "$nonce" --key "$key" --certificates "$work/certificates.changed" <"$work/attestation" &&
			grep -q "\"certificates_problem\":\"does not match its digest\"" "$work/verdict"'
	ask certificates chain 1 "$work/certificates.bad"
	check "lacd refuses a piece past the end of a list" [ "$asked" = "failed EINVAL" ]
	# A list that changes between its pieces, from a stand-in for lacd:
	# lac fetches it again, and gives up if it keeps changing.
	changing_lac() { # changing_lac <changes>: lac certificates supplied into $work/changing.out
		"$build/changing" "$work/changing.sock" "$1" >"$work/changing.ready" &
		local changing=$!
		wait_for listening "$work/changing.ready"
		LAC_SOCKET=$work/changing.sock "$build/lac" certificates supplied >"$work/changing.out" 2>"$work/changing.err"
		local status=$?
		kill "$changing"
		wait "$changing" 2>/dev/null
		return $status
	}
	check "lac certificates fetches a list again that changed between its pieces" \
		eval 'changing_lac 1 && [ "$(grep -c "\"sha256\":\"1\{64\}\"" "$work/changing.out")" = 2 ] &&
			[ "$(wc -l <"$work/changing.out")" = 2 ]'
	check "and gives up, saying so, if it keeps changing" \
		eval '! changing_lac 100 && [ ! -s "$work/changing.out" ] && grep -q "changed each time" "$work/changing.err"'

	check "an attestation is not valid for another key" \
		eval '! attested --nonce "$nonce" --key "$(new_nonce)$(new_nonce)" <"$work/attestation"'
	check "an attestation is not valid for another nonce" \
		eval '! attested --nonce "$(new_nonce)" --key "$key" <"$work/attestation"'
	sed 's/"pcrs":\["\(.\)/"pcrs":["f/; s/"pcrs":\["ff/"pcrs":["0f/' "$work/attestation" >"$work/changed"
	check "an attestation with a changed register value is rejected" \
		eval '! attested --nonce "$nonce" --key "$key" <"$work/changed" && grep -q "register values do not match" "$work/verdict"'

	ask attest "$(new_nonce)" "$work/too-soon"
	check "lacd does not let the TPM be kept busy" [ "$asked" = "failed EBUSY" ]
	sleep 1.1
	nonce=$(new_nonce)
	ask attest "$nonce" "$work/attestation" || not_ok "fixture: second attest ($asked)"
	check "the TPM's key is the same the next time" \
		attested --nonce "$nonce" --key "$key" --ak "$ak" <"$work/attestation"

	# --- The attestation's checkpoint of the session's log ---
	check "the attestation's checkpoint is of the asking game's session" [ "$(verdict session)" = "$rsession" ]
	checkpoint_last=$(verdict last) checkpoint_chain=$(verdict chain)
	reported_against() { # reported_against <after> <lac-verify report options...>
		local nonce
		nonce=$(new_nonce)
		ask report "$1" "$nonce" "$work/checkpoint.reply" || return 1
		"$lac_verify" report --nonce "$nonce" --after "$1" --key "$key" "${@:2}" \
			<"$work/checkpoint.reply" >"$work/verdict"
	}
	check "a report continues from the attested checkpoint" \
		eval 'reported_against "$checkpoint_last" --chain "$checkpoint_chain" &&
			[ "$(verdict continuous)" = true ]'
	check "records up to the attested checkpoint agree with it" \
		eval 'reported_against $((checkpoint_last - 1)) --checkpoint "$checkpoint_last:$checkpoint_chain" &&
			[ "$(verdict checkpoint)" = true ]'
	check "records that do not agree with the attested checkpoint are rejected" \
		eval '! reported_against $((checkpoint_last - 1)) --checkpoint "$checkpoint_last:$(new_nonce)$(new_nonce)" &&
			grep -q "records do not match the attested checkpoint" "$work/verdict"'

	# While lacd's thread for the TPM waits for the TPM, the rest of lacd
	# answers other requests: a report is sent once that thread is in the
	# middle of a command, and arrives before the attestation does.
	tpm_thread=$(grep -lx lacd-tpm /proc/"$lacd"/task/*/comm | cut -d/ -f5)
	sleep 1.1
	LAC_SOCKET=$socket "$build/lac" run -- bash -c '
		"$1" attest "$2" >"$3/slow.attestation" &
		for _ in $(seq 5000); do
			grep -q "^[01] " "$4" && break
		done
		"$1" report 0 "$5" >"$3/during.report"
		[ -s "$3/slow.attestation" ] || echo first >"$3/order"
		wait' during "$build/lac" "$(new_nonce)" "$work" \
		"/proc/$lacd/task/$tpm_thread/syscall" "$(new_nonce)"
	check "a report is answered while the TPM is busy with an attestation" \
		[ -s "$work/during.report" -a -s "$work/slow.attestation" -a -e "$work/order" ]

	# --- The TPM's endorsement key and its maker's certificate for it ---
	if [ -n "$ek_roots" ]; then
		check "the EK certificate chains to the TPM maker's root" \
			eval 'attested --nonce "$nonce" --key "$key" --ek-roots "$ek_roots" <"$work/attestation" &&
				grep -q "\"ek\":{\"verified\":true," "$work/verdict"'
		grep -o '"ek":{[^}]*}' "$work/verdict" | cut -c1-300
		check "with its authority added to the bundled roots, it verifies, and the bundle is still used" \
			eval 'attested --nonce "$nonce" --key "$key" --ek-roots-add "$ek_roots" <"$work/attestation" &&
				grep -q "\"ek\":{\"verified\":true,.*\"roots_as_of\":\"[0-9-]*\"" "$work/verdict"'
		check "with only the bundled roots, its issuer is unknown, and the attestation stays valid" \
			eval 'attested --nonce "$nonce" --key "$key" <"$work/attestation" &&
				grep -q "\"ek\":{\"verified\":false,\"problem\":\"unknown issuer\"" "$work/verdict"'
		check "a certificate given for another key does not match" \
			eval 'attested --nonce "$nonce" --key "$key" --ek-roots "$ek_roots" \
				--ek-cert "$ek_roots/issuercert.pem" <"$work/attestation" &&
				grep -q "\"problem\":\"key does not match\"" "$work/verdict"'
		# The EKs lacd made are the ones tpm2-tools makes from the same
		# templates (the TCG's), so they are the keys a maker certifies.
		if command -v tpm2_createek >/dev/null; then
			for kind in rsa:L-1 ecc:L-2; do
				tpm2_createek -c "$work/ek.ctx" -G "${kind%:*}" -u "$work/ek.pub" >/dev/null 2>&1 ||
					not_ok "fixture: tpm2_createek -G ${kind%:*}"
				tpm2_flushcontext -t >/dev/null 2>&1
				theirs=$(tail -c +3 "$work/ek.pub" | xxd -p | tr -d '\n')
				ours=$(sed -n "s/.*\"template\":\"${kind#*:}\",\"nv_index\":\"[0-9a-f]*\",\"public\":\"\([0-9a-f]*\)\".*/\1/p" "$work/attestation")
				check "lacd's ${kind#*:} EK is the one tpm2-tools makes" [ -n "$ours" ] && [ "$ours" = "$theirs" ]
			done
		fi
	else
		echo "skipped - the EK certificate (the TPM has none; install swtpm_setup)"
	fi

	# --- Whether the EK certificate was revoked ---
	# An authority made here issues a certificate for lacd's RSA EK, as a
	# maker would, and a revocation list that revokes nothing, then one that
	# revokes it.
	if command -v tpm2_createek >/dev/null; then
		crl=$work/crl
		mkdir -p "$crl/roots" "$crl/lists"
		openssl req -new -x509 -newkey rsa:2048 -nodes -keyout "$crl/ca.key" -subj "/CN=LAC test EK authority" \
			-days 3650 -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
			-out "$crl/roots/ca.pem" 2>/dev/null || not_ok "fixture: openssl req"
		tpm2_createek -c "$work/ek.ctx" -G rsa -u "$crl/ek.pem" -f pem >/dev/null 2>&1 ||
			not_ok "fixture: tpm2_createek -G rsa"
		tpm2_flushcontext -t >/dev/null 2>&1
		openssl x509 -new -force_pubkey "$crl/ek.pem" -subj "/CN=LAC test EK" -CA "$crl/roots/ca.pem" \
			-CAkey "$crl/ca.key" -set_serial 2 -days 3650 -outform DER -out "$crl/ek.der" 2>/dev/null ||
			not_ok "fixture: openssl x509 -new"
		printf '[ca]\ndefault_ca = test\n[test]\ndatabase = %s\ndefault_md = sha256\ndefault_crl_days = 30\n' \
			"$crl/index.txt" >"$crl/ca.cnf"
		make_crl() { # make_crl <file> [<revoked serial in hex>]
			: >"$crl/index.txt"
			[ -n "${2:-}" ] && printf 'R\t491231235959Z\t250101000000Z\t%s\tunknown\t/CN=LAC test EK\n' "$2" >"$crl/index.txt"
			openssl ca -batch -gencrl -config "$crl/ca.cnf" -cert "$crl/roots/ca.pem" -keyfile "$crl/ca.key" \
				-out "$1" 2>/dev/null || not_ok "fixture: openssl ca -gencrl"
		}
		make_crl "$crl/none.crl"
		make_crl "$crl/lists/revoked.crl" 02
		attested_ek() { attested --nonce "$nonce" --key "$key" --ek-roots "$crl/roots" --ek-cert "$crl/ek.der" "$@" <"$work/attestation"; }
		check "without revocation lists, the EK certificate verifies, its revocation unknown" \
			eval 'attested_ek && grep -q "\"ek\":{\"verified\":true,.*\"revocation\":\"unknown\"" "$work/verdict"'
		grep -o '"ek":{[^}]*}' "$work/verdict" | cut -c1-300
		ek_id=$(sed -n 's/.*"id":"spki:\([0-9a-f]*\)".*/\1/p' "$work/verdict")
		spki=$(openssl x509 -in "$crl/ek.der" -inform DER -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d" " -f1)
		check "the EK's id is the SHA-256 of its public key, as openssl makes it from the certificate" \
			eval '[ -n "$ek_id" ] && [ "$ek_id" = "$spki" ]'
		check "with a list from its authority that does not revoke it, it is good" \
			eval 'attested_ek --crl "$crl/none.crl" && grep -q "\"ek\":{\"verified\":true,.*\"revocation\":\"good\"" "$work/verdict"'
		check "with one that revokes it, it is not verified, and the attestation stays valid" \
			eval 'attested_ek --crl "$crl/lists" &&
				grep -q "\"ek\":{\"verified\":false,\"problem\":\"revoked\",.*\"revocation\":\"revoked\"" "$work/verdict"'
		grep -o '"ek":{[^}]*}' "$work/verdict" | cut -c1-300
		attested_ek --crl "$crl/ek.pem" 2>"$work/crl.err"
		status=$?
		check "lac-verify refuses a revocation list it cannot read, with status 2 ($status), naming the file" \
			eval '[ $status -eq 2 ] && [ ! -s "$work/verdict" ] &&
				grep -qx "lac-verify: not a revocation list lac-verify can read: $crl/ek.pem" "$work/crl.err"'
		# The lists are read before the attestation is checked: one that
		# is not valid gets no verdict either.
		attested --nonce "$(new_nonce)" --key "$key" --crl "$crl/ek.pem" <"$work/attestation" 2>"$work/crl.err"
		status=$?
		check "and refuses it so whatever the attestation, before any verdict ($status)" \
			eval '[ $status -eq 2 ] && [ ! -s "$work/verdict" ] &&
				grep -qx "lac-verify: not a revocation list lac-verify can read: $crl/ek.pem" "$work/crl.err"'
		cp "$crl/ek.pem" "$crl/lists/unreadable.crl"
		attested_ek --crl "$crl/lists" 2>"$work/crl.err"
		status=$?
		check "or one in a directory of them, next to one it can ($status)" \
			eval '[ $status -eq 2 ] && grep -qx "lac-verify: not a revocation list lac-verify can read: $crl/lists/unreadable.crl" "$work/crl.err"'
		rm "$crl/lists/unreadable.crl"
		# The same authority added to the bundled roots, not replacing them.
		check "an authority added to the bundled roots verifies the EK certificate, and the bundle is still used" \
			eval 'attested --nonce "$nonce" --key "$key" --ek-roots-add "$crl/roots" --ek-cert "$crl/ek.der" <"$work/attestation" &&
				grep -q "\"ek\":{\"verified\":true,.*\"roots_as_of\":\"[0-9]\{4\}-[0-9][0-9]-[0-9][0-9]\"" "$work/verdict"'
		check "with --ek-roots instead, the bundle is not used" \
			eval 'attested_ek && grep -q "\"ek\":{\"verified\":true," "$work/verdict" && ! grep -q "roots_as_of" "$work/verdict"'
		check "without the authority, the EK certificate's issuer is unknown" \
			eval 'attested --nonce "$nonce" --key "$key" --ek-cert "$crl/ek.der" <"$work/attestation" &&
				grep -q "\"ek\":{\"verified\":false,\"problem\":\"unknown issuer\"" "$work/verdict"'

		# --- EK certificates the machine keeps outside the TPM ---
		# Where lac-ek-fetch puts what a firmware TPM's maker hands out,
		# lacd reads at each attestation, and sends apart from it. The
		# guest's files are an overlay that is thrown away.
		supplied=/var/lib/lac/ek
		mkdir -p "$supplied/chain"
		cp "$crl/ek.der" "$supplied/L-1.der"
		# supplied_attest: an attestation into $work/supplied.attestation,
		# and the certificates sent apart into $work/supplied.certificates.
		supplied_attest() {
			sleep 1
			snonce=$(new_nonce)
			ask attest "$snonce" "$work/supplied.attestation" || return 1
			LAC_SOCKET=$socket "$build/lac" run -- "$build/lac" certificates >"$work/supplied.certificates"
		}
		supplied_attest || not_ok "fixture: attest ($asked)"
		check "lacd sends apart an EK certificate the machine keeps" \
			grep -q "\"list\":\"supplied\",.*\"data\":\"$(xxd -p "$crl/ek.der" | tr -d '\n')\"" "$work/supplied.certificates"
		check "and not in the attestation" eval '! grep -q "$(xxd -p "$crl/ek.der" | tr -d "\n")" "$work/supplied.attestation"'
		check "it is checked as the TPM's own are, and the verdict says where it came from" \
			eval 'attested --nonce "$snonce" --key "$key" --ek-roots "$crl/roots" --certificates "$work/supplied.certificates" \
				<"$work/supplied.attestation" &&
				grep -q "\"ek\":{\"verified\":true,.*\"certificate_from\":\"supplied\"" "$work/verdict"'
		check "and the EK's id is the same as with the certificate from the receiver" \
			grep -q "\"id\":\"spki:$ek_id\"" "$work/verdict"
		grep -o '"ek":{[^}]*}' "$work/verdict" | cut -c1-300
		check "without its authority, it is not verified" \
			eval 'attested --nonce "$snonce" --key "$key" --certificates "$work/supplied.certificates" \
				<"$work/supplied.attestation" && grep -q "\"ek\":{\"verified\":false," "$work/verdict"'
		if [ -n "$ek_roots" ]; then
			# swtpm's own EK certificate, with only its root known: the
			# issuer between them comes from the machine, or from the
			# receiver, and counts as a link.
			mkdir -p "$work/root-only"
			cp "$ek_roots/swtpm-localca-rootca-cert.pem" "$work/root-only/"
			rm -f "$supplied/L-1.der"
			cp "$ek_roots/issuercert.pem" "$work/issuer.pem"
			openssl x509 -in "$work/issuer.pem" -outform DER -out "$supplied/chain/issuer.der" 2>/dev/null ||
				not_ok "fixture: openssl x509"
			supplied_attest || not_ok "fixture: attest ($asked)"
			check "the issuer the machine keeps links the TPM's EK certificate to its root" \
				eval 'attested --nonce "$snonce" --key "$key" --ek-roots "$work/root-only" \
					--certificates "$work/supplied.certificates" <"$work/supplied.attestation" &&
					grep -q "\"ek\":{\"verified\":true,.*\"certificate_from\":\"tpm\"" "$work/verdict"'
			check "so does one the receiver fetched (--ek-chain)" \
				eval 'attested --nonce "$nonce" --key "$key" --ek-roots "$work/root-only" --ek-chain "$work/issuer.pem" <"$work/attestation" &&
					grep -q "\"ek\":{\"verified\":true," "$work/verdict"'
			mkdir -p "$work/whole-chain"
			cp "$ek_roots/swtpm-localca-rootca-cert.pem" "$work/issuer.pem" "$work/whole-chain/"
			check "a root among them is not trusted" \
				eval 'attested --nonce "$nonce" --key "$key" --ek-roots "$crl/roots" --ek-chain "$work/whole-chain" <"$work/attestation" &&
					grep -q "\"ek\":{\"verified\":false,\"problem\":\"unknown issuer\"" "$work/verdict"'
		fi
		rm -rf "$supplied"
	else
		echo "skipped - revocation of the EK certificate (install tpm2-tools)"
	fi

	# --- The TPM's signing key, shown to be in the TPM the EK is ---
	ek_public() {
		sed -n "s/.*\"template\":\"$1\",\"nv_index\":\"[0-9a-f]*\",\"public\":\"\([0-9a-f]*\)\".*/\1/p" "$work/attestation"
	}
	# activate <ak> <ek public>: makes a challenge, has lacd answer it into
	# $work/activation, and leaves the answer to expect in $answer.
	activate() {
		"$lac_verify" challenge --ak "$1" --ek "$2" >"$work/challenge" || return 1
		answer=$(field answer "$work/challenge")
		sleep 1.1 # lacd asks the TPM at most once a second
		ask activate "$(field challenge "$work/challenge")" "$work/activation"
	}
	for template in L-1 L-2 H-3; do
		public=$(ek_public $template)
		if [ -z "$public" ]; then
			echo "skipped - activation with the $template EK (the TPM has no certificate for one)"
			continue
		fi
		activate "$ak" "$public" || not_ok "fixture: activate ($asked)"
		check "the TPM answers a challenge made for its $template EK and its signing key" \
			"$lac_verify" activation --answer "$answer" <"$work/activation"
	done
	sleep 1.1
	LAC_SOCKET=$socket "$build/lac" run -- "$build/lac" activate "$(field challenge "$work/challenge")" \
		>"$work/lac.activation" 2>"$work/lac.activation.err"
	check "lac activate prints lacd's reply ($(cat "$work/lac.activation.err"))" \
		"$lac_verify" activation --answer "$answer" <"$work/lac.activation"
	check "an answer is not taken for another" \
		eval '! "$lac_verify" activation --answer "$(new_nonce)$(new_nonce)" <"$work/activation" >/dev/null'
	# lacd's reply names neither key. The receiver passes the activation the
	# ak and ek.public of the attestation it is about to trust, and the
	# answer says whether its challenge was made for those.
	attested --nonce "$nonce" --key "$key" <"$work/attestation" || not_ok "fixture: attest"
	trusted_public=$(sed -n 's/.*,"public":"\([0-9a-f]*\)","id":"spki:[0-9a-f]*"}.*/\1/p' "$work/verdict")
	trusted_id=$(sed -n 's/.*,"public":"[0-9a-f]*","id":"\(spki:[0-9a-f]*\)"}.*/\1/p' "$work/verdict")
	if [ -n "$trusted_public" ] && [ -n "$trusted_id" ]; then
		activate "$ak" "$trusted_public" || not_ok "fixture: activate ($asked)"
		activated() { "$lac_verify" activation --answer "$answer" "$@" <"$work/activation" >"$work/activated"; }
		check "an activation for the attestation's ak and EK names them, and the EK's id" \
			eval 'activated --ak "$ak" --ek "$trusted_public" &&
				[ "$(cat "$work/activated")" = "{\"valid\":true,\"ak\":\"$ak\",\"ek\":{\"public\":\"$trusted_public\",\"id\":\"$trusted_id\"}}" ]'
		digit=0
		[ "${trusted_public:300:1}" = 0 ] && digit=1
		check "it is not valid for another EK sent with the same ak" \
			eval 'activated --ak "$ak" --ek "${trusted_public:0:300}$digit${trusted_public:301}"; [ $? = 1 ] &&
				grep -q "^{\"valid\":false,\"problem\":\"answer is not for this ak and endorsement key\"}$" "$work/activated"'
		check "nor for another ak with the same EK" \
			eval 'activated --ak "04$(new_nonce)$(new_nonce)$(new_nonce)$(new_nonce)" --ek "$trusted_public"; [ $? = 1 ] &&
				grep -q "\"problem\":\"answer is not for this ak and endorsement key\"" "$work/activated"'
		check "--ak goes with --ek" \
			eval 'activated --ak "$ak" 2>/dev/null; [ $? = 2 ]'
	else
		echo "skipped - activation for an attestation's EK (its verdict names no EK)"
	fi
	# A challenge for another signing key: a software TPM's, say, whose
	# quotes a cheat wants taken for this TPM's.
	activate "04$(new_nonce)$(new_nonce)$(new_nonce)$(new_nonce)" "$(ek_public L-1)"
	check "the TPM refuses a challenge made for a signing key it does not have" [ "$asked" = "failed EKEYREJECTED" ]
	# A challenge for another TPM's EK, which this one cannot decrypt.
	other=$(ek_public L-1)
	digit=0
	[ "${other:300:1}" = 0 ] && digit=1
	activate "$ak" "${other:0:300}$digit${other:301}"
	check "the TPM refuses a challenge made for another TPM's EK" [ "$asked" = "failed EKEYREJECTED" ]

	# --- The event log, replayed against the quote ---
	firmware_log=/sys/kernel/security/tpm0/binary_bios_measurements
	if [ -e "$firmware_log" ]; then
		check "a game fetches the TPM event log" ask eventlog 0 "$work/eventlog.0"
		check "and it is the firmware's, whole" \
			[ "$(field sha256 "$work/eventlog.0")" = "$(sha256 "$firmware_log")" ]
		size=$(sed -n 's/.*"size":\([0-9]*\).*/\1/p' "$work/eventlog.0")
		ask eventlog $((size + 1)) "$work/eventlog.bad"
		check "lacd refuses a piece past the end" [ "$asked" = "failed EINVAL" ]
		LAC_SOCKET=$socket "$build/lac" run -- "$build/lac" eventlog >"$work/eventlog" 2>"$work/eventlog.err"
		check "lac eventlog prints every piece ($(cat "$work/eventlog.err"))" \
			[ "$(grep -c '"type":"event_log"' "$work/eventlog")" -ge 1 ]
		check "the event log replays against the quote" \
			attested --nonce "$nonce" --key "$key" --event-log "$work/eventlog" <"$work/attestation"
		check "and explains the firmware's registers" \
			grep -q '"boot":{"events":[0-9]*,"mismatched":0,"replayed":\[0,1,2,3,4,5,6,7[],]' "$work/verdict"
		unexplained=$(sed -n 's/.*"unexplained":\[\([0-9,]*\)\].*/\1/p' "$work/verdict")
		check "and none of them is unexplained (unexplained: $unexplained)" \
			eval '! echo ",$unexplained," | grep -q ",[0-7],"'
		check "the firmware's registers meet --require replayed" \
			eval 'attested --nonce "$nonce" --key "$key" --event-log "$work/eventlog" --require pcrs,replayed <"$work/attestation" &&
				grep -q "\"unmet\":\[\]}$" "$work/verdict"'
		# Register 23 is quoted, but no log touches it.
		attested --nonce "$nonce" --key "$key" --event-log "$work/eventlog" --require pcrs,replayed=0-7,23 <"$work/attestation"
		status=$?
		check "a register no log replays does not, with exit status 3 ($status), and the attestation stays valid" \
			eval '[ $status -eq 3 ] && grep -q "^{\"valid\":true,.*\"unmet\":\[\"replayed\"\]}$" "$work/verdict"'
		# One hex digit of the log changed in transit.
		line=$(head -n 1 "$work/eventlog")
		data=${line#*'"data":"'}
		digit=0
		[ "${data:200:1}" = 0 ] && digit=1
		{
			printf '%s%s%s\n' "${line%"$data"}" "${data:0:200}" "$digit${data:201}"
			tail -n +2 "$work/eventlog"
		} >"$work/eventlog.changed"
		check "a changed event log is noticed, and the attestation stays valid" \
			eval 'attested --nonce "$nonce" --key "$key" --event-log "$work/eventlog.changed" <"$work/attestation" &&
				grep -q "\"boot\":{\"problem\":\"does not match its digest\"}" "$work/verdict"'
		check "an attestation says how large each event log was" \
			grep -q '"logs":{"firmware":{"size":[0-9]*},"systemd":{"[a-z]*":[^}]*},"ima":{' "$work/attestation"

		# The logs of what was measured after boot: IMA's, which the guest's
		# kernel fills with ima_policy=tcb, and systemd's, which
		# systemd-pcrextend writes as it extends registers 11 and 15.
		has_ima=
		[ -e /sys/kernel/security/ima/binary_runtime_measurements ] && has_ima=1
		pcrextend=/usr/lib/systemd/systemd-pcrextend
		[ -x "$pcrextend" ] || pcrextend=
		# It measures only where the boot was measured from a unified kernel
		# image, unless told otherwise.
		export SYSTEMD_FORCE_MEASURE=1
		attest_again() { # attest_again <nonce> <file>, waiting out lacd's limit
			for _ in 1 2 3 4; do
				ask attest "$1" "$2" && return
				sleep 0.5
			done
			return 1
		}
		replayed() { grep -q "\"replayed\":\[\([0-9]*,\)*$1[],]" "$work/verdict"; }
		if [ -n "$has_ima" ]; then
			check "and that lacd hands out IMA's log, as told to" \
				grep -q '"ima":{"size":[0-9]*}' "$work/attestation"
			attested --nonce "$nonce" --key "$key" --event-log "$work/eventlog" <"$work/attestation"
			check "register 10 replays from IMA's log" replayed 10
		else
			echo "skipped - IMA's log (the guest's kernel has no IMA)"
		fi
		if [ -n "$pcrextend" ]; then
			"$pcrextend" --tpm2-device=/dev/tpmrm0 enter-initrd &&
				"$pcrextend" --tpm2-device=/dev/tpmrm0 --machine-id
			check "systemd-pcrextend extends registers 11 and 15, and logs it" \
				[ -s /run/log/systemd/tpm2-measure.log ]
		else
			echo "skipped - systemd's log (systemd-pcrextend is not installed)"
		fi
		# A quote; then a file and a phase measured after it, and lacd
		# reading the logs on at the next quote, before the game fetches
		# them.
		later_nonce=$(new_nonce)
		attest_again "$later_nonce" "$work/attestation.later" || not_ok "fixture: attest again ($asked)"
		cp /usr/bin/true "$work/measured-later"
		"$work/measured-later"
		[ -n "$pcrextend" ] && "$pcrextend" --tpm2-device=/dev/tpmrm0 ready
		attest_again "$(new_nonce)" "$work/attestation.last" || not_ok "fixture: attest once more ($asked)"
		LAC_SOCKET=$socket "$build/lac" run -- "$build/lac" eventlog >"$work/eventlog.later" 2>/dev/null
		attested --nonce "$later_nonce" --key "$key" --event-log "$work/eventlog.later" <"$work/attestation.later"
		if [ -n "$has_ima" ]; then
			check "register 10 still replays when files were measured between the quote and the fetch" replayed 10
			check "the files the quote covers are listed" grep -q '"path":"boot_aggregate"' "$work/verdict"
			check "and those measured after it are not" eval '! grep -q measured-later "$work/verdict"'
			size_then=$(sed -n 's/.*"ima":{"size":\([0-9]*\)}.*/\1/p' "$work/attestation.later")
			size_now=$(grep '"log":"ima"' "$work/eventlog.later" | tail -n 1 | sed -n 's/.*"size":\([0-9]*\).*/\1/p')
			check "though lacd had read on by then ($size_then, then $size_now bytes)" \
				[ "${size_now:-0}" -gt "${size_then:-0}" ]
		fi
		if [ -n "$pcrextend" ]; then
			check "registers 11 and 15 replay from systemd's log" eval 'replayed 11 && replayed 15'
			check "and what systemd measured is read from it" \
				eval 'grep -q "{\"register\":11,\"type\":\"phase\",\"text\":\"enter-initrd\"}" "$work/verdict" &&
					grep -q "{\"register\":15,\"type\":\"machine-id\",\"text\":\"machine-id:" "$work/verdict"'
			check "except a phase reached after the quote" eval '! grep -q "\"text\":\"ready\"" "$work/verdict"'
		fi

		if [ -n "$has_ima" ]; then
			# A lacd whose owner did not allow IMA's log to be handed out.
			"${as_service[@]}" "$build/lacd" --socket "$work/third.sock" >"$work/lacd.third.jsonl" 2>"$work/third.err" &
			third=$!
			wait_for '"type":"ready"' "$work/lacd.third.jsonl"
			third_key=$(sed -n 's/.*"type":"key","alg":"ed25519","key":"\([0-9a-f]*\)".*/\1/p' "$work/lacd.third.jsonl")
			third_nonce=$(new_nonce)
			LAC_SOCKET=$work/third.sock "$build/lac" run -- sh -c \
				'"$1" attest "$2" >"$3"; "$1" eventlog ima >/dev/null 2>"$4"; "$1" eventlog >"$5" 2>/dev/null' \
				sh "$build/lac" "$third_nonce" "$work/third.attestation" "$work/third.ima.err" "$work/third.eventlog"
			check "without --ima-log, lacd withholds IMA's log" grep -q "withheld" "$work/third.ima.err"
			check "and the attestation says so" grep -q '"ima":{"problem":"withheld"}' "$work/third.attestation"
			check "and register 10 is then unexplained" \
				eval 'attested --nonce "$third_nonce" --key "$third_key" --event-log "$work/third.eventlog" \
					<"$work/third.attestation" && grep -q "\"ima\":{\"problem\":\"withheld\"}" "$work/verdict" &&
					! replayed 10'
			kill "$third"
			wait "$third" 2>/dev/null
		fi
	else
		echo "skipped - the TPM event log (the guest's firmware wrote none)"
	fi

	hwcheck_roots=()
	[ -n "$ek_roots" ] && hwcheck_roots=(--ek-roots "$ek_roots")
	"$build/lac-hwcheck" --save "$work/hwcheck" "${hwcheck_roots[@]}" >"$work/hwcheck.out" 2>&1
	check "lac-hwcheck passes on this TPM" [ $? -eq 0 ]
	check "and saves what it found" [ -s "$work/hwcheck/attestation.json" ]
	check "and times how long the TPM takes to sign" grep -q "^# TPM2_Sign (ECDSA P-256)" "$work/hwcheck.out"
	sed -n '/^not ok/p; /^# registers/p; /^# event log/p; /^# EK/p; /^# TPM maker/p; /^# issued/p; /^# TPM2_Sign/p' "$work/hwcheck.out"
	if [ -n "$ek_roots" ]; then
		check "and the EK certificates" eval 'ls "$work"/hwcheck/ek-*.der >/dev/null 2>&1'
		# The high-range ECC key is made from the right template too: the
		# maker's certificate for it is for the key lacd made.
		check "the H-3 EK certificate is for lacd's H-3 EK" \
			eval 'attested --nonce "$nonce" --key "$key" --ek-roots "$ek_roots" \
				--ek-cert "$work/hwcheck/ek-H-3.der" <"$work/attestation" &&
				grep -q "\"ek\":{\"verified\":true,\"template\":\"H-3\"" "$work/verdict"'
		"$build/lac-hwcheck" --ek-roots "$ek_roots" --ek-cert "$work/hwcheck/ek-H-3.der" >"$work/hwcheck.out" 2>&1
		check "lac-hwcheck checks an EK certificate it is given" \
			eval '[ $? -eq 0 ] && grep -q "^# EK certificate given:" "$work/hwcheck.out"'
		"$build/lac-hwcheck" >"$work/hwcheck.out" 2>&1
		status=$?
		check "lac-hwcheck fails where the EK's maker is not among the bundled ones" \
			eval '[ $status -ne 0 ] && [ "$(grep -c "^not ok" "$work/hwcheck.out")" -eq 1 ] &&
				grep -q "^not ok - the EK certificate chains to a TPM maker" "$work/hwcheck.out"'
	fi

	# --- More certificates than fit in one reply ---
	# Large certificates in many of the TPM's chain indices, more than a
	# reply can hold, as attestations carried them before version 7. A
	# lacd started after they are there reads them; the attestation still
	# fits in a reply, and the chain comes in pieces.
	if command -v tpm2_nvdefine >/dev/null; then
		big=$work/big-chain
		mkdir -p "$big"
		if [ -n "$ek_roots" ]; then
			# swtpm's issuer, between the TPM's EK certificate and its root.
			openssl x509 -in "$ek_roots/issuercert.pem" -outform DER -out "$big/00.der" 2>/dev/null ||
				not_ok "fixture: openssl x509"
		fi
		openssl genrsa -out "$big/key.pem" 4096 2>/dev/null || not_ok "fixture: openssl genrsa"
		filler=$(head -c 400 /dev/zero | tr '\0' x)
		for i in $(seq 10 29); do
			openssl req -new -x509 -key "$big/key.pem" -subj "/CN=LAC test chain certificate $i" -set_serial "$i" \
				-days 3650 -addext "nsComment=$filler" -outform DER -out "$big/$i.der" 2>/dev/null ||
				not_ok "fixture: openssl req"
		done
		index=$((0x01c00100)) chain_bytes=0
		for der in "$big"/*.der; do
			handle=$(printf '0x%08x' "$index")
			size=$(stat -c %s "$der")
			tpm2_nvdefine "$handle" -C o -s "$size" -a "ownerread|ownerwrite|authread|authwrite" >/dev/null 2>&1 &&
				tpm2_nvwrite "$handle" -C o -i "$der" >/dev/null 2>&1 ||
				not_ok "fixture: tpm2_nvdefine/nvwrite $handle ($size bytes)"
			index=$((index + 1)) chain_bytes=$((chain_bytes + size))
		done
		check "the chain indices hold more than a reply can carry in hex ($chain_bytes bytes)" \
			[ $((2 * chain_bytes)) -gt 65536 ]
		"${as_service[@]}" "$build/lacd" --socket "$work/big.sock" >"$work/lacd.big.jsonl" 2>"$work/big.lacd.err" &
		big_lacd=$!
		wait_for '"type":"ready"' "$work/lacd.big.jsonl"
		# Asked before lacd has read the chain (it makes the TPM's keys
		# first), lacd says it is busy rather than that the list is empty.
		LAC_SOCKET=$work/big.sock "$build/lac" run -- "$build/lac" certificates chain >"$work/big.early" 2>&1
		check "lacd does not send the chain as empty before it has read it ($(head -c 100 "$work/big.early"))" \
			eval '! grep -q "\"list\":\"chain\",\"offset\":0,\"size\":0," "$work/big.early"'
		big_key=$(sed -n 's/.*"type":"key","alg":"ed25519","key":"\([0-9a-f]*\)".*/\1/p' "$work/lacd.big.jsonl")
		big_nonce=$(new_nonce)
		LAC_SOCKET=$work/big.sock "$build/lac" run -- sh -c '"$1" attest "$2" >"$3" && "$1" certificates >"$4"' \
			sh "$build/lac" "$big_nonce" "$work/big.attestation" "$work/big.certificates" 2>"$work/big.err"
		check "with them, lac attest gets an attestation ($(cat "$work/big.err"))" [ -s "$work/big.attestation" ]
		check "and it fits in one reply ($(stat -c %s "$work/big.attestation") bytes)" \
			[ -s "$work/big.attestation" -a "$(stat -c %s "$work/big.attestation")" -lt 65536 ]
		check "lac certificates fetches the TPM's chain in more than one piece" \
			[ "$(grep -c '"list":"chain"' "$work/big.certificates")" -gt 1 ]
		check "the attestation verifies, with the certificates" \
			eval 'attested --nonce "$big_nonce" --key "$big_key" --certificates "$work/big.certificates" \
				<"$work/big.attestation" && ! grep -q certificates_problem "$work/verdict"'
		if [ -n "$ek_roots" ]; then
			mkdir -p "$work/big-roots"
			cp "$ek_roots/swtpm-localca-rootca-cert.pem" "$work/big-roots/"
			check "and the issuer among them links the TPM's EK certificate to its root" \
				eval 'attested --nonce "$big_nonce" --key "$big_key" --ek-roots "$work/big-roots" \
					--certificates "$work/big.certificates" <"$work/big.attestation" &&
					grep -q "\"ek\":{\"verified\":true,.*\"certificate_from\":\"tpm\"" "$work/verdict"'
			grep -o '"ek":{[^}]*}' "$work/verdict" | cut -c1-300
			check "without them, it does not" \
				eval 'attested --nonce "$big_nonce" --key "$big_key" --ek-roots "$work/big-roots" \
					<"$work/big.attestation" && grep -q "\"ek\":{\"verified\":false," "$work/verdict"'
		fi
		kill "$big_lacd"
		wait "$big_lacd" 2>/dev/null
		for ((handle = 0x01c00100; handle < index; handle++)); do
			tpm2_nvundefine "$(printf '0x%08x' "$handle")" -C o >/dev/null 2>&1 ||
				not_ok "fixture: tpm2_nvundefine $(printf '0x%08x' "$handle")"
		done
	else
		echo "skipped - a chain larger than a reply (install tpm2-tools)"
	fi

	# --- The TPM's hierarchies with passwords ---
	if command -v tpm2_changeauth >/dev/null; then
		# lacd_with <name> [<credentials directory>]: another lacd, on a
		# socket of its own, as a machine's owner would run it.
		lacd_with() {
			env ${2:+CREDENTIALS_DIRECTORY="$2"} "${as_service[@]}" "$build/lacd" --socket "$work/$1.sock" \
				>"$work/lacd.$1.jsonl" 2>"$work/$1.err" &
			other_lacd=$!
			for _ in $(seq 150); do
				grep -q '"type":"ready"' "$work/lacd.$1.jsonl" 2>/dev/null && break
				sleep 0.1
			done
			other_key=$(sed -n 's/.*"type":"key","alg":"ed25519","key":"\([0-9a-f]*\)".*/\1/p' "$work/lacd.$1.jsonl")
		}
		# other <name> <request...>: has that lacd answer, into $work/<name>.reply.
		other() {
			local name=$1
			shift
			LAC_SOCKET=$work/$name.sock "$build/lac" run -- "$build/lac" "$@" \
				>"$work/$name.reply" 2>"$work/$name.reply.err"
		}
		other_attests() { # other_attests <name>: its attestation verifies
			local nonce
			nonce=$(new_nonce)
			other "$1" attest "$nonce" &&
				attested --nonce "$nonce" --key "$other_key" <"$work/$1.reply" &&
				cp "$work/$1.reply" "$work/$1.attestation"
		}
		other_ek() { # other_ek <name> <template>: the EK's public area in its attestation
			sed -n "s/.*\"template\":\"$2\",\"nv_index\":\"[0-9a-f]*\",\"public\":\"\([0-9a-f]*\)\".*/\1/p" \
				"$work/$1.attestation"
		}
		stop_other() { kill "$other_lacd" 2>/dev/null; wait "$other_lacd" 2>/dev/null; }

		# An EK kept in the TPM, where tpm2-tools and Windows leave it, and
		# where swtpm_setup has already put one when it made the TPM's
		# certificates.
		made_persistent=
		if ! tpm2_readpublic -c 0x81010001 -o "$work/persistent-ek.pub" >/dev/null 2>&1; then
			tpm2_createek -c 0x81010001 -G rsa -u "$work/persistent-ek.pub" >/dev/null 2>&1 ||
				not_ok "fixture: tpm2_createek -c 0x81010001"
			made_persistent=1
		fi
		persistent=$(tail -c +3 "$work/persistent-ek.pub" | od -An -tx1 | tr -d ' \n')
		tpm2_changeauth -c e endorsement-secret || not_ok "fixture: tpm2_changeauth -c e"

		lacd_with endorsement
		check "with an endorsement password, the TPM still vouches for lacd's key" other_attests endorsement
		check "and the attestation carries the EK kept in the TPM" \
			[ -n "$persistent" ] && [ "$(other_ek endorsement L-1)" = "$persistent" ]
		check "and not EKs that the password is wanted for" [ -z "$(other_ek endorsement L-2)" ]
		if [ -n "$ek_roots" ]; then
			check "and the kept EK's certificate" \
				eval 'attested --nonce "$(field nonce "$work/endorsement.attestation")" --key "$other_key" \
					--ek-roots "$ek_roots" <"$work/endorsement.attestation" &&
					grep -q "\"ek\":{\"verified\":true,\"template\":\"L-1\"" "$work/verdict"'
		fi
		other_ak=$(field ak "$work/endorsement.attestation")
		"$lac_verify" challenge --ak "$other_ak" --ek "$persistent" >"$work/challenge"
		sleep 1.1
		other endorsement activate "$(field challenge "$work/challenge")"
		check "lacd says activation wants the endorsement password ($(cat "$work/endorsement.reply.err"))" \
			grep -q "^lac: endorsement auth required" "$work/endorsement.reply.err"
		stop_other
		"$build/lac-hwcheck" >"$work/hwcheck.out" 2>&1
		check "lac-hwcheck says so too" grep -q "endorsement auth required" "$work/hwcheck.out"

		# The machine's owner gives lacd the password.
		mkdir -m 0700 "$work/credentials"
		echo endorsement-secret >"$work/credentials/endorsement-auth"
		lacd_with credential "$work/credentials"
		check "with the endorsement password given, the TPM vouches for lacd's key" other_attests credential
		other_ak=$(field ak "$work/credential.attestation")
		for template in L-1 L-2 H-3; do
			public=$(other_ek credential $template)
			if [ -z "$public" ]; then
				[ "$template" = H-3 ] && [ -z "$ek_roots" ] && continue
				not_ok "with the endorsement password given, lacd makes the $template EK"
				continue
			fi
			"$lac_verify" challenge --ak "$other_ak" --ek "$public" >"$work/challenge"
			answer=$(field answer "$work/challenge")
			sleep 1.1
			other credential activate "$(field challenge "$work/challenge")"
			check "with the endorsement password given, the TPM answers a challenge for its $template EK" \
				"$lac_verify" activation --answer "$answer" <"$work/credential.reply"
		done
		stop_other
		"$build/lac-hwcheck" --endorsement-auth "$work/credentials/endorsement-auth" >"$work/hwcheck.out" 2>&1
		check "lac-hwcheck takes the password too" \
			eval '! grep -q "endorsement auth required" "$work/hwcheck.out" &&
				grep -q "^ok - the TPM answers a challenge made for its L-2 EK" "$work/hwcheck.out"'

		# An owner password as well: no hierarchy is left that lacd may
		# make its signing key under but the null one.
		tpm2_changeauth -c o owner-secret || not_ok "fixture: tpm2_changeauth -c o"
		lacd_with owner
		check "with owner and endorsement passwords, the TPM still vouches for lacd's key" other_attests owner
		stop_other
		"$build/lac-hwcheck" >"$work/hwcheck.out" 2>&1
		check "and its signing key is under the null hierarchy" grep -q "made under the null hierarchy" "$work/hwcheck.out"

		if [ -n "$made_persistent" ]; then
			tpm2_evictcontrol -C o -P owner-secret -c 0x81010001 >/dev/null 2>&1 ||
				not_ok "fixture: tpm2_evictcontrol -c 0x81010001"
		fi
		tpm2_changeauth -c o -p owner-secret && tpm2_changeauth -c e -p endorsement-secret ||
			not_ok "fixture: clearing the hierarchy passwords"
	else
		echo "skipped - TPM hierarchies with passwords (needs tpm2-tools)"
	fi
else
	echo "skipped - TPM attestation (the guest has no TPM; install swtpm)"
fi
kill "$REPORTER_PID" 2>/dev/null

# --- Games started through the launcher ---

# Where the launcher and what it starts look for lacd.
export LAC_SOCKET=$socket
lac=$build/lac
session_of() { # session_of <pid>: the session that process registered as
	sed -n "s/.*\"type\":\"session\",\"session\":\([0-9]*\),\"tgid\":$1,.*/\1/p" "$events" | tail -n 1
}
connect_event() { # connect_event <session> <listener pid> <actor's session> [<socket type>]
	echo "\"kind\":\"connect\",\"session\":$1,\"listener_tgid\":$2,\"actor_session\":$3,\"socket_type\":\"${4:-stream}\",.*\"actor_comm\":\"poke\"}"
}

# What a game under Wine looks like from outside: a launcher that turns into
# what starts everything else, part of which is a server the rest talks to.
"$lac" run -- bash -c '
	"$1/server" "$2/served.sock" >"$2/server.out" &
	until grep -q "^listening" "$2/server.out" 2>/dev/null; do sleep 0.05; done
	"$1/poke" connect "$2/served.sock"
	echo connected >"$2/inside.out"
	wait' launcher "$build" "$work" 2>"$work/launcher.err" &
launcher=$!
wait_for '^connected' "$work/inside.out" || not_ok "fixture: server under the launcher"
server=$(sed -n 's/^listening pid=//p' "$work/server.out")
lsession=$(session_of "$launcher")
check "the launcher registers and becomes the command" [ -n "$lsession" ]
check "the program the launcher became is reported with its hash" \
	wait_for "\"type\":\"mapping\",\"session\":$lsession,\"tgid\":$launcher,\"path\":\"[^\"]*/bash\",.*\"sha256\":\"$(sha256 "$(command -v bash)")\""
reported "what the command starts is in the session" "$lsession" "$server" vmread
sleep 0.3
if seen "\"kind\":\"connect\",\"session\":$lsession,"; then
	not_ok "a connection from inside the session is not reported"
else
	ok "a connection from inside the session is not reported"
fi
"$build/poke" connect "$work/served.sock" || not_ok "fixture: poke connect"
check "a process from outside connecting to a game's socket is reported" \
	wait_for "$(connect_event "$lsession" "$server" 0)"
check "a process connecting again is not reported again" \
	[ "$(count "$(connect_event "$lsession" "$server" 0)")" -eq 1 ]
"$lac" run -- "$build/poke" connect "$work/served.sock" || not_ok "fixture: poke connect from a session"
check "a connection from another session says which" \
	wait_for "$(connect_event "$lsession" "$server" '[1-9][0-9]*')"

# A game that was listening before it registered, as one that builds in the
# client library can be.
"$build/server" "$work/early.sock" "$socket" >"$work/early.out" 2>"$work/early.err" &
early=$!
wait_for '^registered' "$work/early.out" || not_ok "fixture: server that registers ($(cat "$work/early.err"))"
esession=$(sed -n 's/^registered session=//p' "$work/early.out")
"$build/poke" connect "$work/early.sock" || not_ok "fixture: poke connect to the early server"
check "a connection to a socket that listened before its game registered is reported" \
	wait_for "$(connect_event "$esession" "$early" 0)"
"$lac" run -- "$build/poke" connect "$work/early.sock" || not_ok "fixture: poke connect from a session"
check "and one to it from another session says which" \
	wait_for "$(connect_event "$esession" "$early" '[1-9][0-9]*')"
kill "$early"

# A game's server that takes datagrams.
"$lac" run -- bash -c '
	"$1/server" dgram "$2/datagrams.sock" >"$2/datagrams.out" &
	until grep -q "^listening" "$2/datagrams.out" 2>/dev/null; do sleep 0.05; done
	"$1/poke" send "$2/datagrams.sock"
	echo sent >"$2/sent.out"
	wait' datagrams "$build" "$work" 2>/dev/null &
dlauncher=$!
wait_for '^sent' "$work/sent.out" || not_ok "fixture: datagram server under the launcher"
dserver=$(sed -n 's/^listening pid=//p' "$work/datagrams.out")
dsession=$(session_of "$dlauncher")
sleep 0.3
if seen "\"kind\":\"connect\",\"session\":$dsession,"; then
	not_ok "datagrams from inside the session are not reported"
else
	ok "datagrams from inside the session are not reported"
fi
"$build/poke" send "$work/datagrams.sock" || not_ok "fixture: poke send"
check "a process from outside sending datagrams to a game's socket is reported" \
	wait_for "$(connect_event "$dsession" "$dserver" 0 dgram)"
check "a process that sent two is reported once" \
	[ "$(count "$(connect_event "$dsession" "$dserver" 0 dgram)")" -eq 1 ]
kill "$dlauncher" "$dserver" 2>/dev/null

# A server outside any session that a game connects to, as a Wine server
# does that was running before the game started.
connect_out() { # connect_out <session> <listener pid> <listener's program>
	echo "\"kind\":\"connect_out\",\"session\":$1,\"listener_tgid\":$2,\"listener_session\":0,\"socket_type\":\"stream\",\"listener_start_ns\":[0-9]*,\"listener_comm\":\"$3\",.*\"actor_comm\":\"poke\"}"
}
"$build/server" "$work/outside.sock" >"$work/outside.out" &
outside=$!
wait_for '^listening' "$work/outside.out" || not_ok "fixture: server outside any session"
"$lac" run -- "$build/poke" connect "$work/outside.sock" &
outward=$!
wait "$outward" || not_ok "fixture: poke connect from a session to the outside"
osession=$(session_of "$outward")
check "a game connecting to a socket that a process outside its session listens on is reported" \
	wait_for "$(connect_out "$osession" "$outside" server)"
check "once, though it connected twice" [ "$(count "$(connect_out "$osession" "$outside" server)")" -eq 1 ]
check "the listening process is named and hashed" \
	wait_for "\"type\":\"actor\",\"tgid\":$outside,.*\"exe\":\"[^\"]*/server\",\"sha256\":\"$(sha256 "$build/server")\""
if seen "\"kind\":\"connect_out\",\"session\":$lsession,"; then
	not_ok "a game connecting to a server inside its session is not reported"
else
	ok "a game connecting to a server inside its session is not reported"
fi
kill "$outside"

# A Wine server left over from the last launch, which exits by itself
# shortly, and one that stays.
cp "$(command -v sleep)" "$work/wineserver"
"$work/wineserver" 1 &
leftover=$!
"$lac" run -- sh -c '[ ! -e "/proc/$1" ] && echo gone >"$2"' waiting "$leftover" "$work/leftover.out" \
	2>"$work/leftover.err"
check "lac run waits for a wineserver left over from an earlier launch to exit" \
	grep -qx gone "$work/leftover.out"
"$work/wineserver" 30 &
kept=$!
started=$(date +%s%N)
"$lac" run -- true 2>"$work/kept.err"
waited=$((($(date +%s%N) - started) / 1000000))
check "but not for long, if one stays ($waited ms)" [ "$waited" -ge 3500 -a "$waited" -lt 10000 ]
check "and says so" grep -q "is still running; starting all the same" "$work/kept.err"
kill "$kept"

LAC_SOCKET=$work/nowhere.sock "$build/lac" run -- sh -c 'exit 7' 2>"$work/unregistered.err"
check "without lacd the launcher still starts the command" \
	[ $? -eq 7 -a -s "$work/unregistered.err" ]
LAC_SOCKET=$work/nowhere.sock "$build/lac" run --require -- sh -c 'exit 7' 2>/dev/null
check "unless told that the command needs lacd" [ $? -eq 125 ]
"$lac" report 0 "$(new_nonce)" >"$work/stranger" 2>"$work/stranger.err"
check "the launcher gets a process outside a session no report" \
	[ $? -eq 1 -a ! -s "$work/stranger" -a "$(cat "$work/stranger.err")" = "lac: not registered" ]

# --- Games under Wine ---

# A Windows program started through the launcher by the machine's own Wine,
# as Steam starts a game through Proton, without the container. It fetches
# its report by running the Linux lac, as a game under Wine can.
if ! command -v wine >/dev/null || ! command -v wineserver >/dev/null; then
	echo "skipped - games under Wine (Wine is not installed)"
elif [ ! -e "$build/wingame.exe" ]; then
	echo "skipped - games under Wine (no Windows program; install a MinGW cross compiler and run make)"
else
	wine_env=(env WINEPREFIX="$work/wine" WINEDEBUG=-all WINEDLLOVERRIDES=mscoree,mshtml=)
	windows_path() { echo "Z:$(realpath "$1" | tr / '\\')"; }
	# hashed <session> <regular expression>: waits for a mapping record of
	# the session whose path matches, and that has the file's hash.
	hashed() {
		local record path
		for _ in $(seq 40); do
			while read -r record; do
				path=$(sed 's/.*"path":"\([^"]*\)".*/\1/' <<<"$record")
				[[ $path =~ $2 ]] || continue
				[[ $record == *"\"sha256\":\"$(sha256 "$path")\""* ]] && return 0
			done < <(grep "\"type\":\"mapping\",\"session\":$1," "$events")
			sleep 0.1
		done
		return 1
	}

	# Wine sets up its prefix first, and its server has exited before the
	# launcher starts: setting up is not part of starting a game, and a
	# server that is already running is not part of the session. The
	# prefix holds copies of Wine's DLLs, more than the guest's /tmp has
	# room for, so it gets a file system of its own.
	mkdir "$work/wine"
	mount -t tmpfs -o size=3G lac-wine "$work/wine"
	"${wine_env[@]}" wine wineboot --init >"$work/wineboot.out" 2>&1
	"${wine_env[@]}" wineserver --wait

	nonce=$(new_nonce)
	"$lac" run -- "${wine_env[@]}" wine "$build/wingame.exe" "$(windows_path "$build/lac")" \
		"$nonce" "$(windows_path "$work/wine.report")" >"$work/wine.out" 2>"$work/wine.err" &
	wine_launcher=$!
	for _ in $(seq 600); do
		grep -q '^fetched' "$work/wine.out" 2>/dev/null && break
		sleep 0.1
	done
	wsession=$(session_of "$wine_launcher")
	"$lac_verify" report --nonce "$nonce" <"$work/wine.report" >"$work/verdict" 2>/dev/null
	check "a Windows program under Wine fetches a report of the launcher's session" \
		[ $? -eq 0 -a -n "$wsession" -a "$(verdict session)" = "$wsession" ]
	[ -s "$work/wine.report" ] || { cat "$work/wine.err"; tail -n 20 "$work/wineboot.out"; }

	check "the Windows program is reported with its hash" hashed "$wsession" '/wingame\.exe$'
	wingame=$(sed -n "s/.*\"type\":\"mapping\",\"session\":$wsession,\"tgid\":\([0-9]*\),\"path\":\"[^\"]*\/wingame\.exe\".*/\1/p" "$events" | head -n 1)
	reported "the Windows program's process is in the session" "$wsession" "${wingame:-0}" vmread
	wineserver=$(pgrep -x 'wineserver(64)?' | head -n 1)
	reported "Wine's server is in the session" "$wsession" "${wineserver:-0}" vmread
	check "Wine's server is reported with its hash" hashed "$wsession" '/wineserver(64)?$'
	check "Wine's loader is reported with its hash" hashed "$wsession" '/wine(64)?(-preloader)?$'
	check "Wine's Linux libraries are reported with their hashes" hashed "$wsession" '/ntdll\.so$'
	check "Wine's Windows libraries are reported with their hashes" hashed "$wsession" '/kernelbase\.dll$'

	"${wine_env[@]}" wineserver --kill
	wait "$wine_launcher" 2>/dev/null
	"${wine_env[@]}" wineserver --wait
	umount "$work/wine"
fi

# --- Games in containers ---

# A container as the Steam Linux Runtime makes them, but with process ids
# of its own as well: what is inside sees other numbers than lacd does.
if command -v bwrap >/dev/null; then
	box() {
		bwrap --unshare-pid --unshare-ipc --dev-bind / / --proc /proc \
			--tmpfs /run --ro-bind "${socket%/*}" "${socket%/*}" "$@"
	}

	nonce=$(new_nonce)
	"$lac" run -- bwrap --unshare-pid --unshare-ipc --dev-bind / / --proc /proc \
		--tmpfs /run --ro-bind "${socket%/*}" "${socket%/*}" \
		bash -c '
			"$1/lac" report 0 "$3" >"$2/boxed.report" 2>"$2/boxed.err"
			echo "fetched pid=$$" >"$2/boxed.out"
			exec sleep 301' boxed "$build" "$work" "$nonce" &
	boxed=$!
	wait_for '^fetched' "$work/boxed.out" || not_ok "fixture: container under the launcher ($(cat "$work/boxed.err" 2>/dev/null))"
	bsession=$(session_of "$boxed")
	"$lac_verify" report --nonce "$nonce" <"$work/boxed.report" >"$work/verdict"
	check "a game in a container fetches a report of the launcher's session" \
		[ $? -eq 0 -a -n "$bsession" -a "$(verdict session)" = "$bsession" ]
	inner=$(pgrep -n -x -f 'sleep 301')
	check "inside the container the process has another id" \
		[ -n "$inner" -a "$(sed -n 's/^fetched pid=//p' "$work/boxed.out")" != "$inner" ]
	reported "a process inside the container is covered" "$bsession" "$inner" vmread
	kill "$boxed" "$inner" 2>/dev/null

	# Without the launcher: the game registers from inside.
	sleep 5 | box "$build/reporter" "$socket" >"$work/boxed-reporter.out" 2>&1 &
	wait_for '^session=' "$work/boxed-reporter.out" || not_ok "fixture: reporter in a container"
	inner=$(pgrep -n -x reporter)
	check "a game registering inside a container is known by its real process id" \
		[ -n "$inner" -a "$(session_of "$inner")" = "$(sed -n 's/^session=\([0-9]*\) .*/\1/p' "$work/boxed-reporter.out")" ]
	check "which is not the one it has inside" \
		[ "$(sed -n 's/.* pid=//p' "$work/boxed-reporter.out")" != "$inner" ]
	kill "$inner" 2>/dev/null
else
	echo "skipped - games in containers (bwrap is not installed)"
fi

# The real thing: the container Steam runs games and Proton in. It shows a
# game only part of the machine's files, and lacd's socket is not among them
# unless the launcher asks for it.
if [ -n "$steam_runtime" ]; then
	export HOME=/root XDG_RUNTIME_DIR=/run/user/0 PRESSURE_VESSEL_VARIABLE_DIR=$work/pressure-vessel
	mkdir -p "$XDG_RUNTIME_DIR" "$PRESSURE_VESSEL_VARIABLE_DIR"
	cp "$build/lac" "$work/lac"

	nonce=$(new_nonce)
	"$lac" run -- "$steam_runtime/run" -- sh -c '
		"$1/lac" report 0 "$2" >"$1/steam.report" 2>"$1/steam.err"
		echo "$$" >"$1/steam.pid"' steam "$work" "$nonce" >"$work/steam.out" 2>&1 &
	steam=$!
	wait "$steam"
	"$lac_verify" report --nonce "$nonce" <"$work/steam.report" >"$work/verdict"
	check "a game in the Steam Linux Runtime fetches a report of the launcher's session" \
		[ $? -eq 0 -a "$(verdict session)" = "$(session_of "$steam")" ]
	[ -s "$work/steam.report" ] || { cat "$work/steam.err"; grep -v ' W: ' "$work/steam.out" | tail -n 20; }

	"$steam_runtime/run" -- "$work/lac" report 0 "$nonce" >/dev/null 2>"$work/steam.err"
	check "which it could not reach had the launcher not asked the runtime to show it" \
		grep -qx "lac: lacd is not running" "$work/steam.err"
else
	echo "skipped - games in the Steam Linux Runtime (none found)"
fi

# --- Steam as a Flatpak ---

# A sandbox like the Steam Flatpak's: the machine's /run, /usr/local, home
# and /tmp are not in it, only a directory of Steam's own, which stands for
# ~/.var/app/com.valvesoftware.Steam. With --override, lacd's socket is
# shown read-only at its own path, as "flatpak override
# --filesystem=/run/lac:ro" has Flatpak do.
if command -v bwrap >/dev/null; then
	app=$work/var-app
	mkdir -p "$app/game"
	cp "$build/lac" "$app/lac"
	cp "$build/lac" "$app/game/lac"
	flatpak_box() { # flatpak_box [--override] <command...>
		local share=()
		if [ "$1" = --override ]; then
			share=(--ro-bind "${socket%/*}" "${socket%/*}")
			shift
		fi
		bwrap --unshare-pid --unshare-ipc --dev-bind / / --proc /proc \
			--tmpfs /run --tmpfs /usr/local --tmpfs /home --tmpfs /tmp \
			--bind "$app" "$app" "${share[@]}" --chdir "$app" "$@"
	}

	flatpak_box "$app/lac" report 0 "$(new_nonce)" >/dev/null 2>"$work/flatpak.err"
	check "in a Flatpak-like sandbox lacd cannot be reached without the override" \
		grep -qx "lac: lacd is not running" "$work/flatpak.err"

	nonce=$(new_nonce)
	flatpak_box --override "$app/lac" run -- sh -c '"$1" report 0 "$2" >"$3/flatpak.report"' \
		game "$app/lac" "$nonce" "$app" 2>"$work/flatpak.err"
	"$lac_verify" report --nonce "$nonce" <"$app/flatpak.report" >"$work/verdict" 2>/dev/null
	verified=$?
	fsession=$(verdict session)
	check "with it, lac copied where the sandbox sees it runs a game that gets a report that verifies" \
		[ "$verified" -eq 0 -a -n "$fsession" ]
	[ -s "$app/flatpak.report" ] || cat "$work/flatpak.err"

	# The Steam Linux Runtime under Flatpak does not start the game itself:
	# pressure-vessel asks flatpak-portal, a service outside the sandbox, to
	# start it in a new one, and waits for it. This stands in for the portal,
	# started outside any session, as flatpak-portal is.
	mkfifo "$app/portal"
	(while read -r script <"$app/portal"; do flatpak_box --override sh "$script" & done) &
	portal=$!
	through_portal() { # through_portal <script>: as pressure-vessel would
		flatpak_box --override "$app/lac" run -- sh -c '
			echo "$1" >"$2/portal"
			for _ in $(seq 100); do [ -e "$1.done" ] && exit 0; sleep 0.1; done
			exit 1' pressure-vessel "$1" "$app"
	}

	nonce=$(new_nonce)
	cat >"$app/proton.sh" <<-SCRIPT
		"$app/lac" report 0 $nonce >"$app/proton.report" 2>"$app/proton.err"
		touch "$app/proton.sh.done"
	SCRIPT
	through_portal "$app/proton.sh"
	check "a game started through flatpak-portal is not in the session lac run made" \
		grep -qx "lac: not registered" "$app/proton.err"

	nonce=$(new_nonce)
	cat >"$app/native.sh" <<-SCRIPT
		"$app/game/lac" run -- sh -c '"$app/game/lac" report 0 $nonce >"$app/native.report"'
		touch "$app/native.sh.done"
	SCRIPT
	through_portal "$app/native.sh"
	"$lac_verify" report --nonce "$nonce" <"$app/native.report" >"$work/verdict" 2>/dev/null
	verified=$?
	nsession=$(verdict session)
	check "a game there that starts itself through its own lac gets a report that verifies" \
		[ "$verified" -eq 0 -a -n "$nsession" -a "$nsession" != "$fsession" ]
	kill "$portal" 2>/dev/null
else
	echo "skipped - Steam as a Flatpak (bwrap is not installed)"
fi

# Any local process may register, so lacd bounds how many sessions it keeps,
# and how many of them one user may have. The users here have nothing but a
# uid, and reach the socket and the programs through a directory of their own.
quota=$(mktemp -d)
cp "$build/reporter" "$build/lac" "$quota/"
chmod 755 "$quota" "$(dirname "$socket")"
mkfifo "$work/hold"
exec {hold}<>"$work/hold"
as_user() { # as_user <uid> <command...>
	local uid=$1
	shift
	setpriv --reuid "$uid" --regid "$uid" --clear-groups "$@"
}
held=()
hold_sessions() { # hold_sessions <uid> <how many>: registers and stays
	local i
	for i in $(seq "$2"); do
		as_user "$1" "$quota/reporter" "$socket" <"$work/hold" >"$work/held.$1.$i" 2>&1 &
		held+=("$!")
	done
}
held_by() { cat "$work/held.$1".* 2>/dev/null | grep -c -- "$2"; } # held_by <uid> <pattern>
held_answered() { # held_answered <uid>...: waits until every one of them has registered or not
	local uid answered want
	for _ in $(seq 100); do
		answered=0 want=0
		for uid in "$@"; do
			answered=$((answered + $(held_by "$uid" '^session=\|lac_register:')))
			want=$((want + $(ls "$work/held.$uid".* | wc -l)))
		done
		[ "$answered" -eq "$want" ] && return 0
		sleep 0.1
	done
	return 1
}
# One user tries to take every session.
hold_sessions 60001 40
held_answered 60001 || not_ok "fixture: 40 registrations of one user"
check "a user may have 8 sessions ($(held_by 60001 '^session=') registered, $(held_by 60001 'EDQUOT') refused as over quota)" \
	[ "$(held_by 60001 '^session=')" -eq 8 -a "$(held_by 60001 'lac_register: EDQUOT')" -eq 32 ]
as_user 60001 "$quota/reporter" "$socket" </dev/null >/dev/null 2>"$work/ninth.err"
check "and not one more ($(cat "$work/ninth.err"))" \
	grep -qx "reporter: lac_register: EDQUOT" "$work/ninth.err"
as_user 60001 "$quota/lac" run -- sh -c 'exit 7' 2>"$work/ninth-run.err"
check "lac run says so and starts the command all the same" \
	[ $? -eq 7 -a "$(cat "$work/ninth-run.err")" = "lac: not registered: too many sessions for this user; starting sh all the same" ]
as_user 60001 "$quota/lac" run --require -- sh -c 'exit 7' 2>"$work/ninth-require.err"
check "and with --require does not start it" \
	[ $? -eq 125 -a "$(cat "$work/ninth-require.err")" = "lac: not registered: too many sessions for this user" ]
as_user 60002 "$quota/reporter" "$socket" </dev/null >"$work/other.out" 2>"$work/other.err"
check "another user still registers after one tried to take every session ($(cat "$work/other.err"))" \
	grep -q '^session=[0-9]* ' "$work/other.out"
# In a user namespace of their own, as newuidmap makes one, a user has the
# many uids /etc/subuid gives them, each of which the socket reports as it
# is. Their sessions count against the user who owns the namespace all the
# same. The guest's newuidmap does not have its capability, which is kept in
# a file attribute its filesystem leaves out, so a copy that has it is put
# in its place.
if command -v newuidmap setcap >/dev/null; then
	echo "lacns:x:60011:60011::/:/sbin/nologin" >>/etc/passwd
	echo "lacns:200000:65536" >>/etc/subuid
	cp "$(command -v newuidmap)" "$work/newuidmap"
	setcap cap_setuid=ep "$work/newuidmap" && mount --bind "$work/newuidmap" "$(command -v newuidmap)" ||
		not_ok "fixture: newuidmap with its capability"
	nsheld=()
	for inside in $(seq 12); do
		as_user 60011 unshare --user --map-users=auto --setuid "$inside" "$quota/reporter" "$socket" \
			<"$work/hold" >"$work/held.60011.$inside" 2>&1 &
		nsheld+=("$!")
	done
	held_answered 60011 || not_ok "fixture: 12 registrations of one user in namespaces of their own"
	uids=$(grep -o '"type":"session","session":[0-9]*,"tgid":[0-9]*,"uid":2000[0-9][0-9],"role":"game"' "$events" |
		sed 's/.*"uid":\([0-9]*\).*/\1/' | sort -u | wc -l)
	check "a user has 8 sessions in all under the uids of their namespaces ($(held_by 60011 '^session=') registered as $uids uids, $(held_by 60011 'EDQUOT') refused as over quota)" \
		[ "$(held_by 60011 '^session=')" -eq 8 -a "$uids" -eq 8 -a "$(held_by 60011 'lac_register: EDQUOT')" -eq 4 ]
	as_user 60012 "$quota/reporter" "$socket" </dev/null >"$work/other-ns.out" 2>"$work/other-ns.err"
	check "and another user still registers ($(cat "$work/other-ns.err"))" \
		grep -q '^session=[0-9]* ' "$work/other-ns.out"
	kill "${nsheld[@]}" 2>/dev/null
	wait "${nsheld[@]}" 2>/dev/null
	# Their sessions end before the users below ask for theirs.
	for nspid in "${nsheld[@]}"; do
		grep -q "\"tgid\":$nspid,\"uid\":2000" "$events" &&
			{ wait_for "\"change\":\"exit\",\"tgid\":$nspid," || not_ok "fixture: session of process $nspid ends"; }
	done
	umount "$(command -v newuidmap)"
else
	echo "skipped - sessions in user namespaces (needs newuidmap and setcap)"
fi
# Eight more users want 64 more, which is more than lacd has left.
crowd=$(seq 60003 60010)
for uid in $crowd; do
	hold_sessions "$uid" 8
done
held_answered $crowd || not_ok "fixture: 64 registrations of eight users"
admitted=0 refused=0
for uid in $crowd; do
	admitted=$((admitted + $(held_by "$uid" '^session=')))
	refused=$((refused + $(held_by "$uid" 'lac_register: EUSERS')))
done
check "the number of sessions is bounded ($admitted admitted, $refused refused)" \
	[ "$admitted" -gt 40 -a "$admitted" -le 56 -a "$refused" -gt 0 -a $((admitted + refused)) -eq 64 ]
kill "${held[@]}" 2>/dev/null
wait "${held[@]}" 2>/dev/null
exec {hold}>&-
chmod 700 "$(dirname "$socket")"
rm -rf "$quota"

# Idle connections must not keep a game from registering, and neither must
# the sessions of the processes above, which have ended.
"$build/poke" idle "$socket" >"$work/idle.out" 2>"$work/idle.err" &
idle=$!
if wait_for '^idle' "$work/idle.out"; then
	"$build/game" "$socket" >"$work/game2.out" 2>"$work/game2.err" &
	game2=$!
	check "a game registers while 200 idle connections are open" wait_for '^session=[0-9]* ' "$work/game2.out"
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

# --- Slow work while events keep coming ---

# A game maps a large file, as large as lacd hashes, and then starts
# processes as fast as it can, each start and end an event. Neither the
# events nor the heartbeats may wait for the hash.
truncate -s 4G "$work/large"
beats_before=$(count '"type":"heartbeat"')
dropped_before=$(grep '"type":"heartbeat"' "$events" | tail -n 1 | sed 's/.*"dropped":\([0-9]*\).*/\1/')
"$lac" run -- bash -c '
	"$1/poke" mapexec "$2/large" >"$2/large.out" &
	mapper=$!
	until grep -q "^mapped" "$2/large.out" 2>/dev/null; do sleep 0.01; done
	# lacd looks at the mappings 50 ms after it hears of them.
	sleep 0.1
	burst=()
	for _ in 1 2 3 4 5 6 7 8; do
		"$1/poke" forks 5000 &
		burst+=("$!")
	done
	wait "${burst[@]}"
	kill "$mapper"' burst "$build" "$work"
beats_after=$(count '"type":"heartbeat"')
for _ in $(seq 30); do
	[ "$(count '"type":"heartbeat"')" -gt "$beats_after" ] && break
	sleep 0.1
done
check "a large file mapped executable is hashed" \
	wait_for "\"type\":\"mapping\",.*\"path\":\"[^\"]*/large\",.*\"sha256\":\"$(sha256 "$work/large")\""
dropped=$(grep '"type":"heartbeat"' "$events" | tail -n 1 | sed 's/.*"dropped":\([0-9]*\).*/\1/')
check "no event is dropped while it is hashed (dropped: ${dropped_before:-unknown} before, ${dropped:-unknown} after)" \
	[ -n "$dropped" -a "$dropped" = "$dropped_before" ]
gap=$(grep '"type":"heartbeat"' "$events" | tail -n +"$beats_before" | sed 's/.*"uptime_ns":\([0-9]*\).*/\1/' |
	awk 'NR > 1 && $1 - prev > most { most = $1 - prev } { prev = $1 } END { print int(most / 1000000) }')
check "heartbeats keep their interval meanwhile (longest gap: $gap ms)" [ "$gap" -lt 1300 ]
rm -f "$work/large"

# --- lac's own eBPF objects ---

# Everything above was lacd at work, using its own maps and programs, and
# none of it is anything to report.
check "lacd's own use of its maps and programs is not reported" eval '! seen "\"kind\":\"bpf_access\""'

bpf_access() { # bpf_access <object> <id> <name> <access> <actor pid> [<writable>]
	echo "\"kind\":\"bpf_access\",\"object\":\"$1\",\"id\":$2,\"name\":\"$3\",\"access\":\"$4\",\"writable\":${6:-[a-z]*},\"actor_tgid\":$5,"
}
# The ids of lacd's maps and links, from its descriptors, which root can read
# without asking the kernel for the objects themselves.
own_ids() { cat /proc/"$lacd"/fdinfo/* 2>/dev/null | sed -n "s/^$1:[[:space:]]*//p" | sort -un; }

# Root asking for lacd's maps by id, as "bpftool map show" does for each.
config_id=
for id in $(own_ids map_id); do
	bpftool map show id "$id" >"$work/bpftool.out" 2>&1 &
	shower=$!
	wait "$shower"
	if grep -q ' name lac_config ' "$work/bpftool.out"; then
		config_id=$id config_shower=$shower
	elif grep -q ' name counters ' "$work/bpftool.out"; then
		counters_id=$id
	elif grep -q ' name events ' "$work/bpftool.out"; then
		events_id=$id
	fi
done
if [ -n "$config_id" ] && [ -n "${counters_id:-}" ] && [ -n "${events_id:-}" ]; then
	check "a process asking for one of lacd's maps by its id is reported, and the map named" \
		wait_for "$(bpf_access map "$config_id" lac_config open "$config_shower")"

	bpftool map dump id "$counters_id" >/dev/null &
	dumper=$!
	wait "$dumper"
	check "reading a map's entries is reported" wait_for "$(bpf_access map "$counters_id" counters read "$dumper")"
	check "once for each process, though it read every entry" \
		[ "$(count "$(bpf_access map "$counters_id" counters read "$dumper")")" -eq 1 ]

	# What lac_config already holds, written over it: what root would do
	# to pass for lacd, without changing anything here.
	uprobe_type=$(cat /sys/bus/event_source/devices/uprobe/type 2>/dev/null || echo 0)
	le32() { echo "$(($1 & 255)) $(($1 >> 8 & 255)) $(($1 >> 16 & 255)) $(($1 >> 24 & 255))"; }
	# shellcheck disable=SC2046
	bpftool map update id "$config_id" key 0 0 0 0 value $(le32 "$lacd") $(le32 "$uprobe_type") &
	writer=$!
	wait "$writer" || not_ok "fixture: bpftool map update"
	check "changing a map is reported" wait_for "$(bpf_access map "$config_id" lac_config write "$writer")"
	check "and so is the descriptor that can change it" \
		wait_for "\"kind\":\"bpf_access\",\"object\":\"map\",\"id\":$config_id,\"name\":\"lac_config\",\"access\":\"open\",\"writable\":true,\"actor_tgid\":$writer,"

	reader=$("$build/poke" mapread "$config_id" | sed -n 's/^reader=//p')
	check "a process reading a map through a descriptor it inherited is reported" \
		wait_for "$(bpf_access map "$config_id" lac_config read "${reader:-none}")"
	check "though it never asked for one" eval '! seen "$(bpf_access map "$config_id" lac_config open "${reader:-none}")"'
	# bpftool loads a program of its own, and so gets an actor record anyway;
	# this process does nothing else lac reports.
	check "it is named and hashed" \
		wait_for "\"type\":\"actor\",\"tgid\":${reader:-none},.*\"exe\":\"[^\"]*/poke\",\"sha256\":\"$(sha256 "$build/poke")\""

	# A map pinned where any root process can take it, and taken from
	# there; and next to it a map of root's own, which is nobody's business.
	bpffs=$work/bpffs
	mkdir -p "$bpffs" && mount -t bpf bpf "$bpffs" || not_ok "fixture: mount bpffs"
	bpftool map pin id "$config_id" "$bpffs/config" || not_ok "fixture: bpftool map pin"
	bpftool map dump pinned "$bpffs/config" >/dev/null &
	pinned=$!
	wait "$pinned"
	check "taking one of lacd's maps from where it was pinned is reported" \
		wait_for "$(bpf_access map "$config_id" lac_config open "$pinned")"
	bpftool map create "$bpffs/other" type array key 4 value 4 entries 1 name other ||
		not_ok "fixture: bpftool map create"
	bpftool map update pinned "$bpffs/other" key 0 0 0 0 value 1 0 0 0 &
	other=$!
	wait "$other"
	other_id=$(bpftool map show pinned "$bpffs/other" | sed -n 's/^\([0-9]*\):.*/\1/p')
	bpftool map dump id "$other_id" >/dev/null &
	other_by_id=$!
	wait "$other_by_id"
	sleep 0.3
	check "a map that is not lacd's is not reported, by id or pinned" \
		eval '! seen "\"kind\":\"bpf_access\",.*\"actor_tgid\":\($other\|$other_by_id\),"'

	# Through a descriptor it inherited: asking the kernel about the map,
	# binding it to a program, pinning it. The first pin is where the map
	# is pinned already, which the kernel refuses.
	used=$("$build/poke" mapuse "$config_id" "$bpffs/config")
	user=$(echo "$used" | sed -n 's/^reader=\([0-9]*\) .*/\1/p')
	check "asking the kernel about a map through an inherited descriptor is reported" \
		wait_for "$(bpf_access map "$config_id" lac_config info "${user:-none}")"
	check "and so is binding it to a program" \
		wait_for "$(bpf_access map "$config_id" lac_config bind "${user:-none}")"
	check "a pin the kernel refused is not reported ($used)" \
		eval '[ "${used##* pin=}" = EEXIST ] && ! seen "$(bpf_access map "$config_id" lac_config pin "${user:-none}")"'
	used=$("$build/poke" mapuse "$config_id" "$bpffs/again")
	user=$(echo "$used" | sed -n 's/^reader=\([0-9]*\) .*/\1/p')
	check "one it carried out is ($used)" \
		wait_for "$(bpf_access map "$config_id" lac_config pin "${user:-none}")"
	umount "$bpffs"

	# Read-only first, as "bpftool map show" asks for a map, then to change
	# it. The change tried through the read-only descriptor is refused.
	"$build/poke" mapopen "$counters_id" &
	opener=$!
	wait "$opener" || not_ok "fixture: poke mapopen"
	check "a process asking for a map read-only is reported so" \
		wait_for "$(bpf_access map "$counters_id" counters open "$opener" false)"
	check "and again once it asks for it to change it" \
		wait_for "$(bpf_access map "$counters_id" counters open "$opener" true)"
	check "a change the kernel refused is not reported" \
		eval '! seen "$(bpf_access map "$counters_id" counters write "$opener")"'

	# The ring buffer's first page holds how far lacd has read; a process
	# that can write it can make lacd skip events.
	refused=$("$build/poke" mapmmap "$events_id" whole | sed -n 's/^mapper=//p')
	mapper=$("$build/poke" mapmmap "$events_id" page | sed -n 's/^mapper=//p')
	check "mapping the ring buffer's first page writable is reported, through an inherited descriptor too" \
		wait_for "$(bpf_access map "$events_id" events mmap "${mapper:-none}" true)"
	# Its first record, so the actor record comes with it.
	check "with the program that did it" \
		wait_for "\"type\":\"actor\",\"tgid\":${mapper:-none},.*\"exe\":\"[^\"]*/poke\",\"sha256\":\"$(sha256 "$build/poke")\""
	check "a mapping the kernel refused is not reported" \
		eval '[ -n "$refused" ] && ! seen "$(bpf_access map "$events_id" events mmap "$refused")"'

	# The same through lacd's own descriptor, taken from lacd.
	events_fd=$(grep -l "^map_id:[[:space:]]*$events_id\$" /proc/"$lacd"/fdinfo/* | head -n 1)
	"$build/poke" getfd "$lacd" "${events_fd##*/}" &
	thief=$!
	wait "$thief" || not_ok "fixture: poke getfd"
	check "a process mapping the ring buffer through lacd's descriptor is reported" \
		wait_for "$(bpf_access map "$events_id" events mmap "$thief" true)"
	check "and taking the descriptor from lacd, as an access to lacd" \
		wait_for "\"access\":\"attach\",\"mode\":[0-9]*,\"session\":1,\"target_tgid\":$lacd,\"actor_session\":0,\"actor_tgid\":$thief,"
else
	not_ok "fixture: find lacd's maps lac_config, counters and events (${config_id:-none}, ${counters_id:-none}, ${events_id:-none})"
fi

link_id=$(own_ids link_id | head -n 1)
bpftool link show id "$link_id" >/dev/null &
linker=$!
wait "$linker"
check "a process asking for one of lacd's links by its id is reported" \
	wait_for "$(bpf_access link "$link_id" 'lac_[a-z_]*' open "$linker")"
# Any user may ask; only one with CAP_SYS_ADMIN gets the link.
refused=$(setpriv --reuid 65534 --regid 65534 --clear-groups "$build/poke" linkget "$link_id")
allowed=$("$build/poke" linkget "$link_id")
check "a user without the capability is refused the link ($refused)" [ "${refused##* result=}" = EPERM ]
check "root is not ($allowed), and is reported" \
	wait_for "$(bpf_access link "$link_id" 'lac_[a-z_]*' open "$(echo "$allowed" | sed -n 's/^pid=\([0-9]*\) .*/\1/p')")"
check "the refused attempt is not reported" \
	eval '! seen "\"kind\":\"bpf_access\",.*\"actor_tgid\":$(echo "$refused" | sed -n "s/^pid=\([0-9]*\) .*/\1/p"),"'
# The same user in a user namespace of its own, where it has every
# capability; the kernel asks for CAP_SYS_ADMIN in the first one, and
# refuses. The user then uses the capability in its own namespace, on the
# same thread, which must not be taken for the kernel letting it have the
# link.
inns=$(setpriv --reuid 65534 --regid 65534 --clear-groups "$build/poke" linkget "$link_id" userns)
inns_pid=$(echo "$inns" | sed -n 's/^pid=\([0-9]*\) .*/\1/p')
check "a user in a user namespace of its own is refused the link, and can use CAP_SYS_ADMIN there ($inns)" \
	eval '[ "$(echo "$inns" | sed -n "s/.* result=\([^ ]*\) .*/\1/p")" = EPERM ] && [ "${inns##* hostname=}" = ok ]'
sleep 0.3
check "and is not reported" eval '! seen "\"kind\":\"bpf_access\",.*\"actor_tgid\":${inns_pid:-none},"'

# Others reading lacd's list of modules while lacd does: four processes, on
# a link each, through lacd's own program, which they find by asking for
# each program by its id. Each of their lists must have every module once,
# and lacd, which compares its own with the other lists meanwhile, must find
# nothing amiss (checked below, with the rest).
"$build/poke" modlist 4 25 2>"$work/modlist.err" &
modlist=$!
if wait "$modlist"; then
	ok "readers of lacd's list of modules at the same time each get every module once"
else
	not_ok "readers of lacd's list of modules at the same time each get every module once"
	head -n 5 "$work/modlist.err"
fi
check "asking for lacd's programs by their ids is reported" \
	wait_for "$(bpf_access prog '[0-9]*' lac_dump_modules open "$modlist")"
check "all of this was by the processes above, not by lacd" \
	eval '! grep "\"kind\":\"bpf_access\"" "$events" | grep -qv "\"actor_comm\":\"\(bpftool\|poke\)\""'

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

# --- A disagreement between lists, reported without waiting a heartbeat ---

# A module kept out of one list, as something hiding it would: its directory
# under /sys/module covered by an empty one. With heartbeats three seconds
# apart, the first heartbeat after finds it, lacd looks again a second later,
# and reports it then, two seconds before the next heartbeat would have.
insmod "$modules/dummy.ko.xz" || not_ok "fixture: insmod dummy.ko.xz"
recheck=$work/lacd.recheck.jsonl
"${as_service[@]}" "$build/lacd" --socket "$(dirname "$socket")/recheck.sock" --heartbeat 3 \
	>"$recheck" 2>"$work/recheck.err" &
recheck_lacd=$!
hidden='"type":"mismatch","check":"module","problem":"not_in_sysfs","name":"dummy"'
if wait_for '"type":"heartbeat","count":1,' "$recheck" && mount -t tmpfs hidden /sys/module/dummy; then
	for _ in $(seq 80); do
		grep -q -- "$hidden" "$recheck" && break
		sleep 0.1
	done
	if grep -q -- "$hidden" "$recheck"; then
		if grep -q '"type":"heartbeat","count":3,' "$recheck"; then
			not_ok "a lasting disagreement is reported before the next heartbeat"
		else
			ok "a lasting disagreement is reported before the next heartbeat"
		fi
		check "but not when it is first found" \
			grep -q '"type":"heartbeat","count":2,.*"mismatches":0}' "$recheck"
		wait_for '"type":"heartbeat","count":3,' "$recheck"
		check "and once" [ "$(grep -c -- "$hidden" "$recheck")" -eq 1 ]
	else
		not_ok "a lasting disagreement is reported"
		cat "$work/recheck.err"
	fi
	umount /sys/module/dummy
else
	not_ok "test setup: hide a module from /sys/module"
fi
kill "$recheck_lacd" 2>/dev/null
wait "$recheck_lacd" 2>/dev/null
rmmod dummy
wait "$lacd" 2>/dev/null

# --- A receiver that keeps state, across a restart of lacd ---

# lacd starts again, with a new key, and the reporter registers with it.
"${as_service[@]}" "$build/lacd" --socket "$socket" --heartbeat 1 >"$work/lacd.restarted.jsonl" 2>"$work/restarted.err" &
lacd=$!
wait_for '"type":"ready"' "$work/lacd.restarted.jsonl" || not_ok "fixture: lacd started again"
new_key=$(sed -n 's/.*"type":"key","alg":"ed25519","key":"\([0-9a-f]*\)".*/\1/p' "$work/lacd.restarted.jsonl")
coproc REPORTER { "$build/reporter" "$socket" 2>"$work/reporter.err"; }
read -r -t 4 line <&"${REPORTER[0]}" || not_ok "fixture: the reporter registers again"
rpid=$(tr ' ' '\n' <<<"$line" | sed -n 's/^pid=\([0-9]*\)$/\1/p')

check "lacd states its heartbeat interval" \
	wait_for '"type":"heartbeat","count":1,"uptime_ns":[0-9]*,"interval_s":1,' "$work/lacd.restarted.jsonl"
# A game whose lacd restarted has to register again, and asks from the start.
request || not_ok "fixture: lac-verify nonce"
ask report 0 "$snonce" "$work/reply" || not_ok "fixture: report from lacd started again ($asked)"
check "with --state, a reply from a restarted lacd is valid from its start and named a restart" \
	eval 'stateful report <"$work/reply" &&
		grep -q "^{\"valid\":true,.*\"restarted\":{\"previous_key\":\"$key\",\"key\":\"$new_key\"}" "$work/verdict"'
replies=0
check "with --state, later replies continue it" fetch_all
check "and need no --after, --key or --chain" [ "$key" = "$new_key" ]

ask report "$after" "$(new_nonce)" "$work/reply" || not_ok "fixture: report"
check "with --state, a reply to a nonce lac-verify did not hand out is rejected" \
	eval '! stateful report <"$work/reply" && grep -q "\"problem\":\"nonce not issued\"" "$work/verdict"'
request && ask report "$request_after" "$snonce" "$work/reply" || not_ok "fixture: report"
stateful report <"$work/reply" || not_ok "fixture: a stateful report"
check "with --state, the same reply again is rejected" \
	eval '! stateful report <"$work/reply" && grep -q "\"valid\":false" "$work/verdict"'

# require_heartbeat <expected exit status>: fetches what is new and checks
# it with --require heartbeat.
require_heartbeat() {
	request && ask report "$request_after" "$snonce" "$work/reply" || return 1
	stateful report --require heartbeat <"$work/reply"
	[ $? = "$1" ] && [ "$(verdict valid)" = true ]
}
# Not at once: lacd is slow to start its heartbeats while it has the TPM
# make its keys.
wait_for '"type":"heartbeat","count":3,' "$work/lacd.restarted.jsonl"
check "heartbeats that keep coming meet --require heartbeat" require_heartbeat 0
check "and the verdict says what they were" \
	grep -q '"heartbeat":{"count":[3-9],"interval_s":1,"gap":0,"longest_ms":[0-9]*,"seconds_since":[0-2],"dropped":0}' "$work/verdict"
# lacd held up for longer than two of its intervals, and let go again.
kill -STOP "$lacd"
sleep 3.5
kill -CONT "$lacd"
sleep 0.5
check "heartbeats that stopped for a while do not meet --require heartbeat" require_heartbeat 3
check "and the verdict names it, and says how far apart they came" \
	grep -q '"heartbeat":{"count":[0-9]*,"interval_s":1,"gap":0,"longest_ms":[3-9][0-9][0-9][0-9],.*"unmet":\["heartbeat"\]}$' "$work/verdict"
grep -o '"heartbeat":{[^}]*}' "$work/verdict"
sleep 1.1
check "and once they come again, it is met again" require_heartbeat 0

# require_all <requirement>: fetches until the receiver has every record,
# checking each reply with --require <requirement>, and leaves their exit
# statuses in $statuses.
require_all() {
	statuses=
	for _ in $(seq 50); do
		request && ask report "$request_after" "$snonce" "$work/reply" || return 1
		stateful report --require "$1" <"$work/reply"
		statuses="$statuses $?"
		[ "$(verdict valid)" = true ] || return 1
		[ "$(verdict last)" = "$(verdict latest)" ] && return 0
	done
	return 1
}
met_in_all() { [ -n "$statuses" ] && [ -z "${statuses//[ 0]/}" ]; }
check "heartbeats that count no dropped events meet --require no-drops" eval 'require_all no-drops && met_in_all'
# Events that come while lacd is held up fill the kernel side's buffer, and
# the ones after are dropped. Opening the game's memory is reported every
# time.
kill -STOP "$lacd"
for _ in $(seq 20000); do : <"/proc/$rpid/mem"; done 2>/dev/null
kill -CONT "$lacd"
check "events that came while lacd was held up are dropped, and the next heartbeat counts them" \
	wait_for '"type":"heartbeat",.*"dropped":[1-9]' "$work/lacd.restarted.jsonl"
check "the reply with that heartbeat does not meet --require no-drops" \
	eval 'require_all no-drops && [[ $statuses == *3* ]]'
check "and the verdict says how many were dropped" grep -q '"seconds_since":[0-9]*,"dropped":[1-9][0-9]*}' "$work/verdict"
grep -o '"heartbeat":{[^}]*}' "$work/verdict"
after_drops=$(verdict last)
sleep 1.1
check "a later heartbeat that counts no more meets it again" eval 'require_all no-drops && met_in_all'
nonce=$(new_nonce)
ask report "$after_drops" "$nonce" "$work/reply" || not_ok "fixture: report"
check "without a state, a reply whose heartbeat counts a drop since lacd started does not meet it" \
	eval '"$lac_verify" report --nonce "$nonce" --after "$after_drops" --require no-drops <"$work/reply" >"$work/verdict"
		[ $? = 3 ] && grep -q "\"unmet\":\[\"no-drops\"\]}$" "$work/verdict"'

if [ -e /dev/tpmrm0 ]; then
	request || not_ok "fixture: lac-verify nonce"
	ask attest "$snonce" "$work/state.attestation" || not_ok "fixture: attest ($asked)"
	# A source that cannot be read stops lac-verify before it looks at the
	# attestation, and before it touches the state: the nonce is not used.
	printf 'not a revocation list\n' >"$work/junk.crl"
	cp "$state" "$work/state.before"
	stateful attest --crl "$work/junk.crl" <"$work/state.attestation" 2>"$work/crl.err"
	status=$?
	check "with --state, a revocation list it cannot read gets status 2 ($status), no verdict, and the state is as it was" \
		eval '[ $status -eq 2 ] && [ ! -s "$work/verdict" ] && cmp -s "$state" "$work/state.before"'
	stateful attest --nonce "$(new_nonce)" --crl "$work/junk.crl" <"$work/state.attestation" 2>"$work/crl.err"
	status=$?
	check "and so does an attestation that is not valid ($status)" \
		eval '[ $status -eq 2 ] && [ ! -s "$work/verdict" ] && cmp -s "$state" "$work/state.before"'
	check "with --state, an attestation of the state's key and nonce verifies" \
		eval 'stateful attest <"$work/state.attestation" &&
			grep -q "\"activated\":false,\"checkpoint\":\"[a-z]*\"}$" "$work/verdict"'
	attested_checkpoint=$(sed -n '1s/.*"checkpoint":"\([a-z]*\)"}$/\1/p' "$work/verdict")
	check "the same attestation again is rejected: its nonce was used" \
		eval '! stateful attest <"$work/state.attestation" && grep -q "\"problem\":\"nonce already used\"" "$work/verdict"'
	# Its checkpoint is of the last record fetched, or of one after, which
	# the state keeps for the reports to come.
	reaches_checkpoint() {
		for _ in 1 2 3 4 5; do
			request && ask report "$request_after" "$snonce" "$work/reply" || return 1
			stateful report <"$work/reply" || return 1
			[ "$(verdict checkpoint)" = true ] && return 0
		done
		return 1
	}
	case $attested_checkpoint in
	agreed) check "with --state, the attestation's checkpoint agrees with the reports" true ;;
	pending) check "with --state, the reports after the attestation reach its checkpoint and agree with it" reaches_checkpoint ;;
	*) not_ok "with --state, the attestation's checkpoint is agreed or kept (it is ${attested_checkpoint:-missing})" ;;
	esac
	stateful challenge || not_ok "fixture: lac-verify challenge --state"
	check "with --state, the answer to a challenge stays with lac-verify" \
		eval '! grep -q answer "$work/verdict"'
	sleep 1.1
	ask activate "$(sed -n 's/.*"challenge":"\([0-9a-f]*\)".*/\1/p' "$work/verdict")" "$work/state.activation" ||
		not_ok "fixture: activate ($asked)"
	check "with --state, lacd's answer to the state's challenge is accepted" \
		stateful activation <"$work/state.activation"
	check "and the same answer is not taken twice" \
		eval '! stateful activation <"$work/state.activation"'
	sleep 1.1
	request && ask attest "$snonce" "$work/state.attestation" || not_ok "fixture: attest ($asked)"
	check "and the next attestation says that its TPM key answered a challenge" \
		eval 'stateful attest --require pcrs=0-23 <"$work/state.attestation" &&
			grep -q "\"activated\":true,\"previous\":{\"reset_count\":" "$work/verdict"'
	check "with --state, --require is taken as without" grep -q '"checkpoint":"[a-z]*","unmet":\[\]}$' "$work/verdict"
fi
kill "$REPORTER_PID" "$lacd" 2>/dev/null
wait "$lacd" 2>/dev/null

# Calls at the same time on one state take turns: each nonce handed out is
# in the state afterwards.
pids=()
for i in $(seq 20); do
	"$lac_verify" nonce --state "$work/concurrent.state" >"$work/concurrent.$i" &
	pids+=($!)
done
wait "${pids[@]}"
handed_out=$(sed -n 's/.*"nonce":"\([0-9a-f]*\)".*/\1/p' "$work"/concurrent.[0-9]* | sort -u)
kept=$(grep -o '"nonce":"[0-9a-f]*"' "$work/concurrent.state" | sed 's/.*:"\(.*\)"/\1/' | sort -u)
check "twenty calls at once on one state lose nothing ($(echo "$kept" | grep -c .) of 20 kept)" \
	eval '[ "$(echo "$handed_out" | grep -c .)" = 20 ] && [ "$handed_out" = "$kept" ]'

# lac-verify writes its state into the state's directory and nowhere else:
# a link where the new state is written is replaced, not written through,
# and a state that is a link is refused.
echo elsewhere >"$work/elsewhere"
ln -s "$work/elsewhere" "$work/linked.state.tmp"
check "a link left where the new state is written is not written through" \
	eval '"$lac_verify" nonce --state "$work/linked.state" >/dev/null &&
		[ "$(cat "$work/elsewhere")" = elsewhere ] && [ ! -L "$work/linked.state" ] &&
		[ ! -e "$work/linked.state.tmp" ] && grep -q "\"nonces\":\[{" "$work/linked.state"'
ln -s "$work/elsewhere" "$work/link.state"
"$lac_verify" nonce --state "$work/link.state" >/dev/null 2>&1
status=$?
check "a state that is a link is refused (status $status)" \
	eval '[ "$status" = 2 ] && [ "$(cat "$work/elsewhere")" = elsewhere ]'

# --- lacd in its SELinux domain ---

# The machine's policy with lac's module in it (make selinux-check), loaded
# here, where no policy was loaded before. SELinux refuses nothing in this
# guest but logs what it would refuse, and that is what is looked at: lacd
# is run in the module's domain, does its work, and may not have needed
# anything the module does not allow.
#
# Not everything it logs counts. The guest's files have no labels
# ("virtiofs_t", and "tmpfs_t" for what this script made), so the module's
# rules about files are not put to the test, and neither is being started by
# systemd: here it is this script ("kernel_t"), which also hands lacd the
# guest's console without meaning to.
policy=$(ls "$build"/selinux/policy.* 2>/dev/null | head -n 1)
if [ -z "$policy" ] || ! command -v load_policy runcon restorecon >/dev/null; then
	echo "skipped - lacd in its SELinux domain (needs make selinux-check and the SELinux tools)"
else
	selinux=/etc/selinux/$(sed -n 's/^SELINUXTYPE=//p' /etc/selinux/config)
	mountpoint -q /sys/fs/selinux || mount -t selinuxfs selinuxfs /sys/fs/selinux
	cp "$policy" "$selinux/policy/$(basename "$policy")"
	load_policy
	check "the machine's policy loads with the module in it" \
		[ $? -eq 0 -a "$(cat /sys/fs/selinux/enforce)" = 0 ]
	# Devices get their labels from udev, which is not running here.
	restorecon /dev/null
	[ -e /dev/tpmrm0 ] && restorecon /dev/tpmrm0
	# Without a daemon to take them, the kernel prints only so many of
	# SELinux's messages in a row unless told not to hold back.
	echo 0 >/proc/sys/kernel/printk_ratelimit
	echo "lac test: in the domain" >/dev/kmsg

	# Its socket is where it is on a real machine, in a directory that
	# has the label the module's file contexts give it there.
	unset LAC_SOCKET
	mkdir -p /run/lac
	chcon system_u:object_r:lacd_var_run_t:s0 /run/lac

	# systemd's log, if the tests above made one, labelled as it would be.
	systemd_log=/run/log/systemd/tpm2-measure.log
	[ -e "$systemd_log" ] && chcon system_u:object_r:syslogd_var_run_t:s0 "$systemd_log"

	confined=$work/lacd.confined.jsonl
	"${as_service[@]}" runcon system_u:system_r:lacd_t:s0 \
		"$build/lacd" --heartbeat 1 --ima-log >"$confined" 2>"$work/confined.err" &
	lacd=$!
	check "lacd starts in its domain" wait_for '"type":"ready"' "$confined"
	check "and is in it" \
		[ "$(tr -d '\0' <"/proc/$lacd/attr/current")" = system_u:system_r:lacd_t:s0 ]

	nonce=$(new_nonce)
	"$lac" run -- sh -c '"$1" report 0 "$2" >"$3.part" && mv "$3.part" "$3"; exec sleep 302' \
		confined "$lac" "$nonce" "$work/confined.report" &
	cgame=$!
	for _ in $(seq 40); do
		[ -e "$work/confined.report" ] && break
		sleep 0.1
	done
	"$lac_verify" report --nonce "$nonce" <"$work/confined.report" >"$work/verdict"
	check "in its domain: a game registers and its report verifies" [ $? -eq 0 ]
	csession=$(verdict session) key=$(verdict key)
	# lacd counts a game in a user namespace against the user who owns it,
	# and finds that user by looking at the namespaces, here two deep.
	nsbin=$(mktemp -d)
	chmod 755 "$nsbin"
	cp "$lac" "$nsbin/"
	unshare --user --map-root-user unshare --user --map-root-user \
		"$nsbin/lac" run --require -- true 2>"$work/confined-userns.err"
	check "in its domain: a game in a user namespace registers ($(cat "$work/confined-userns.err"))" [ $? -eq 0 ]
	rm -rf "$nsbin"
	check "in its domain: lacd hashes what the game runs" \
		wait_for "\"type\":\"mapping\",\"session\":$csession,\"tgid\":$cgame,\"path\":\"[^\"]*/sleep\",.*\"sha256\":\"$(sha256 "$(command -v sleep)")\"" "$confined"
	"$build/poke" vmread "$cgame" linger &
	check "in its domain: access to the game is reported" \
		wait_for "\"access\":\"attach\",\"mode\":[0-9]*,\"session\":$csession,\"target_tgid\":$cgame,.*\"actor_comm\":\"poke\"}" "$confined"
	check "in its domain: lacd hashes the program that did it" \
		wait_for "\"type\":\"actor\",\"tgid\":$!,.*\"exe\":\"[^\"]*/poke\",\"sha256\":\"$(sha256 "$build/poke")\"" "$confined"
	wait "$!"
	if [ -e /dev/tpmrm0 ]; then
		nonce=$(new_nonce)
		"$lac" run -- "$lac" attest "$nonce" >"$work/confined.attestation" 2>"$work/confined.attest.err"
		"$lac_verify" attest --nonce "$nonce" --key "$key" <"$work/confined.attestation" >"$work/verdict"
		check "in its domain: the TPM vouches for lacd's key" [ $? -eq 0 ]
		if [ -e /sys/kernel/security/tpm0/binary_bios_measurements ]; then
			"$lac" run -- "$lac" eventlog >"$work/confined.eventlog" 2>"$work/confined.eventlog.err"
			"$lac_verify" attest --nonce "$nonce" --key "$key" --event-log "$work/confined.eventlog" \
				<"$work/confined.attestation" >"$work/verdict"
			check "in its domain: lacd reads the TPM event log ($(cat "$work/confined.eventlog.err"))" \
				grep -q '"replayed":\[0,' "$work/verdict"
			if [ -e /sys/kernel/security/ima/binary_runtime_measurements ]; then
				check "in its domain: lacd reads IMA's log" grep -q '"ima":{"entries":' "$work/verdict"
			fi
			if [ -e "$systemd_log" ]; then
				check "in its domain: lacd reads systemd's log" grep -q '"systemd":{"records":' "$work/verdict"
			fi
		fi
	fi
	check "in its domain: lacd's test of its own hooks passes" \
		wait_for '"type":"heartbeat","count":3,.*"hooks_silent":\[\],.*"links_lost":\[\],"links_left_out":\[[^]]*\],"processes_checked":true,"modules_checked":true,"mismatches":0}' "$confined"
	kill "$cgame" "$lacd" 2>/dev/null
	wait "$lacd" 2>/dev/null

	dmesg | sed -n '/lac test: in the domain/,$p' |
		grep 'avc: .*scontext=system_u:system_r:lacd_t:' | grep -v 'path="/dev/vport' >"$work/avc"
	sed 's/.*avc:  denied  \({[^}]*}\).*tcontext=[^:]*:[^:]*:\([^:]*\):.* tclass=\([a-z_0-9]*\).*/\3 \1 on \2/' "$work/avc" |
		sort | uniq -c >"$work/avc.summary"
	logged=$(dmesg | grep -c 'avc: ')
	if [ "$logged" -eq 0 ]; then
		not_ok "test setup: SELinux logs nothing in this guest"
	fi
	if grep -qv ' on \(virtiofs_t\|tmpfs_t\|kernel_t\)$' "$work/avc.summary"; then
		not_ok "in its domain: lacd needs nothing the module does not allow"
	else
		ok "in its domain: lacd needs nothing the module does not allow"
	fi
	echo "--- what SELinux would have refused lacd ($(wc -l <"$work/avc") of the $logged lines it logged) ---"
	cat "$work/avc.summary"
fi

# --- A module the readable lists leave out ---

# Taken out of /proc/modules and /sys/module, as a module that hides itself
# from what users can read would be. The kernel's symbol table still has it,
# and lacd compares with that.
modprobe ipvlan || not_ok "fixture: modprobe ipvlan"
grep -v '^ipvlan ' /proc/modules >"$work/modules"
hidden_lacd=
if mount --bind "$work/modules" /proc/modules && mount -t tmpfs hidden /sys/module/ipvlan; then
	"$build/lacd" --socket "$(dirname "$socket")/hidden.sock" --heartbeat 1 >"$work/lacd.hidden.jsonl" 2>"$work/hidden.err" &
	hidden_lacd=$!
	check "a module missing from /proc/modules is found through the kernel's symbols" \
		wait_for '"type":"mismatch","check":"module","problem":"not_in_proc_modules","name":"ipvlan"}' "$work/lacd.hidden.jsonl"
	check "and so is one missing from /sys/module" \
		wait_for '"type":"mismatch","check":"module","problem":"not_in_sysfs","name":"ipvlan"}' "$work/lacd.hidden.jsonl"
	check "the kernel's symbols list every module the other lists do" \
		eval '! grep -q "\"problem\":\"not_in_kernel_list\"" "$work/lacd.hidden.jsonl"'
else
	not_ok "test setup: hide a module from /proc/modules and /sys/module"
fi
[ -n "$hidden_lacd" ] && kill "$hidden_lacd"
umount /sys/module/ipvlan /proc/modules 2>/dev/null

# --- A report made once, dropped because the buffer was full ---

# With a lacd of its own, stopped, a game fills the kernel side's buffer with
# its processes starting and ending, and a process looks at it, which is
# reported once for each pair of processes. That report is dropped. Once
# lacd reads again, the same process looking again is reported.
full=$work/lacd.full.jsonl
"${as_service[@]}" "$build/lacd" --socket "$(dirname "$socket")/full.sock" --heartbeat 1 \
	>"$full" 2>"$work/full.err" &
full_lacd=$!
wait_for '"type":"ready"' "$full" || not_ok "fixture: lacd for a full buffer"
LAC_SOCKET=$(dirname "$socket")/full.sock "$lac" run -- sh -c '
	echo $$ >"$1"
	until [ -e "$2" ]; do sleep 0.05; done
	"$3/poke" forks 30000
	: >"$4"
	exec sleep 300' flooder "$work/flooder.pid" "$work/flood" "$build" "$work/flooded" &
flooder_run=$!
wait_for . "$work/flooder.pid" || not_ok "fixture: a game to fill the buffer"
flooder=$(cat "$work/flooder.pid")
kill -STOP "$full_lacd"
: >"$work/flood"
for _ in $(seq 600); do
	[ -e "$work/flooded" ] && break
	sleep 0.1
done
bash -c '
	[ -e "/proc/$1/exe" ]
	: >"$2"
	until [ -e "$3" ]; do sleep 0.05; done
	[ -e "/proc/$1/exe" ]
	: >"$4"
	sleep 1' looker "$flooder" "$work/looked" "$work/look-again" "$work/looked-again" &
looker=$!
for _ in $(seq 40); do
	[ -e "$work/looked" ] && break
	sleep 0.1
done
kill -CONT "$full_lacd"
# Access that is reported every time, to know when lacd has read what was
# in the buffer; while it is still full, that is dropped as well.
for _ in $(seq 20); do
	"$build/poke" vmread "$flooder" || not_ok "fixture: poke vmread on the game filling the buffer"
	wait_for "\"access\":\"attach\",.*\"target_tgid\":$flooder,.*\"actor_comm\":\"poke\"}" "$full" && break
done
looked="\"access\":\"read\",.*\"target_tgid\":$flooder,\"actor_session\":0,\"actor_tgid\":$looker,"
if wait_for '"type":"heartbeat",.*"dropped":[1-9]' "$full" && ! grep -q -- "$looked" "$full"; then
	: >"$work/look-again"
	check "a report made once that was dropped is made the next time" wait_for "$looked" "$full"
else
	not_ok "test setup: a report made once dropped while the buffer is full"
fi
kill "$looker" "$flooder" "$full_lacd" 2>/dev/null
wait "$flooder_run" "$full_lacd" 2>/dev/null

# --- Lockdown refusing a way into kernel memory ---

# Raising lockdown cannot be undone, so this comes last, after everything
# that needs it off, with a lacd of its own. A process opens /dev/mem while
# it is allowed, then twice more once it is not.
if [ -w /sys/kernel/security/lockdown ]; then
	locked=$work/lacd.lockdown.jsonl
	"${as_service[@]}" "$build/lacd" --socket "$(dirname "$socket")/lockdown.sock" \
		>"$locked" 2>"$work/lockdown.err" &
	lockdown_lacd=$!
	wait_for '"type":"ready"' "$locked" || not_ok "fixture: lacd for lockdown"
	(
		exec 3</dev/mem
		exec 3<&-
		until [ -e "$work/locked" ]; do sleep 0.05; done
		{ : 3</dev/mem; : 3</dev/mem; } 2>/dev/null
		sleep 1
	) &
	locker=$!
	wait_for "$(kernel_access dev_mem "$locker" true)" "$locked" ||
		not_ok "fixture: open /dev/mem before lockdown"
	echo integrity >/sys/kernel/security/lockdown || not_ok "fixture: raise lockdown"
	touch "$work/locked"
	check "an attempt that lockdown refuses is reported as refused" \
		wait_for "$(kernel_access dev_mem "$locker" false)" "$locked"
	wait "$locker"
	check "a process refused again is reported once" \
		[ "$(grep -c -- "$(kernel_access dev_mem "$locker" false)" "$locked")" -eq 1 ]
	check "an allowed and a refused attempt by one process are two records" \
		[ "$(grep -c -- "$(kernel_access dev_mem "$locker" '[a-z]*')" "$locked")" -eq 2 ]
	kill "$lockdown_lacd" 2>/dev/null
	wait "$lockdown_lacd" 2>/dev/null
else
	echo "skipped - lockdown refusing (the kernel has no lockdown LSM)"
fi

# --- What was printed, against the schemas ---

# Every lacd above printed its records to a file of this name. The least
# of each kind of output there must be, well below what a run makes; the
# TPM's only where the guest has one.
schema_least=([records]=1000 [report]=20 [report-records]=1000 [nonce]=10 [state]=2)
if [ -e /dev/tpmrm0 ]; then
	schema_least+=([attest]=20 [challenge]=5 [activation]=5)
else
	schema_least+=([attest]=0 [challenge]=0 [activation]=0)
fi
schema_check "$work"/lacd.*.jsonl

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
grep '"type":"existing_bpf_prog"' "$work/lacd.second.jsonl" | head -n 3
tail -n 3 "$work/reply" | cut -c1-400
[ -e "$work/attestation" ] && "$lac_verify" attest --nonce "$nonce" --key "$key" <"$work/attestation" | cut -c1-400
echo "LAC_VM_RESULT=pass"
