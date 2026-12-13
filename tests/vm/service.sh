#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Tests of lacd as it is packaged: installed where "make install" puts it and
# run by systemd from its unit, with everything the unit takes away from it.
# Run as root inside a test VM that systemd is in charge of, by
# "tools/vmtest service". Prints one "ok"/"not ok" line per test and finishes
# with LAC_VM_RESULT=pass|fail.
#
# With "rpm", by "tools/vmtest rpm", LAC is installed from the Fedora
# packages in <build-dir>/rpms instead, with rpm, and removed again at the
# end. The SELinux module lacd is then run with is the one in lac-selinux,
# which make vm-test-rpm links, with the file contexts in the module the
# package installed; the package's scriptlets cannot load it in this guest.
# Either way, the programs run are those installed, in /usr/bin, called by
# that path: the guest has the host's files and PATH, where another lac may
# come first. Only the stand-in cheat, poke, comes from <build-dir>.
#
# If the SELinux module was linked with the machine's policy
# (make selinux-check), lacd is run a second time in the module's domain, to
# see that the policy loads with the module in it, that the module's file
# contexts label what they should, and that the unit and the domain go
# together. SELinux refuses nothing in this guest and logs nothing either;
# what lacd would be refused is looked at in guest.sh.
#
# usage: service.sh <build-dir> [service|rpm]
set -u

build=${1:?usage: service.sh <build-dir> [service|rpm]}
how=${2:-service}
here=$(dirname "$0")

# This loads BPF programs and installs into /usr; keep it off the host.
if ! grep -qw virtme_hostname /proc/cmdline; then
	echo "service.sh: not inside a virtme-ng guest; run tools/vmtest service instead" >&2
	exit 2
fi
if [ "$(ps -o comm= -p 1)" != systemd ]; then
	echo "service.sh: systemd is not in charge of this guest" >&2
	exit 2
fi

work=$(mktemp -d)
failed=0
lac=/usr/bin/lac
lac_verify=/usr/bin/lac-verify

ok() { echo "ok - $1"; }
not_ok() { echo "not ok - $1"; failed=1; }
check() { # check <description> <command...>
	local description=$1
	shift
	if "$@"; then ok "$description"; else not_ok "$description"; fi
}
# The installed lac-verify, called through $lac_verify from here on; see
# schema.sh.
. "$here/schema.sh"
schema_init "$lac_verify"
sha256() { sha256sum "$1" | cut -d' ' -f1; }
new_nonce() { head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
verdict() { sed -n "1s/.*\"$1\":\"\{0,1\}\([^,\"}]*\).*/\1/p" "$work/verdict"; }
# verified <report|attest> <file> <lac-verify options...>
verified() {
	local kind=$1 file=$2
	shift 2
	"$lac_verify" "$kind" "$@" <"$file" >"$work/verdict"
}

# What lacd printed since it was last started.
records() {
	journalctl -o cat --no-pager "_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value lacd)"
}
# Waits up to four seconds for a record matching $1.
wait_for_record() {
	for _ in $(seq 40); do
		records | grep -q -- "$1" && return 0
		sleep 0.1
	done
	return 1
}

# The checks that lacd does its work as a service. With a second argument,
# also that it runs in that SELinux domain.
exercise() { # exercise <as what> [<domain>]
	local as=$1 domain=${2:-} main game session nonce key

	check "$as: systemd starts lacd and hears when it is ready" systemctl start lacd
	main=$(systemctl show -p MainPID --value lacd)
	check "$as: lacd listens where games look for it" [ -S /run/lac/lacd.sock ]
	check "$as: lacd has the part of root's power its unit names and no more" \
		[ "$(sed -n 's/^CapEff:\t//p' "/proc/$main/status")" = 000001c000080004 ]
	if [ -n "$domain" ]; then
		check "$as: lacd runs in the domain" \
			[ "$(ps -o label= -p "$main")" = "system_u:system_r:$domain:s0" ]
		check "$as: its socket has the module's label" \
			[ "$(stat -c %C /run/lac/lacd.sock)" = system_u:object_r:lacd_var_run_t:s0 ]
	fi
	check "$as: its records are in the journal" wait_for_record '"type":"ready"'
	check "$as: its test of its own hooks passes" \
		wait_for_record '"type":"heartbeat","count":1,.*"hooks_checked":5,"hooks_silent":\[\],.*"links_lost":\[\],"links_left_out":\[[^]]*\],"processes_checked":true,"modules_checked":true,"mismatches":0}'

	# A game started through the launcher, both as installed and with
	# nothing said about where lacd is.
	nonce=$(new_nonce)
	rm -f "$work/report"
	"$lac" run -- sh -c '"$3" report 0 "$1" >"$2/report.part" && mv "$2/report.part" "$2/report"; exec sleep 300' \
		game "$nonce" "$work" "$lac" 2>"$work/game.err" &
	game=$!
	for _ in $(seq 40); do
		[ -e "$work/report" ] && break
		sleep 0.1
	done
	check "$as: a game registers and its report verifies" \
		verified report "$work/report" --nonce "$nonce"
	session=$(verdict session) key=$(verdict key)
	check "$as: lacd hashes what the game runs" \
		wait_for_record "\"type\":\"mapping\",\"session\":$session,\"tgid\":$game,\"path\":\"[^\"]*/sleep\",.*\"sha256\":\"$(sha256 "$(command -v sleep)")\""
	"$build/poke" vmread "$game" linger &
	check "$as: access to the game is reported" \
		wait_for_record "\"access\":\"attach\",\"mode\":[0-9]*,\"session\":$session,\"target_tgid\":$game,.*\"actor_comm\":\"poke\"}"
	check "$as: lacd hashes the program that did it" \
		wait_for_record "\"type\":\"actor\",\"tgid\":$!,.*\"exe\":\"[^\"]*/poke\",\"sha256\":\"$(sha256 "$build/poke")\""
	wait "$!"

	# A game of another user, in a user namespace of its own: lacd looks
	# at that namespace to know whom to count the session against.
	setpriv --reuid 60001 --regid 60001 --clear-groups unshare --user --map-root-user \
		"$lac" run --require -- true 2>"$work/userns.err"
	check "$as: a game of another user registers from a user namespace ($(cat "$work/userns.err"))" [ $? -eq 0 ]

	if [ -e /dev/tpmrm0 ]; then
		nonce=$(new_nonce)
		"$lac" run -- "$lac" attest "$nonce" >"$work/attestation" 2>"$work/attest.err"
		check "$as: the TPM vouches for lacd's key ($(cat "$work/attest.err"))" \
			verified attest "$work/attestation" --nonce "$nonce" --key "$key"
		# The TPM's EKs are of no use to lacd unless it can decrypt with
		# them under its unit's sandbox and SELinux domain.
		public=$(sed -n 's/.*"template":"L-1","nv_index":"[0-9a-f]*","public":"\([0-9a-f]*\)".*/\1/p' "$work/attestation")
		ak=$(sed -n 's/.*"ak":"\([0-9a-f]*\)".*/\1/p' "$work/attestation")
		"$lac_verify" challenge --ak "$ak" --ek "$public" >"$work/challenge"
		sleep 1.1
		"$lac" run -- "$lac" activate "$(sed -n 's/.*"challenge":"\([0-9a-f]*\)".*/\1/p' "$work/challenge")" \
			>"$work/activation" 2>"$work/activate.err"
		check "$as: the TPM answers a challenge through lacd ($(cat "$work/activate.err"))" \
			"$lac_verify" activation --answer "$(sed -n 's/.*"answer":"\([0-9a-f]*\)".*/\1/p' "$work/challenge")" \
			<"$work/activation"
		check "$as: lacd reads the TPM's EK certificate" \
			grep -q '"template":"L-1","nv_index":"01c00002","public":"[0-9a-f]*","certificate":"30' "$work/attestation"
		if [ -e /sys/kernel/security/tpm0/binary_bios_measurements ]; then
			"$lac" run -- "$lac" eventlog >"$work/eventlog" 2>"$work/eventlog.err"
			check "$as: lacd reads the TPM event log ($(cat "$work/eventlog.err"))" \
				eval 'verified attest "$work/attestation" --nonce "$nonce" --key "$key" --event-log "$work/eventlog" &&
					grep -q "\"replayed\":\[0," "$work/verdict"'
			if [ -s /run/log/systemd/tpm2-measure.log ]; then
				check "$as: lacd reads systemd's log" grep -q '"systemd":{"records":[1-9]' "$work/verdict"
			fi
			if [ -e /sys/kernel/security/ima/binary_runtime_measurements ]; then
				check "$as: lacd reads IMA's log" grep -q '"ima":{"entries":[1-9]' "$work/verdict"
			fi
		fi
	else
		echo "skipped - $as: TPM attestation (the guest has no TPM; install swtpm)"
	fi

	kill "$game" 2>/dev/null
	if [ "$failed" -ne 0 ]; then
		systemctl status lacd --no-pager -l | head -n 30
		cat "$work/game.err"
	fi
	check "$as: systemd stops lacd" systemctl stop lacd
	check "$as: nothing of it is left in /run" [ ! -e /run/lac ]
}

# --- Installed, and run from the unit as shipped ---

if [ "$how" = rpm ]; then
	# Packages from mock are not signed; COPR signs those it builds.
	check "the packages install ($(cd "$build/rpms" && echo *.rpm))" \
		eval 'rpm -i --nosignature "$build"/rpms/*.rpm >"$work/rpm.log" 2>&1'
	# What the scriptlets said, if anything; a scriptlet that fails after
	# its files are in place does not fail the install.
	sed 's/^/# rpm: /' "$work/rpm.log"
else
	tar -C "$build/stage" -c . | tar -C / -x --no-same-owner --no-overwrite-dir ||
		not_ok "test setup: install"
fi
# systemd's log of what it measured after boot, which it starts on its own
# only on a boot from a unified kernel image; and IMA's (ima_policy=tcb),
# which lacd hands out as the machine's owner would allow it.
if [ -e /dev/tpmrm0 ] && [ -x /usr/lib/systemd/systemd-pcrextend ]; then
	SYSTEMD_FORCE_MEASURE=1 /usr/lib/systemd/systemd-pcrextend enter-initrd ||
		not_ok "test setup: systemd-pcrextend"
fi
mkdir -p /etc/systemd/system/lacd.service.d
printf '[Service]\nExecStart=\nExecStart=/usr/bin/lacd --ima-log\n' >/etc/systemd/system/lacd.service.d/ima.conf
systemctl daemon-reload
exercise "as a service"
systemd-analyze security lacd --no-pager 2>/dev/null | tail -n 1

# --- When it starts ---

# The guest has booted by the time the unit is installed, so the order is
# checked as systemd has it, not by booting.
check "the unit is as systemd wants it" systemd-analyze verify --man=no lacd.service
systemctl enable lacd 2>/dev/null
check "lacd is part of early boot" \
	eval 'systemctl show -p WantedBy --value lacd | grep -qw sysinit.target'
for unit in systemd-modules-load.service systemd-udevd.service systemd-udev-trigger.service; do
	check "lacd starts before $unit" \
		eval 'systemctl show -p After --value "$unit" | grep -qw lacd.service'
done
systemctl disable lacd 2>/dev/null
# What systemd-modules-load loads, lacd sees being loaded.
systemctl start lacd
echo dummy >/etc/modules-load.d/lac-test.conf
systemctl restart systemd-modules-load.service
check "a module listed in modules-load.d is reported being loaded" \
	wait_for_record '"kind":"module_load","name":"dummy",'
rm /etc/modules-load.d/lac-test.conf
rmmod dummy 2>/dev/null
systemctl stop lacd

# --- The same in the SELinux module's domain ---

policy=$(ls "$build"/selinux/policy.* 2>/dev/null | head -n 1)
if [ "$how" = rpm ]; then
	# lac-selinux's scriptlets run semodule, which needs the machine's
	# module store; that is root's alone, and root in this guest is not
	# root on the machine. make vm-test-rpm links the package's module
	# with the machine's policy instead, which is loaded below.
	echo "skipped - lac-selinux's scriptlets loading the module (semodule cannot reach the module store from this guest)"
fi
if [ -z "$policy" ] || [ "$(getenforce 2>/dev/null)" != Permissive ]; then
	echo "skipped - lacd in its SELinux domain (needs make selinux-check, and SELinux only logging in the guest)"
else
	selinux=/etc/selinux/$(sed -n 's/^SELINUXTYPE=//p' /etc/selinux/config)
	# The machine's policy with the module in it, in place of the policy.
	cp "$policy" "$selinux/policy/$(basename "$policy")"
	check "in its SELinux domain: the policy with the module in it loads" load_policy
	# The file contexts of the module that was linked: the package's, as
	# installed, or those of the tree.
	if [ "$how" = rpm ]; then
		fc=$work/lac.fc
		semodule_unpackage /usr/share/selinux/packages/targeted/lac.pp "$work/lac.mod" "$fc" ||
			not_ok "test setup: the file contexts of the installed module"
	else
		fc=$here/../../packaging/selinux/lac.fc
	fi
	cat "$fc" >>"$selinux/contexts/files/file_contexts.local"
	rm -f "$selinux/contexts/files/file_contexts.local.bin"
	restorecon /usr/bin/lacd
	check "in its SELinux domain: the module's file contexts label the program" \
		[ "$(stat -c %C /usr/bin/lacd)" = system_u:object_r:lacd_exec_t:s0 ]

	# systemd is not in the domain here that it has on a real machine,
	# for want of a label on its own program, so it does not put lacd in
	# lacd's domain on its own and has to be told to.
	mkdir -p /etc/systemd/system/lacd.service.d
	printf '[Service]\nSELinuxContext=system_u:system_r:lacd_t:s0\n' \
		>/etc/systemd/system/lacd.service.d/selinux.conf
	systemctl daemon-reload
	exercise "in its SELinux domain" lacd_t
fi

# --- What was printed, against the schemas ---

# Everything lacd printed since the guest booted, in each of the runs above.
# Its standard error goes to the same stream of the journal as its standard
# output (StandardError=inherit), so the two are told apart by what lacd
# writes: a message on standard error starts with "lacd: ", or "libbpf: "
# for one from libbpf, and a record with "{". Those messages are left out of
# the check, and shown; any other line stays in it, and fails it.
journalctl -b -o cat --no-pager _EXE=/usr/bin/lacd _TRANSPORT=stdout >"$work/lacd.journal"
grep -v -e '^lacd: ' -e '^libbpf: ' "$work/lacd.journal" >"$work/lacd.jsonl"
grep -e '^lacd: ' -e '^libbpf: ' "$work/lacd.journal" | sed 's/^/# standard error: /'
# The least of each kind of output there must be, well below what a run
# makes; the TPM's only where the guest has one.
schema_least=([records]=200 [report]=2 [report-records]=100 [nonce]=0 [state]=0)
if [ -e /dev/tpmrm0 ]; then
	schema_least+=([attest]=2 [challenge]=1 [activation]=1)
else
	schema_least+=([attest]=0 [challenge]=0 [activation]=0)
fi
schema_check "$work/lacd.jsonl"

# --- Removing the packages ---

if [ "$how" = rpm ]; then
	# That removing them stops lacd means something only if it runs.
	running=no
	systemctl start lacd && systemctl is-active -q lacd && running=yes
	check "lacd runs before the packages are removed" [ "$running" = yes ]
	check "the packages remove" \
		eval 'rpm -e lac lac-selinux >"$work/rpm.log" 2>&1'
	sed 's/^/# rpm: /' "$work/rpm.log"
	if [ "$running" = yes ]; then
		check "removing them stops lacd" eval '! systemctl is-active -q lacd'
	else
		echo "skipped - removing them stops lacd (it was not running)"
	fi
	check "removing them removes the programs and the units" \
		eval '[ ! -e /usr/bin/lacd ] && [ ! -e /usr/lib/systemd/system/lacd.service ]'
fi

if [ "$failed" -ne 0 ]; then
	echo "--- journal ---"
	journalctl -u lacd --no-pager | tail -n 60
	echo "LAC_VM_RESULT=fail"
	exit 1
fi
echo "LAC_VM_RESULT=pass"
