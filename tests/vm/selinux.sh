#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Tests of lacd as a service in the SELinux module's domain, on a system
# whose files carry real labels and where SELinux enforces: a Fedora Cloud
# guest booted by tools/vmtest-selinux. Installs what "make install" staged,
# loads the module as a package would, starts lacd from its unit and checks
# that it does its work and that SELinux refused it nothing. Run as root by
# cloud-init in that guest. Prints one "ok"/"not ok" line per test and
# finishes with LAC_VM_RESULT=pass|fail.
#
# usage: selinux.sh <directory the guest's CD-ROM is mounted on>
set -u

disc=${1:?usage: selinux.sh <disc>}
given=$disc/lac

# This installs into /usr and changes the loaded policy; keep it to the guest
# made for it.
if [ "$(sed -n 's/^instance-id: //p' "$disc/meta-data" 2>/dev/null)" != lac-selinux-test ]; then
	echo "selinux.sh: not in the guest tools/vmtest-selinux makes" >&2
	exit 2
fi

work=$(mktemp -d)
failed=0

ok() { echo "ok - $1"; }
not_ok() { echo "not ok - $1"; failed=1; }
check() { # check <description> <command...>
	local description=$1
	shift
	if "$@"; then ok "$description"; else not_ok "$description"; fi
}
sha256() { sha256sum "$1" | cut -d' ' -f1; }
new_nonce() { head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
verdict() { sed -n "1s/.*\"$1\":\"\{0,1\}\([^,\"}]*\).*/\1/p" "$work/verdict"; }
records() {
	journalctl -o cat --no-pager "_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value lacd)"
}
wait_for_record() { # wait_for_record <pattern> [<seconds>]
	for _ in $(seq $((${2:-4} * 10))); do
		records | grep -q -- "$1" && return 0
		sleep 0.1
	done
	return 1
}
# What SELinux refused since the guest started, as audit lines.
denials() { ausearch -m AVC,USER_AVC,SELINUX_ERR -ts boot 2>/dev/null | grep -E "$1"; }

echo "--- $(. /etc/os-release && echo "$PRETTY_NAME"), kernel $(uname -r), $(rpm -q selinux-policy-targeted) ---"
check "SELinux enforces" [ "$(getenforce)" = Enforcing ]
check "the BPF LSM is active" grep -qw bpf /sys/kernel/security/lsm

# --- Installed as a package would install it ---

tar -C / -xf "$given/stage.tar" --no-same-owner --no-overwrite-dir || not_ok "test setup: install"
restorecon -R /usr/bin /usr/include /usr/lib /usr/share/selinux/packages
check "the module loads" semodule -i /usr/share/selinux/packages/lac.pp
restorecon /usr/bin/lacd
check "its file contexts label lacd" [ "$(stat -c %C /usr/bin/lacd)" = system_u:object_r:lacd_exec_t:s0 ]
systemctl daemon-reload

# --- Started by systemd from its unit ---

check "systemd starts lacd and hears that it is ready" systemctl start lacd
main=$(systemctl show -p MainPID --value lacd)
check "lacd runs in its domain, put there by the module's transition" \
	[ "$(ps -o label= -p "$main")" = system_u:system_r:lacd_t:s0 ]
check "its socket has the module's label" \
	[ "$(stat -c %C /run/lac/lacd.sock)" = system_u:object_r:lacd_var_run_t:s0 ]
check "its records are in the journal" wait_for_record '"type":"ready"'
check "its test of its own hooks passes" \
	wait_for_record '"type":"heartbeat","count":1,.*"hooks_checked":5,"hooks_silent":\[\],.*"links_lost":\[\],"links_left_out":\[[^]]*\],"processes_checked":true,"modules_checked":true,"mismatches":0}'

# A game started by root, here in cloud-init's domain, which is unconfined.
nonce=$(new_nonce)
lac run -- sh -c 'lac report 0 "$1" >"$2/report.part" && mv "$2/report.part" "$2/report"; exec sleep 300' \
	game "$nonce" "$work" 2>"$work/game.err" &
game=$!
for _ in $(seq 40); do
	[ -e "$work/report" ] && break
	sleep 0.1
done
lac-verify report --nonce "$nonce" <"$work/report" >"$work/verdict"
status=$?
check "a game registers and its report verifies ($(cat "$work/game.err"))" [ $status -eq 0 ]
session=$(verdict session) key=$(verdict key)
check "lacd hashes what the game runs, a file with its real label" \
	wait_for_record "\"type\":\"mapping\",\"session\":$session,\"tgid\":$game,\"path\":\"/usr/bin/sleep\",.*\"sha256\":\"$(sha256 /usr/bin/sleep)\""
cp "$given/poke" "$work/poke"
"$work/poke" vmread "$game" linger &
check "access to the game is reported" \
	wait_for_record "\"access\":\"attach\",\"mode\":[0-9]*,\"session\":$session,\"target_tgid\":$game,.*\"actor_comm\":\"poke\"}"
check "lacd hashes the program that did it" \
	wait_for_record "\"type\":\"actor\",\"tgid\":$!,.*\"exe\":\"$work/poke\",\"sha256\":\"$(sha256 "$work/poke")\""
wait "$!"

if [ -e /dev/tpmrm0 ]; then
	nonce=$(new_nonce)
	lac run -- lac attest "$nonce" >"$work/attestation" 2>"$work/attest.err"
	lac-verify attest --nonce "$nonce" --key "$key" <"$work/attestation" >"$work/verdict"
	status=$?
	check "the TPM vouches for lacd's key ($(cat "$work/attest.err"))" [ $status -eq 0 ]
	public=$(sed -n 's/.*"template":"L-1","nv_index":"[0-9a-f]*","public":"\([0-9a-f]*\)".*/\1/p' "$work/attestation")
	lac-verify challenge --ak "$(verdict ak)" --ek "$public" >"$work/challenge"
	sleep 1.1
	lac run -- lac activate "$(sed -n 's/.*"challenge":"\([0-9a-f]*\)".*/\1/p' "$work/challenge")" \
		>"$work/activation" 2>"$work/activate.err"
	check "the TPM answers a challenge through lacd ($(cat "$work/activate.err"))" \
		lac-verify activation --answer "$(sed -n 's/.*"answer":"\([0-9a-f]*\)".*/\1/p' "$work/challenge")" \
		<"$work/activation"
	if [ -e /sys/kernel/security/tpm0/binary_bios_measurements ]; then
		lac run -- lac eventlog >"$work/eventlog" 2>"$work/eventlog.err"
		check "lacd reads the TPM event log ($(cat "$work/eventlog.err"))" \
			grep -q '"type":"event_log"' "$work/eventlog"
	fi
else
	echo "skipped - TPM attestation (the guest has no TPM; install swtpm)"
fi
kill "$game" 2>/dev/null

# Games of users that SELinux confines, logged in over ssh so that their
# processes get the domain their SELinux user maps to. Every domain may
# register.
# The key they log in with. ssh-keygen runs in its own domain, ssh_keygen_t,
# which may not use cloud-init's temporary files: in $work it makes no key,
# and SELinux does not log why. It may write in root's ~/.ssh.
sshdir=/root/.ssh/lac-test
mkdir -p "$sshdir" && restorecon -R /root/.ssh
err=$(ssh-keygen -q -t ed25519 -N '' -f "$sshdir/key" 2>&1 </dev/null)
status=$?
if [ ! -s "$sshdir/key" ] || [ ! -s "$sshdir/key.pub" ]; then
	not_ok "test setup: ssh-keygen made no key in $sshdir (exit status $status: ${err:-it said nothing}; the directory is $(ls -dZ "$sshdir" 2>&1))"
fi
confined() { # confined <login> <SELinux user> <domain>
	local login=$1 seuser=$2 domain=$3 pid
	[ -s "$sshdir/key.pub" ] || return 1
	useradd -m -Z "$seuser" "$login" || return 1
	install -d -m 0700 -o "$login" -g "$login" "/home/$login/.ssh"
	install -m 0600 -o "$login" -g "$login" "$sshdir/key.pub" "/home/$login/.ssh/authorized_keys"
	restorecon -R "/home/$login"
	ssh -i "$sshdir/key" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
		"$login@localhost" 'id -Z; lac run -- sleep 3 & echo "pid=$!"; wait' >"$work/$login.out" 2>"$work/$login.err"
	pid=$(sed -n 's/^pid=//p' "$work/$login.out")
	echo "# $login: $(head -n 1 "$work/$login.out") $(grep -v '^Warning: Permanently' "$work/$login.err" | head -n 2)"
	[ -n "$pid" ] && [[ "$(head -n 1 "$work/$login.out")" == "$seuser:${seuser%_u}_r:$domain:s0"* ]] &&
		wait_for_record "\"type\":\"session\",\"session\":[0-9]*,\"tgid\":$pid,.*\"role\":\"game\""
}
check "a game of a confined user (user_t) registers" confined gamer user_u user_t
check "a game of a confined administrator (staff_t) registers" confined admin staff_u staff_t

check "systemd stops lacd" systemctl stop lacd
check "nothing of it is left in /run" [ ! -e /run/lac ]

# --- What SELinux refused ---

denials 'scontext=[^ ]*:lacd_t:' >"$work/refused"
check "SELinux refused lacd nothing" [ ! -s "$work/refused" ]
denials 'tcontext=[^ ]*:(lacd_t|lacd_var_run_t):' >"$work/refused.clients"
check "SELinux refused no game anything of lacd's" [ ! -s "$work/refused.clients" ]
echo "--- everything SELinux refused since the guest started ---"
denials . | sed 's/^type=\([A-Z_]*\) msg=audit([^)]*): /\1 /'

# --- Switching the domain back to permissive, as the documentation says ---

# What "semanage permissive -a lacd_t" does, for want of semanage in the
# cloud image: a module that makes the domain permissive.
echo '(typepermissive lacd_t)' >"$work/permissive_lacd_t.cil"
check "the domain can be made permissive without rebuilding the module" \
	semodule -i "$work/permissive_lacd_t.cil"
check "and lacd still starts" systemctl start lacd
systemctl stop lacd
semodule -r permissive_lacd_t >/dev/null

if [ "$failed" -ne 0 ]; then
	echo "--- journal ---"
	journalctl -u lacd --no-pager | tail -n 40
	echo "LAC_VM_RESULT=fail"
	exit 1
fi
echo "LAC_VM_RESULT=pass"
