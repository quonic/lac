// SPDX-License-Identifier: MPL-2.0
package main

// lac is the client side of lac as a program, for a game that cannot build
// lac_client.c into itself: one that runs under Wine or Proton, or one that
// nobody is going to rebuild.
//
//   lac run [--require] [--] <command> [<argument>...]
//   lac report <after> <nonce>
//   lac attest <nonce>
//   lac eventlog [firmware|systemd|ima]
//   lac certificates [chain|supplied|supplied_chain]
//   lac activate <challenge>
//
// "run" registers and then turns into the command, after waiting a few
// seconds for a Wine server left over from an earlier launch to exit; see
// wait_for_wineserver(). Registration carries
// over to everything a process starts, so the command and all that comes of
// it is one session: put in front of what starts a game under Proton, that is
// the container, Wine, its server and the game. As a Steam launch option:
//
//   lac run %command%
//
// "report" and "attest" print what lac_report() and lac_attest() return, and
// are for a process of the session to run; under Wine, the game itself can.
// "eventlog" prints every piece of the named event log that
// lac_event_log_of() returns, one per line, or of every log lacd hands out
// if none is named; "certificates" does the same for the lists of
// certificates lac_certificates() returns, every list if none is named;
// "activate" prints what lac_activate() returns.
//
// lacd is looked for at $LAC_SOCKET, or at /run/lac/lacd.sock.
//
// This is built without a C library and linked statically, so that the one
// file runs wherever it is copied: in a container, the libraries are not the
// ones it was built against.

import "base:runtime"
import "core:sys/linux"

DEFAULT_SOCKET :: "/run/lac/lacd.sock"

// As LAC_REPLY_MAX in lac_client.h.
REPLY_MAX :: 65536
// "activate" and the longest challenge, as LAC_CHALLENGE_MAX in
// lac_client.h.
MAX_REQUEST :: 16 + 1536

// Exit statuses of "run" when the command was not started, as env(1) and
// others have them.
EXIT_NOT_REGISTERED :: 125
EXIT_CANNOT_RUN :: 126
EXIT_NOT_FOUND :: 127

// The Steam Linux Runtime shows a game only some of the machine's files,
// and those named here. See add_to_container().
CONTAINER_VARIABLE :: "PRESSURE_VESSEL_FILESYSTEMS_RO"

MAX_ENVIRONMENT :: 8192

reply_buffer: [REPLY_MAX]u8
new_environment: [MAX_ENVIRONMENT + 2]cstring
container_buffer: [8192]u8
path_buffer: [4096]u8

main :: proc() {
	args := runtime.args__.([]cstring)
	if len(args) < 2 {
		usage()
	}
	switch string(args[1]) {
	case "run":
		run(args[2:])
	case "report":
		if len(args) != 4 {
			usage()
		}
		fetch(2, "report ", string(args[2]), " ", string(args[3]))
	case "attest":
		if len(args) != 3 {
			usage()
		}
		// A slow TPM takes its time.
		fetch(10, "attest ", string(args[2]))
	case "eventlog":
		switch {
		case len(args) == 2:
			fetch_event_logs()
		case len(args) == 3 && (args[2] == "firmware" || args[2] == "systemd" || args[2] == "ima"):
			if problem := fetch_event_log(string(args[2])); problem != "" {
				complain("lac: ", problem, "\n")
				linux.exit(1)
			}
			linux.exit(0)
		}
		usage()
	case "certificates":
		switch {
		case len(args) == 2:
			for list in CERTIFICATE_LISTS {
				fetch_certificates_or_exit(list)
			}
			linux.exit(0)
		case len(args) == 3 && is_certificate_list(string(args[2])):
			fetch_certificates_or_exit(string(args[2]))
			linux.exit(0)
		}
		usage()
	case "activate":
		if len(args) != 3 {
			usage()
		}
		fetch(10, "activate ", string(args[2]))
	case:
		usage()
	}
}

usage :: proc() -> ! {
	complain("usage: lac run [--require] [--] <command> [<argument>...]\n")
	complain("       lac report <after> <nonce>\n")
	complain("       lac attest <nonce>\n")
	complain("       lac eventlog [firmware|systemd|ima]\n")
	complain("       lac certificates [chain|supplied|supplied_chain]\n")
	complain("       lac activate <challenge>\n")
	linux.exit(2)
}

// Writes to standard error, in one piece.
complain :: proc(parts: ..string) {
	buffer: [1024]u8
	n := 0
	for part in parts {
		n += copy(buffer[n:], part)
	}
	linux.write(linux.STDERR_FILENO, buffer[:n])
}

// The environment follows the arguments and their terminator in memory.
environment :: proc() -> [^]cstring {
	args := runtime.args__.([]cstring)
	return ([^]cstring)(raw_data(args))[len(args) + 1:]
}

getenv :: proc(name: string) -> (value: string, found: bool) {
	env := environment()
	for i := 0; env[i] != nil; i += 1 {
		entry := string(env[i])
		if len(entry) > len(name) && entry[:len(name)] == name && entry[len(name)] == '=' {
			return entry[len(name) + 1:], true
		}
	}
	return "", false
}

socket_path :: proc() -> string {
	if path, found := getenv("LAC_SOCKET"); found && path != "" {
		return path
	}
	return DEFAULT_SOCKET
}

// Sends one request, made of `parts`, and returns lacd's reply; see
// lac_client.c for the protocol. `problem` says what went wrong, if anything.
transact :: proc(timeout_seconds: int, parts: ..string) -> (reply: string, problem: string) {
	request: [MAX_REQUEST]u8
	length := 0
	for part in parts {
		if len(part) > len(request) - length {
			return "", "the request is too long"
		}
		length += copy(request[length:], part)
	}

	path := socket_path()
	addr: linux.Sock_Addr_Un
	addr.sun_family = .UNIX
	if len(path) >= len(addr.sun_path) {
		return "", "the socket path is too long"
	}
	copy(addr.sun_path[:], path)

	fd, errno := linux.socket(.UNIX, .SEQPACKET, {.CLOEXEC}, linux.Protocol(0))
	if errno != .NONE {
		return "", "cannot make a socket"
	}
	defer linux.close(fd)

	timeout := linux.Time_Val {
		seconds = timeout_seconds,
	}
	linux.setsockopt(fd, linux.SOL_SOCKET, linux.Socket_Option.SNDTIMEO, &timeout)
	linux.setsockopt(fd, linux.SOL_SOCKET, linux.Socket_Option.RCVTIMEO, &timeout)

	if errno = linux.connect(fd, &addr); errno != .NONE {
		#partial switch errno {
		case .ENOENT, .ECONNREFUSED:
			return "", "lacd is not running"
		case .EACCES:
			return "", "not allowed to reach lacd"
		}
		return "", "cannot reach lacd"
	}
	if _, errno = linux.send(fd, request[:length], {.NOSIGNAL}); errno != .NONE {
		return "", "cannot send to lacd"
	}
	// With TRUNC the result is the packet's full length, fitting or not.
	n: int
	if n, errno = linux.recv(fd, reply_buffer[:], {.TRUNC}); errno != .NONE {
		return "", "lacd did not answer in time" if errno == .EAGAIN else "cannot hear from lacd"
	}
	// lacd closes without replying if it could not make sense of us.
	if n == 0 || n > len(reply_buffer) {
		return "", "lacd gave no usable answer"
	}
	reply = string(reply_buffer[:n])
	if has_prefix(reply, "error ") {
		return "", reply[len("error "):]
	}
	return reply, ""
}

has_prefix :: proc(text, prefix: string) -> bool {
	return len(text) >= len(prefix) && text[:len(prefix)] == prefix
}

// Prints lacd's reply to a request, unchanged: it is for lac-verify, which
// checks a signature over it.
fetch :: proc(timeout_seconds: int, parts: ..string) -> ! {
	reply, problem := transact(timeout_seconds, ..parts)
	if problem != "" {
		complain("lac: ", problem, "\n")
		linux.exit(1)
	}
	print_reply(reply)
	linux.exit(0)
}

// Prints every piece of every event log lacd hands out. A log the machine
// does not have, or that lacd does not hand out, is left out; it fails only
// if the firmware's log cannot be had.
fetch_event_logs :: proc() -> ! {
	for log in ([]string{"firmware", "systemd", "ima"}) {
		problem := fetch_event_log(log)
		if problem == "" {
			continue
		}
		complain("lac: ", log, " log: ", problem, "\n")
		if log == "firmware" || (problem != "no event log" && problem != "withheld" && problem != "too large") {
			linux.exit(1)
		}
	}
	linux.exit(0)
}

// Prints every piece of one event log, in order, each as lacd sent it.
fetch_event_log :: proc(log: string) -> (problem: string) {
	offset := 0
	for {
		digits: [20]u8
		reply: string
		reply, problem = transact(2, "eventlog ", log, " ", format_decimal(digits[:], offset))
		if problem != "" {
			return
		}
		size, has_size := number_field(reply, `"size":`)
		hex_length := string_field_length(reply, `"data":"`)
		if !has_size || hex_length <= 0 || hex_length % 2 != 0 {
			return "lacd gave no usable answer"
		}
		print_reply(reply)
		offset += hex_length / 2
		if offset >= size {
			return ""
		}
	}
}

CERTIFICATE_LISTS := [?]string{"chain", "supplied", "supplied_chain"}

is_certificate_list :: proc(name: string) -> bool {
	for list in CERTIFICATE_LISTS {
		if name == list {
			return true
		}
	}
	return false
}

fetch_certificates_or_exit :: proc(list: string) {
	if problem := fetch_certificates(list); problem != "" {
		complain("lac: ", list, " certificates: ", problem, "\n")
		linux.exit(1)
	}
}

// How many times a list is fetched anew if it changes while it is fetched,
// before lac gives up.
CERTIFICATE_ATTEMPTS :: 3

// The pieces of one list of certificates, held until all have come: as
// many as the largest list lacd sends takes (MAX_CERTIFICATE_LIST in
// evidence/certificates.odin, 256 certificates of 8192 bytes) in pieces of
// 30000 bytes, each a reply.
list_buffer: [(256 * 8192 / 30000 + 1) * REPLY_MAX]u8

// Prints every piece of one list of certificates, in order, each as lacd
// sent it. A list with nothing in it is one piece. lacd reads the machine's
// at every attestation, so a list can change between two pieces: then it is
// fetched again from the start, and printed only once all its pieces are of
// the same list.
fetch_certificates :: proc(list: string) -> (problem: string) {
	for _ in 0 ..< CERTIFICATE_ATTEMPTS {
		pieces: string
		changed: bool
		if pieces, changed, problem = fetch_certificate_pieces(list); problem != "" {
			return
		}
		if !changed {
			print_reply(pieces)
			return ""
		}
	}
	return "the list changed each time it was fetched"
}

// The pieces of one list, one after another, or `changed` if the list
// changed between two of them.
fetch_certificate_pieces :: proc(list: string) -> (pieces: string, changed: bool, problem: string) {
	offset, used := 0, 0
	first_size, first_digest := 0, ""
	for {
		digits: [20]u8
		reply: string
		reply, problem = transact(2, "certificates ", list, " ", format_decimal(digits[:], offset))
		if problem == "bad request" && offset > 0 {
			// Past the end of a list that has become shorter.
			return "", true, ""
		}
		if problem != "" {
			return
		}
		size, has_size := number_field(reply, `"size":`)
		digest, has_digest := string_field(reply, `"sha256":"`)
		hex_length := string_field_length(reply, `"data":"`)
		if !has_size || !has_digest || hex_length < 0 || hex_length % 2 != 0 || (hex_length == 0 && size > offset) ||
		   len(reply) > len(list_buffer) - used {
			return "", false, "lacd gave no usable answer"
		}
		if offset > 0 && (size != first_size || digest != first_digest) {
			return "", true, ""
		}
		at := used
		used += copy(list_buffer[used:], reply)
		if offset == 0 {
			// From the copy: the reply's buffer is used for the next.
			first_size = size
			first_digest, _ = string_field(string(list_buffer[at:used]), `"sha256":"`)
		}
		offset += hex_length / 2
		if offset >= size {
			return string(list_buffer[:used]), false, ""
		}
	}
}

// The decimal number after `name` in `reply`.
number_field :: proc(reply, name: string) -> (value: int, found: bool) {
	at := index(reply, name)
	if at < 0 {
		return 0, false
	}
	for ch in transmute([]u8)reply[at + len(name):] {
		if ch < '0' || ch > '9' || value > 1 << 40 {
			break
		}
		value = value * 10 + int(ch - '0')
		found = true
	}
	return
}

// The string that starts after `name` in `reply`.
string_field :: proc(reply, name: string) -> (value: string, found: bool) {
	at := index(reply, name)
	length := string_field_length(reply, name)
	if at < 0 || length < 0 {
		return "", false
	}
	start := at + len(name)
	return reply[start:start + length], true
}

// How long the string that starts after `name` in `reply` is.
string_field_length :: proc(reply, name: string) -> int {
	at := index(reply, name)
	if at < 0 {
		return -1
	}
	rest := reply[at + len(name):]
	return index_byte(rest, '"')
}

index :: proc(text, part: string) -> int {
	for i in 0 ..= len(text) - len(part) {
		if text[i:i + len(part)] == part {
			return i
		}
	}
	return -1
}

format_decimal :: proc(buffer: []u8, value: int) -> string {
	value := value
	i := len(buffer)
	for {
		i -= 1
		buffer[i] = u8('0' + value % 10)
		value /= 10
		if value == 0 {
			break
		}
	}
	return string(buffer[i:])
}

print_reply :: proc(reply: string) {
	for written := 0; written < len(reply); {
		n, errno := linux.write(linux.STDOUT_FILENO, transmute([]u8)reply[written:])
		if errno == .EINTR {
			continue
		}
		if errno != .NONE {
			complain("lac: cannot write the reply\n")
			linux.exit(1)
		}
		written += n
	}
}

run :: proc(args: []cstring) -> ! {
	args := args
	require := false
	if len(args) > 0 && string(args[0]) == "--require" {
		require = true
		args = args[1:]
	}
	if len(args) > 0 && string(args[0]) == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		usage()
	}

	wait_for_wineserver()

	env := environment()
	reply, problem := transact(2, "register")
	if problem == "" && !has_prefix(reply, "ok ") {
		problem = "lacd gave no usable answer"
	}
	switch {
	case problem == "":
		env = add_to_container(env)
	case require:
		complain("lac: not registered: ", problem, "\n")
		linux.exit(EXIT_NOT_REGISTERED)
	case:
		// Whether to go on without lacd is for the game to decide, when
		// it asks for a report and gets none.
		complain("lac: not registered: ", problem, "; starting ", string(args[0]), " all the same\n")
	}

	// The arguments end with a terminator in memory, like the environment.
	errno := execute(args[0], raw_data(args), env)
	complain("lac: cannot run ", string(args[0]), "\n")
	linux.exit(EXIT_NOT_FOUND if errno == .ENOENT else EXIT_CANNOT_RUN)
}

// A Wine server stays for three seconds after the last Wine process of its
// prefix exits, unless told otherwise. One that is still there when the game
// starts is not part of its session, and the game's Wine processes would use
// it. So "run" waits this long for this user's Wine servers to go before it
// starts the command; one kept running on purpose is then still there, and
// LAC reports the game connecting to it.
WINESERVER_WAIT_MS :: 4000
WINESERVER_POLL_MS :: 100

wait_for_wineserver :: proc() {
	uid := linux.getuid()
	pid := find_wineserver(uid)
	if pid == 0 {
		return
	}
	digits: [20]u8
	complain("lac: waiting for wineserver ", format_decimal(digits[:], pid), " to exit\n")
	for waited := 0; waited < WINESERVER_WAIT_MS; waited += WINESERVER_POLL_MS {
		pause := linux.Time_Spec {
			time_nsec = WINESERVER_POLL_MS * 1_000_000,
		}
		linux.nanosleep(&pause, nil)
		if pid = find_wineserver(uid); pid == 0 {
			return
		}
	}
	complain("lac: wineserver ", format_decimal(digits[:], pid), " is still running; starting all the same\n")
}

// A running Wine server of user `uid`, or 0 if there is none. Wine's server
// is named wineserver, or wineserver64 and the like where a distribution
// installs more than one.
find_wineserver :: proc(uid: linux.Uid) -> int {
	proc_fd, errno := linux.open("/proc", {.DIRECTORY, .CLOEXEC})
	if errno != .NONE {
		return 0
	}
	defer linux.close(proc_fd)

	entries: [8192]u8
	for {
		n, read_errno := linux.getdents(proc_fd, entries[:])
		if read_errno == .EINTR {
			continue
		}
		if read_errno != .NONE || n <= 0 {
			return 0
		}
		offset := 0
		for entry in linux.dirent_iterate_buf(entries[:n], &offset) {
			name := linux.dirent_name(entry)
			pid := 0
			for ch in transmute([]u8)name {
				if ch < '0' || ch > '9' || pid > 1 << 30 {
					pid = -1
					break
				}
				pid = pid * 10 + int(ch - '0')
			}
			if pid > 0 && is_wineserver(name, uid) {
				return pid
			}
		}
	}
}

is_wineserver :: proc(pid: string, uid: linux.Uid) -> bool {
	path: [64]u8
	n := copy(path[:], "/proc/")
	n += copy(path[n:], pid)
	path[n] = 0
	st: linux.Stat
	if linux.stat(cstring(raw_data(path[:])), &st) != .NONE || st.uid != uid {
		return false
	}
	n += copy(path[n:], "/stat")
	path[n] = 0
	fd, errno := linux.open(cstring(raw_data(path[:])), {.CLOEXEC})
	if errno != .NONE {
		return false
	}
	defer linux.close(fd)
	// "<pid> (<name>) <state> ...", where the name may hold anything.
	stat: [1024]u8
	length, _ := linux.read(fd, stat[:])
	text := string(stat[:max(length, 0)])
	open_at := index_byte(text, '(')
	close_at := -1
	for i := len(text) - 1; i > open_at; i -= 1 {
		if text[i] == ')' {
			close_at = i
			break
		}
	}
	if open_at < 0 || close_at < 0 || close_at + 2 >= len(text) {
		return false
	}
	// One that has exited and not been waited for is gone all the same.
	return has_prefix(text[open_at + 1:close_at], "wineserver") && text[close_at + 2] != 'Z'
}

// The environment with the directory of lacd's socket among the ones the
// Steam Linux Runtime is to show the game, so that the game can ask for
// reports from in there. If that cannot be done the environment is returned
// as it was.
add_to_container :: proc(env: [^]cstring) -> [^]cstring {
	path := socket_path()
	slash := -1
	for i in 0 ..< len(path) {
		if path[i] == '/' {
			slash = i
		}
	}
	// Only a whole directory, and only by its full path, can be named.
	if slash <= 0 || path[0] != '/' {
		return env
	}
	directory := path[:slash]

	old, had := getenv(CONTAINER_VARIABLE)
	separator := ":" if had && old != "" else ""
	needed := len(CONTAINER_VARIABLE) + 1 + len(old) + len(separator) + len(directory) + 1
	if needed > len(container_buffer) {
		return env
	}
	n := 0
	for part in ([]string{CONTAINER_VARIABLE, "=", old, separator, directory}) {
		n += copy(container_buffer[n:], part)
	}
	container_buffer[n] = 0
	entry := cstring(raw_data(container_buffer[:]))

	count := 0
	replaced := false
	for i := 0; env[i] != nil; i += 1 {
		if count >= MAX_ENVIRONMENT {
			return env
		}
		if has_prefix(string(env[i]), CONTAINER_VARIABLE + "=") {
			new_environment[count] = entry
			replaced = true
		} else {
			new_environment[count] = env[i]
		}
		count += 1
	}
	if !replaced {
		new_environment[count] = entry
		count += 1
	}
	new_environment[count] = nil
	return raw_data(new_environment[:])
}

// Runs a command, looked up in $PATH if its name has no slash in it. Only
// returns if that failed.
execute :: proc(command: cstring, argv: [^]cstring, env: [^]cstring) -> linux.Errno {
	name := string(command)
	for ch in transmute([]u8)name {
		if ch == '/' {
			return linux.execve(command, argv, env)
		}
	}

	search, found := getenv("PATH")
	if !found {
		search = "/usr/local/bin:/usr/bin:/bin"
	}
	result := linux.Errno.ENOENT
	for len(search) > 0 {
		directory := search
		if colon := index_byte(search, ':'); colon >= 0 {
			directory = search[:colon]
			search = search[colon + 1:]
		} else {
			search = ""
		}
		if directory == "" {
			directory = "."
		}
		if len(directory) + 1 + len(name) + 1 > len(path_buffer) {
			continue
		}
		n := copy(path_buffer[:], directory)
		path_buffer[n] = '/'
		n += 1
		n += copy(path_buffer[n:], name)
		path_buffer[n] = 0

		errno := linux.execve(cstring(raw_data(path_buffer[:])), argv, env)
		// Something that is there and cannot be run is the better thing
		// to tell about than all the places where it is not.
		if errno != .ENOENT && errno != .ENOTDIR {
			result = errno
		}
	}
	return result
}

index_byte :: proc(text: string, ch: u8) -> int {
	for i in 0 ..< len(text) {
		if text[i] == ch {
			return i
		}
	}
	return -1
}
