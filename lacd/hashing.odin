// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// Records name the files a process uses by their SHA-256. Reading a large
// file takes time, so it is done by a worker thread (see workers.odin): the
// event loop opens the file at once, while the link to it still leads to the
// right one, checks it, and hands the worker the handle. A record that names
// a digest still being worked out waits until the worker is done, and is
// emitted then; records of later events can come first meanwhile.

import "core:crypto/hash"
import "core:encoding/hex"
import "core:fmt"
import "core:strings"
import "core:sys/linux"

import "buildid"

// Identifies one state of one file. A digest is reused for as long as these
// all stay the same.
File_Version :: struct {
	dev_major:  u32,
	dev_minor:  u32,
	ino:        u64,
	size:       u64,
	mtime_sec:  i64,
	mtime_nsec: u32,
	ctime_sec:  i64,
	ctime_nsec: u32,
}

MAX_CACHED_DIGESTS :: 8192
HASH_BUFFER_SIZE :: 1 << 20

// Reading a larger file would keep the worker from every other file for too
// long.
MAX_HASHED_SIZE :: 4 << 30

// Files waiting for the worker each hold a file descriptor, so their number
// is bounded.
MAX_QUEUED_HASHES :: 512

// Why a file has no digest.
HASH_GONE :: "gone" // the process or the file was no longer there
HASH_UNREADABLE :: "unreadable"
HASH_NOT_A_FILE :: "not a regular file"
HASH_TOO_LARGE :: "too large"
HASH_MEMORY_BACKED :: "memory-backed" // lacd does not read memory, so it does not read these
HASH_CHANGED :: "changed" // not, or no longer, the file that was used
HASH_BUSY :: "busy" // too many files were already waiting to be hashed
HASH_NO_FILE :: "no file" // lacd knows of no file this came from
HASH_PATH_TOO_LONG :: "path-too-long" // the kernel side could not write down the path

// What it takes to name a file's digest: the digest, or the reason there is
// none, or a file still to be read.
Hash_Request :: struct {
	digest:  string,
	problem: string,
	// If set, `file` is a handle on the file to read, opened with O_PATH.
	pending: bool,
	file:    linux.Fd,
	version: File_Version,
	// Also find the build ID in the file, which is a kernel module.
	build_id: bool,
}

// For the hash worker: read the file behind `file` and hash it, and find the
// build ID in it if asked. The worker closes `file`.
Hash_Job :: struct {
	file:    linux.Fd,
	using key: Hash_Key,
}

// Requests for the same file and the same work are made into one job.
Hash_Key :: struct {
	version:  File_Version,
	build_id: bool,
}

Hash_Result :: struct {
	using key: Hash_Key,
	sum:       [32]u8,
	problem:   string, // one of the constants above, or "" for a digest
	found:     Maybe(buildid.Id),
}

// A record that names digests, written as far as is known. `missing` digests
// are still with the worker.
Digest_Record :: struct {
	session:   u64,
	retention: Retention,
	text:      strings.Builder,
	blanks:    [dynamic]Blank,
	missing:   int,
	// Called once the record is done with, emitted or not, if set.
	emitted:   proc(d: ^Daemon),
	// For a `mapping` record whose digest was still to be worked out: what
	// it is about (see settle_mapping in processes.odin).
	mapping:   Maybe(Mapping_Note),
}

// Where in a record's text a digest goes, and what it turned out to be.
Blank :: struct {
	offset:   int,
	digest:   string,
	problem:  string,
	// For a module's file: the build ID of the module the kernel has, to
	// compare with the file's, and whether there is anything to compare.
	compare:  bool,
	loaded:   Maybe(buildid.Id),
	found:    Maybe(buildid.Id),
}

// A record waiting for the digest of one file.
Digest_Waiter :: struct {
	record: ^Digest_Record,
	blank:  int,
}

// Looks at the file `path` leads to, and says what its digest is, or why it
// has none, or that it still has to be read. Callers pass /proc links that
// the kernel resolves to the exact file a process is using, so a renamed,
// replaced or deleted file cannot be swapped for another one.
//
// Where there is no such link, the caller passes what the kernel side saw of
// the file as `expected`, and a file that does not match it is not hashed.
//
// With `build_id`, the file is a kernel module, and the worker also reads the
// build ID in it; the digest cache is not used then.
look_at_file :: proc(d: ^Daemon, path: cstring, expected: ^File_Identity = nil, build_id := false) -> (request: Hash_Request) {
	// What the link leads to is chosen by the process being looked at, and
	// merely opening a device can have effects. So take a handle that opens
	// nothing, check that it is an ordinary file, and only then open that
	// same file for reading.
	handle, errno := linux.open(path, {.PATH, .CLOEXEC})
	if errno != .NONE {
		request.problem = HASH_GONE if errno == .ENOENT || errno == .ESRCH else HASH_UNREADABLE
		return
	}

	st: linux.Statx
	problem := ""
	if linux.statx(handle, "", {.EMPTY_PATH}, {.TYPE, .INO, .SIZE, .MTIME, .CTIME}, &st) != .NONE {
		problem = HASH_UNREADABLE
	} else if !linux.S_ISREG(st.mode) {
		problem = HASH_NOT_A_FILE
	} else if expected != nil && !matches(&st, expected) {
		problem = HASH_CHANGED
	} else if st.size > MAX_HASHED_SIZE {
		problem = HASH_TOO_LARGE
	}
	if problem != "" {
		linux.close(handle)
		request.problem = problem
		return
	}

	version := File_Version {
		dev_major  = st.dev_major,
		dev_minor  = st.dev_minor,
		ino        = u64(st.ino),
		size       = st.size,
		mtime_sec  = st.mtime.sec,
		mtime_nsec = st.mtime.nsec,
		ctime_sec  = st.ctime.sec,
		ctime_nsec = st.ctime.nsec,
	}
	if cached, ok := d.digests[version]; ok && !build_id {
		linux.close(handle)
		request.digest = cached
		return
	}
	return {pending = true, file = handle, version = version, build_id = build_id}
}

// The device is not compared: what the kernel side reads from the
// superblock is not always what stat reports, on btrfs for one.
@(private = "file")
matches :: proc(st: ^linux.Statx, expected: ^File_Identity) -> bool {
	return u64(st.ino) == expected.ino && st.size == expected.size &&
		st.ctime.sec == expected.ctime_sec && st.ctime.nsec == expected.ctime_nsec
}

// Lets go of a request that will not be used.
drop_request :: proc(request: ^Hash_Request) {
	if request.pending {
		linux.close(request.file)
	}
	request^ = {}
}

// Starts a record that names digests. Write to its `text`, and use
// write_digest and finish_record.
begin_record :: proc(session: u64, retention := Retention.History) -> ^Digest_Record {
	r := new(Digest_Record)
	r.session = session
	r.retention = retention
	strings.builder_init(&r.text)
	return r
}

// Writes `"sha256":...` for the file of `request` into the record, or leaves
// room for it until the worker is done with the file.
write_digest :: proc(d: ^Daemon, r: ^Digest_Record, request: Hash_Request) {
	write_blank(d, r, request, Blank{})
}

// As write_digest, for a module's file, followed by whether the build ID in
// the file is `loaded`, the one of the module the kernel has:
// `"build_id_matches":true`, false, or null if either is unknown.
write_digest_and_build_id :: proc(d: ^Daemon, r: ^Digest_Record, request: Hash_Request, loaded: Maybe(buildid.Id)) {
	write_blank(d, r, request, Blank{compare = true, loaded = loaded})
}

@(private = "file")
write_blank :: proc(d: ^Daemon, r: ^Digest_Record, request: Hash_Request, blank: Blank) {
	blank := blank
	blank.offset = strings.builder_len(r.text)
	if !request.pending {
		blank.digest = strings.clone(request.digest)
		blank.problem = request.problem
		append(&r.blanks, blank)
		return
	}
	index := len(r.blanks)
	append(&r.blanks, blank)
	waiter := Digest_Waiter{r, index}

	// The same file can be asked for again before it has been read, an
	// ancestor shared by several actors for one.
	key := Hash_Key{request.version, request.build_id}
	if waiters, ok := &d.hashing[key]; ok {
		linux.close(request.file)
		append(waiters, waiter)
	} else if d.hashes_queued >= MAX_QUEUED_HASHES {
		linux.close(request.file)
		r.blanks[index].problem = HASH_BUSY
		return
	} else {
		d.hashing[key] = make([dynamic]Digest_Waiter)
		append(&d.hashing[key], waiter)
		d.hashes_queued += 1
		worker_submit(&d.hash_worker, Hash_Job{request.file, key})
	}
	r.missing += 1
}

// Emits the record if every digest in it is known; otherwise it is emitted
// once they are.
finish_record :: proc(d: ^Daemon, r: ^Digest_Record) {
	if r.missing > 0 {
		return
	}
	print := true
	if note, ok := &r.mapping.?; ok {
		print = settle_mapping(d, note, r.blanks[0].digest)
		delete(note.previous)
	}
	if print {
		text := string(r.text.buf[:])
		b := strings.builder_make(context.temp_allocator)
		at := 0
		for &blank in r.blanks {
			strings.write_string(&b, text[at:blank.offset])
			write_json_digest(&b, blank.digest, blank.problem)
			if blank.compare {
				strings.write_string(&b, `,"build_id_matches":`)
				loaded, has_loaded := blank.loaded.?
				found, has_found := blank.found.?
				if has_loaded && has_found {
					write_json_bool(&b, string(loaded.bytes[:loaded.len]) == string(found.bytes[:found.len]))
				} else {
					strings.write_string(&b, "null")
				}
			}
			at = blank.offset
		}
		strings.write_string(&b, text[at:])
		emit(d, r.session, strings.to_string(b), r.retention)
	}
	emitted := r.emitted

	for blank in r.blanks {
		delete(blank.digest)
	}
	delete(r.blanks)
	strings.builder_destroy(&r.text)
	free(r)
	if emitted != nil {
		emitted(d)
	}
}

// Fills in what the worker found, and emits the records that were waiting
// only for that.
take_hash_results :: proc(d: ^Daemon) {
	for result in worker_take(&d.hash_worker) {
		d.hashes_queued -= 1
		digest := ""
		if result.problem == "" {
			sum := result.sum
			digest = string(hex.encode(sum[:]))
			if len(d.digests) >= MAX_CACHED_DIGESTS {
				for _, old in d.digests {
					delete(old)
				}
				clear(&d.digests)
			}
			if old, cached := d.digests[result.version]; cached {
				delete(old)
			}
			d.digests[result.version] = digest
		}

		waiters := d.hashing[result.key]
		delete_key(&d.hashing, result.key)
		for waiter in waiters {
			r := waiter.record
			r.blanks[waiter.blank].digest = strings.clone(digest)
			r.blanks[waiter.blank].problem = result.problem
			r.blanks[waiter.blank].found = result.found
			r.missing -= 1
			finish_record(d, r)
		}
		delete(waiters)
	}
}

// The hash worker's state.
Hasher :: struct {
	buffer: []u8,
}

// Module files larger than this are hashed, but their build ID is not
// looked for.
MAX_MODULE_FILE :: 256 << 20

// Runs on the hash worker: reads the file and hashes it.
run_hash_job :: proc(state: rawptr, job: ^Hash_Job) -> (result: Hash_Result) {
	h := (^Hasher)(state)
	result.key = job.key
	defer linux.close(job.file)

	fd, errno := linux.open(fmt.ctprintf("/proc/self/fd/%d", job.file), {.CLOEXEC})
	if errno != .NONE {
		result.problem = HASH_UNREADABLE
		return
	}
	defer linux.close(fd)

	if h.buffer == nil {
		h.buffer = make([]u8, HASH_BUFFER_SIZE)
	}
	ctx: hash.Context
	hash.init(&ctx, .SHA256)
	// The file can grow while it is read; stop at the limit regardless.
	total: u64
	for {
		n, read_errno := linux.read(fd, h.buffer)
		if read_errno == .EINTR {
			continue
		}
		total += u64(max(n, 0))
		if read_errno != .NONE || total > MAX_HASHED_SIZE {
			hash.final(&ctx, result.sum[:])
			result.problem = HASH_UNREADABLE if read_errno != .NONE else HASH_TOO_LARGE
			return
		}
		if n == 0 {
			break
		}
		hash.update(&ctx, h.buffer[:n])
	}
	hash.final(&ctx, result.sum[:])

	// A file that was written to while it was read has no meaningful digest.
	after: linux.Statx
	if linux.statx(fd, "", {.EMPTY_PATH}, {.SIZE, .CTIME}, &after) != .NONE {
		result.problem = HASH_UNREADABLE
		return
	}
	v := job.version
	if after.size != v.size || after.ctime.sec != v.ctime_sec || after.ctime.nsec != v.ctime_nsec {
		result.problem = HASH_CHANGED
		return
	}
	if job.build_id && v.size <= MAX_MODULE_FILE {
		result.found = read_build_id(fd, int(v.size))
	}
	return
}

// The build ID in a module file, read again from the start.
@(private = "file")
read_build_id :: proc(fd: linux.Fd, size: int) -> Maybe(buildid.Id) {
	data := make([]u8, size)
	defer delete(data)
	for done := 0; done < size; {
		n, errno := linux.pread(fd, data[done:], i64(done))
		if errno == .EINTR {
			continue
		}
		if errno != .NONE || n <= 0 {
			return nil
		}
		done += n
	}
	if id, ok := buildid.from_file(data); ok {
		return id
	}
	return nil
}

// Looks at the file a process `tgid` used, from the path the kernel side
// recorded as that process saw it, as look_at_file does; it is read only if
// it is still the file `expected` describes. The process is tried first,
// which matters if it runs in a container; if it is gone, the path is tried
// as lacd sees it.
look_at_recorded_file :: proc(d: ^Daemon, tgid: u32, path: string, expected: ^File_Identity) -> (request: Hash_Request) {
	if path == "" {
		return {problem = HASH_UNREADABLE}
	}
	// The kernel marks the path of a file that no longer has a name.
	if strings.has_suffix(path, " (deleted)") {
		return {problem = HASH_GONE}
	}
	request = look_at_file(d, fmt.ctprintf("/proc/%d/root%s", tgid, path), expected)
	if no_digest_yet(request) {
		request = look_at_file(d, fmt.ctprintf("%s", path), expected)
	}
	return
}

// Whether a file that gave `request` might yet be found another way: it was
// not there, could not be read, or was not the one expected.
no_digest_yet :: proc(request: Hash_Request) -> bool {
	return !request.pending && request.digest == "" &&
		request.problem != HASH_NOT_A_FILE && request.problem != HASH_TOO_LARGE
}
