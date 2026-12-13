// SPDX-License-Identifier: AGPL-3.0-or-later

// What lacd hands out and what a receiver checks: records in a hash chain,
// a signed statement about a stretch of that chain, and a TPM quote that ties
// the signing key to the state the machine booted into.
//
// lacd uses the half that builds these, the verifier the half that checks
// them. Nothing here touches the system, so all of it is unit-tested.
package evidence

import "core:container/queue"
import "core:crypto/ed25519"
import "core:crypto/hash"
import "core:encoding/hex"
import "core:fmt"
import "core:strings"

DIGEST_SIZE :: 32
Digest :: [DIGEST_SIZE]u8

KEY_SIZE :: ed25519.PUBLIC_KEY_SIZE
SIGNATURE_SIZE :: ed25519.SIGNATURE_SIZE

STATEMENT_VERSION :: 2

// A nonce is chosen by whoever will check the reply, and comes back signed,
// which is what shows the reply was made for them and after they asked.
MAX_NONCE_LENGTH :: 64

Entry :: struct {
	line:  string,
	// The chain value after this record.
	chain: Digest,
}

// The records of one session. Records are numbered from 1, and each one's
// chain value is the hash of the one before it and the record, so that a
// signature over one chain value vouches for every record up to there.
//
// Only the newest records are kept. Dropping old ones does not break the
// chain: the value before the oldest kept record is remembered.
Log :: struct {
	session:      u64,
	entries:      queue.Queue(Entry),
	bytes:        int,
	limit:        int,
	// The number the next record will get.
	next:         u64,
	// The chain value before the oldest kept record, and after the newest.
	before_first: Digest,
	chain:        Digest,
}

// Where a session's chain starts. It depends on the key and the session, so
// records cannot be moved from one log into another.
genesis :: proc(key: []u8, session: u64) -> (digest: Digest) {
	ctx: hash.Context
	hash.init(&ctx, .SHA256)
	hash.update(&ctx, transmute([]u8)string("lac log v1\n"))
	hash.update(&ctx, key)
	number: [8]u8
	for i in 0 ..< 8 {
		number[i] = u8(session >> (8 * uint(i)))
	}
	hash.update(&ctx, number[:])
	hash.final(&ctx, digest[:])
	return
}

// The chain value after `line`, given the one before it.
extend :: proc(previous: Digest, line: string) -> (digest: Digest) {
	previous := previous
	ctx: hash.Context
	hash.init(&ctx, .SHA256)
	hash.update(&ctx, previous[:])
	hash.update(&ctx, transmute([]u8)line)
	hash.final(&ctx, digest[:])
	return
}

log_init :: proc(log: ^Log, key: []u8, session: u64, limit: int, allocator := context.allocator) {
	log^ = {}
	log.session = session
	log.limit = limit
	log.next = 1
	log.chain = genesis(key, session)
	log.before_first = log.chain
	queue.init(&log.entries, allocator = allocator)
}

log_destroy :: proc(log: ^Log) {
	for queue.len(log.entries) > 0 {
		delete(queue.pop_front(&log.entries).line, log.entries.data.allocator)
	}
	queue.destroy(&log.entries)
}

// Adds a record, which must be one line, and drops the oldest ones if the
// log has grown past its limit.
log_append :: proc(log: ^Log, line: string) {
	allocator := log.entries.data.allocator
	log.chain = extend(log.chain, line)
	queue.push_back(&log.entries, Entry{strings.clone(line, allocator), log.chain})
	log.bytes += len(line)
	log.next += 1

	for log.bytes > log.limit && queue.len(log.entries) > 1 {
		oldest := queue.pop_front(&log.entries)
		log.before_first = oldest.chain
		log.bytes -= len(oldest.line)
		delete(oldest.line, allocator)
	}
}

valid_nonce :: proc(nonce: string) -> bool {
	if len(nonce) == 0 || len(nonce) > MAX_NONCE_LENGTH {
		return false
	}
	for ch in transmute([]u8)nonce {
		if !(ch >= '0' && ch <= '9') && !(ch >= 'a' && ch <= 'f') {
			return false
		}
	}
	return true
}

// Builds the reply to "which records come after number `after`?": the
// records, one per line, then a statement saying which records these are and
// what the chain value is before and after them, then a signature over the
// statement line.
//
// At most `max_bytes` of records are included, but always one if there is
// one; `latest` in the statement tells the receiver whether to ask again.
// `uptime_ns` is lacd's clock as it builds the reply, the clock its
// heartbeats' `uptime_ns` are on, so that a receiver can tell from the
// reply alone how long ago the last heartbeat was. Fails only if `after` is
// a record that does not exist yet.
build_report :: proc(
	log: ^Log,
	private_key: ^ed25519.Private_Key,
	after: u64,
	nonce: string,
	uptime_ns: i64,
	max_bytes: int,
	allocator := context.allocator,
) -> (report: string, ok: bool) {
	latest := log.next - 1
	if after > latest || !valid_nonce(nonce) {
		return "", false
	}
	kept := u64(queue.len(log.entries))
	oldest := log.next - kept
	first := max(after + 1, oldest)

	previous := log.before_first
	if first > oldest {
		previous = queue.get(&log.entries, int(first - 1 - oldest)).chain
	}

	b := strings.builder_make(allocator)
	last := first - 1
	chain := previous
	for number := first; number <= latest; number += 1 {
		entry := queue.get(&log.entries, int(number - oldest))
		if number > first && strings.builder_len(b) + len(entry.line) + 1 > max_bytes {
			break
		}
		strings.write_string(&b, entry.line)
		strings.write_byte(&b, '\n')
		last = number
		chain = entry.chain
	}

	key: [KEY_SIZE]u8
	ed25519.private_key_public_bytes(private_key, key[:])

	statement_start := strings.builder_len(b)
	fmt.sbprintf(
		&b,
		`{{"type":"statement","version":%d,"session":%d,"after":%d,"first":%d,"last":%d,"latest":%d,"uptime_ns":%d,` +
		`"prev_chain":"%s","chain":"%s","nonce":"%s","key":"%s"}}`,
		STATEMENT_VERSION, log.session, after, first, last, latest, uptime_ns,
		to_hex(previous[:]), to_hex(chain[:]), nonce, to_hex(key[:]),
	)
	statement := b.buf[statement_start:]

	signature: [SIGNATURE_SIZE]u8
	ed25519.sign(private_key, statement, signature[:])
	fmt.sbprintf(&b, "\n" + `{{"type":"signature","alg":"ed25519","sig":"%s"}}` + "\n", to_hex(signature[:]))
	return strings.to_string(b), true
}

// Lower-case hex; the result lasts until the temporary allocator is emptied.
to_hex :: proc(bytes: []u8) -> string {
	return string(hex.encode(bytes, context.temp_allocator))
}

// Decodes exactly `len(dst)` bytes of lower-case hex.
from_hex :: proc(text: string, dst: []u8) -> bool {
	if len(text) != 2 * len(dst) {
		return false
	}
	for i in 0 ..< len(dst) {
		high := hex_digit(text[2 * i]) or_return
		low := hex_digit(text[2 * i + 1]) or_return
		dst[i] = high << 4 | low
	}
	return true
}

@(private)
hex_digit :: proc(ch: u8) -> (value: u8, ok: bool) {
	switch ch {
	case '0' ..= '9':
		return ch - '0', true
	case 'a' ..= 'f':
		return ch - 'a' + 10, true
	}
	return 0, false
}
