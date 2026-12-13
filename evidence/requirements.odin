// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

// What a receiver can require of the machine a report comes from, beyond the
// report being genuine. lacd only states facts; these are one reading of
// them, for receivers that want it, and a receiver with other needs reads
// the records itself.

import "core:encoding/json"
import "core:strings"

Requirement :: enum {
	// Every device's memory access goes through an IOMMU that translates
	// its addresses: there is an IOMMU, and no group of devices is in
	// passthrough. Some machines put a device in passthrough on their own,
	// often an integrated graphics chip; they do not meet this.
	Iommu,
	// lacd's heartbeats keep coming: the last one came within two of the
	// intervals lacd states before lacd built the reply, and none came
	// more than two intervals after the one before it, both on lacd's
	// clock. Needs a receiver state; see state.odin.
	Heartbeat,
	// lacd got every event the kernel side had for it: no heartbeat in
	// the reply counts a drop, or says lacd could not read the count.
	// Without a receiver state, any drop counted since lacd started is
	// unmet; with one, only drops counted since the last heartbeat seen.
	// A drop shows at the first heartbeat after it.
	No_Drops,
}
Requirements :: bit_set[Requirement]

REQUIREMENT_NAMES := [Requirement]string {
	.Iommu     = "iommu",
	.Heartbeat = "heartbeat",
	.No_Drops  = "no-drops",
}

// The domain types of an IOMMU group that keep its devices to the memory
// they were given; see lacd/iommu.odin.
@(private)
CONFINING_DOMAINS := []string{"DMA", "DMA-FQ", "blocked", "unknown"}

// Reads a comma-separated list of requirement names.
parse_requirements :: proc(text: string) -> (required: Requirements, ok: bool) {
	for name in strings.split(text, ",", context.temp_allocator) {
		found := false
		for requirement in Requirement {
			if name == REQUIREMENT_NAMES[requirement] {
				required += {requirement}
				found = true
			}
		}
		if !found {
			return {}, false
		}
	}
	return required, true
}

// The requirements a valid report shows unmet. A requirement is unmet if
// any record in the report says otherwise, or if the report starts at the
// beginning of the log and nothing in it says either way.
//
// lacd puts the platform record first in every log, and later changes in
// kernel_state records. A receiver that has checked the reports before this
// one has seen the state those left; this one shows what changed since.
//
// Every heartbeat restates the drops counted since lacd started, so for
// no-drops a report without a heartbeat says nothing, and one with a drop
// in it leaves the requirement unmet for the rest of that run of lacd.
unmet_requirements :: proc(report: Report, required: Requirements) -> (unmet: Requirements) {
	if .Iommu in required {
		// Whether this report answers a request from the start: the
		// records it lost and the ones it has are all there were.
		from_start := report.first - report.lost == 1

		stated, any_unmet, _ := read_iommu(report)
		if any_unmet || from_start && !stated {
			unmet += {.Iommu}
		}
	}
	if .No_Drops in required {
		for record in report.records {
			if dropped, is_heartbeat := heartbeat_dropped(record); is_heartbeat && dropped != 0 {
				unmet += {.No_Drops}
			}
		}
	}
	return
}

// The drops a heartbeat record counts, -1 if lacd could not read the count
// (null), or if the record does not say. `is_heartbeat` is false for any
// other record.
@(private)
heartbeat_dropped :: proc(record: string) -> (dropped: i64, is_heartbeat: bool) {
	value, err := json.parse_string(record, .JSON, true, context.temp_allocator)
	object, is_object := value.(json.Object)
	if err != nil || !is_object {
		return
	}
	if type, _ := object["type"].(json.String); type != "heartbeat" {
		return
	}
	return dropped_of(object), true
}

// The drops a heartbeat counts, as for heartbeat_dropped.
@(private)
dropped_of :: proc(heartbeat: json.Object) -> i64 {
	count, has_count := heartbeat["dropped"].(json.Integer)
	return i64(count) if has_count && count >= 0 else -1
}

// What the records of a report say about the IOMMU: whether any says
// anything, whether any says the requirement is unmet, and whether the last
// one that says something says it is met.
@(private)
read_iommu :: proc(report: Report) -> (stated, any_unmet, last_met: bool) {
	for record in report.records {
		value, err := json.parse_string(record, .JSON, true, context.temp_allocator)
		object, is_object := value.(json.Object)
		if err != nil || !is_object {
			continue
		}
		type, _ := object["type"].(json.String)
		iommu, has_iommu := object["iommu"]
		if (type != "platform" && type != "kernel_state") || !has_iommu {
			continue
		}
		stated = true
		last_met = iommu_confines_devices(iommu)
		any_unmet ||= !last_met
	}
	return
}

// Reads the "iommu" object lacd writes. Null, meaning lacd could not tell,
// does not meet the requirement.
@(private)
iommu_confines_devices :: proc(value: json.Value) -> bool {
	iommu, is_object := value.(json.Object)
	if !is_object {
		return false
	}
	units, has_units := iommu["units"].(json.Array)
	groups, has_groups := iommu["groups"].(json.Object)
	passthrough, has_passthrough := iommu["passthrough"].(json.Array)
	if !has_units || !has_groups || !has_passthrough || len(units) == 0 || len(passthrough) != 0 {
		return false
	}
	translating := false
	for type, count in groups {
		n, is_integer := count.(json.Integer)
		if !is_integer {
			return false
		}
		confining := false
		for allowed in CONFINING_DOMAINS {
			confining ||= type == allowed
		}
		if n > 0 && !confining {
			return false
		}
		translating ||= n > 0 && (type == "DMA" || type == "DMA-FQ")
	}
	return translating
}

// What a receiver can require of a valid attestation: registers it must
// cover, and registers the event log must explain. A valid attestation may
// cover any of the TPM's registers, even none: lacd quotes every register
// the TPM has, but the TPM signs whatever selection it is asked for, and
// root on the machine can ask it with lacd's key. Without these, the
// receiver reads `pcrs` itself.
Attestation_Requirement :: enum {
	// The quote covers each of the registers.
	Pcrs,
	// The event log replays each of them to its quoted value (and so the
	// quote covers it). Needs an event log.
	Replayed,
}
Attestation_Requirements :: bit_set[Attestation_Requirement]

ATTESTATION_REQUIREMENT_NAMES := [Attestation_Requirement]string {
	.Pcrs     = "pcrs",
	.Replayed = "replayed",
}

// The registers a requirement named without a list covers: those the
// firmware and boot loader measure into before the kernel runs.
DEFAULT_REQUIRED_REGISTERS :: 0xff

// Which registers each requirement names, one bit each; zero for one not
// required.
Attestation_Required :: [Attestation_Requirement]u32

// Reads a comma-separated list of requirements, each a name, or a name, "="
// and the registers: numbers and ranges ("0-7"), separated by commas as
// well. A number or range belongs to the requirement before it, so
// "pcrs=0-7,14,replayed=4" asks for registers 0 to 7 and 14 to be covered
// and register 4 replayed. A name without "=" stands for registers 0 to 7.
parse_attestation_requirements :: proc(text: string) -> (required: Attestation_Required, ok: bool) {
	current: Maybe(Attestation_Requirement)
	for item in strings.split(text, ",", context.temp_allocator) {
		name, has_list, registers := strings.partition(item, "=")
		found := false
		for requirement in Attestation_Requirement {
			if name == ATTESTATION_REQUIREMENT_NAMES[requirement] {
				found = true
				current = nil
				if has_list == "" {
					required[requirement] |= DEFAULT_REQUIRED_REGISTERS
				} else {
					current = requirement
				}
			}
		}
		if !found {
			// A number or range, of the requirement before it.
			registers = item
		} else if has_list == "" {
			continue
		}
		requirement, listing := current.?
		mask, read := parse_register_range(registers)
		if !listing || !read {
			return {}, false
		}
		required[requirement] |= mask
	}
	return required, true
}

// "n" or "n-m", registers 0 to 23.
@(private = "file")
parse_register_range :: proc(text: string) -> (mask: u32, ok: bool) {
	first_text, dash, last_text := strings.partition(text, "-")
	first, last: int
	if first, ok = parse_register(first_text); !ok {
		return
	}
	last = first
	if dash != "" {
		if last, ok = parse_register(last_text); !ok || last < first {
			return 0, false
		}
	}
	for register in first ..= last {
		mask |= 1 << uint(register)
	}
	return mask, true
}

// A register's number, in decimal without leading zeros.
@(private = "file")
parse_register :: proc(text: string) -> (register: int, ok: bool) {
	if len(text) == 0 || len(text) > 2 || len(text) > 1 && text[0] == '0' {
		return
	}
	for ch in transmute([]u8)text {
		if ch < '0' || ch > '9' {
			return 0, false
		}
		register = register * 10 + int(ch - '0')
	}
	return register, register < PCR_COUNT
}

// The requirements a valid attestation leaves unmet: `pcr_mask` is the
// registers its quote covers, `replayed` those the event log replayed to
// their quoted values (Boot.replayed; zero without a log, or with one that
// could not be read).
unmet_attestation_requirements :: proc(
	pcr_mask, replayed: u32,
	required: Attestation_Required,
) -> (
	unmet: Attestation_Requirements,
) {
	if required[.Pcrs] & ~pcr_mask != 0 {
		unmet += {.Pcrs}
	}
	if required[.Replayed] & ~replayed != 0 {
		unmet += {.Replayed}
	}
	return
}
