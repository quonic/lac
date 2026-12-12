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
