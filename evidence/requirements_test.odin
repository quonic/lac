// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

import "core:fmt"
import "core:slice"
import "core:testing"

@(private = "file")
IOMMU_ON :: `{"units":["dmar0"],"groups":{"DMA-FQ":10,"blocked":1},"passthrough":[],"dma_protection":null}`

@(private = "file")
platform :: proc(iommu: string) -> string {
	return fmt.tprintf(`{{"type":"platform","secure_boot":true,"iommu":%s,"db":[]}}`, iommu)
}

@(private = "file")
kernel_state :: proc(iommu: string) -> string {
	return fmt.tprintf(`{{"type":"kernel_state","tainted":0,"lockdown":"none","iommu":%s}}`, iommu)
}

// A valid report holding `records`, numbered from `first`, having lost
// `lost` records before them.
@(private = "file")
report_of :: proc(first: u64, lost: u64, records: ..string) -> Report {
	return {valid = true, first = first, lost = lost, last = first + u64(len(records)) - 1, records = slice.clone(records, context.temp_allocator)}
}

@(private = "file")
unmet :: proc(report: Report) -> Requirements {
	return unmet_requirements(report, {.Iommu})
}

@(test)
a_translating_iommu_meets_the_requirement :: proc(t: ^testing.T) {
	testing.expect_value(t, unmet(report_of(1, 0, platform(IOMMU_ON), `{"type":"key"}`)), Requirements{})
	// Nothing is asked, nothing is unmet.
	testing.expect_value(t, unmet_requirements(report_of(1, 0, platform("null")), {}), Requirements{})
}

@(test)
no_iommu_or_passthrough_does_not :: proc(t: ^testing.T) {
	cases := []string {
		`null`,
		`{"units":[],"groups":{},"passthrough":[],"dma_protection":null}`,
		`{"units":["dmar0"],"groups":{"DMA":3,"identity":1},"passthrough":[{"device":"0000:00:02.0","id":"8086:46a6","class":"0x030000"}],"dma_protection":null}`,
		// Groups the kernel could not read, or a type this check does not know.
		`{"units":["dmar0"],"groups":{"DMA":3,"unreadable":1},"passthrough":[],"dma_protection":null}`,
		`{"units":["dmar0"],"groups":{"DMA":3,"something-new":1},"passthrough":[],"dma_protection":null}`,
		// An IOMMU that confines nothing to what it was given.
		`{"units":["dmar0"],"groups":{"blocked":3},"passthrough":[],"dma_protection":null}`,
		`{"units":["dmar0"],"passthrough":[],"dma_protection":null}`,
	}
	for iommu in cases {
		testing.expectf(t, unmet(report_of(1, 0, platform(iommu))) == {.Iommu}, "met by %s", iommu)
	}
}

@(test)
a_report_from_the_start_must_say :: proc(t: ^testing.T) {
	// From an older lacd, or with the platform record lost.
	testing.expect_value(t, unmet(report_of(1, 0, `{"type":"platform","secure_boot":true}`)), Requirements{.Iommu})
	testing.expect_value(t, unmet(report_of(3, 2, `{"type":"heartbeat"}`)), Requirements{.Iommu})
	// A later report need not repeat what an earlier one said.
	testing.expect_value(t, unmet(report_of(5, 0, `{"type":"heartbeat"}`)), Requirements{})
}

@(test)
a_change_while_running_is_caught :: proc(t: ^testing.T) {
	passthrough := `{"units":["dmar0"],"groups":{"DMA-FQ":9,"identity":1},"passthrough":[{"device":"0000:00:09.0","id":"1234:11e8","class":"0x00ff00"}],"dma_protection":null}`
	testing.expect_value(t, unmet(report_of(5, 0, kernel_state(passthrough))), Requirements{.Iommu})
	// Even if it was switched back by the time the report was fetched.
	testing.expect_value(
		t,
		unmet(report_of(1, 0, platform(IOMMU_ON), kernel_state(passthrough), kernel_state(IOMMU_ON))),
		Requirements{.Iommu},
	)
	// Other records cannot meet or break it.
	testing.expect_value(t, unmet(report_of(5, 0, `{"type":"test","iommu":null}`)), Requirements{})
}

@(private = "file")
heartbeat :: proc(dropped: string) -> string {
	return fmt.tprintf(`{{"type":"heartbeat","count":4,"uptime_ns":4000000000,"interval_s":1,"last_seq":12,"dropped":%s}}`, dropped)
}

// Without a state, any drop a heartbeat in the report counts since lacd
// started is unmet; a report without a heartbeat says nothing.
@(test)
a_heartbeat_that_counts_a_drop_does_not_meet_no_drops :: proc(t: ^testing.T) {
	no_drops :: proc(report: Report) -> Requirements {
		return unmet_requirements(report, {.No_Drops})
	}
	testing.expect_value(t, no_drops(report_of(1, 0, platform(IOMMU_ON), heartbeat("0"))), Requirements{})
	testing.expect_value(t, no_drops(report_of(5, 0, heartbeat("0"), heartbeat("2"))), Requirements{.No_Drops})
	testing.expect_value(t, no_drops(report_of(5, 0, heartbeat("2"), heartbeat("2"))), Requirements{.No_Drops})
	// lacd could not read the count.
	testing.expect_value(t, no_drops(report_of(5, 0, heartbeat("null"))), Requirements{.No_Drops})
	testing.expect_value(t, no_drops(report_of(5, 0, `{"type":"heartbeat","count":4}`)), Requirements{.No_Drops})
	// Nothing to go by, and other records cannot break it.
	testing.expect_value(t, no_drops(report_of(5, 0, `{"type":"test","dropped":7}`)), Requirements{})
	testing.expect_value(t, no_drops(report_of(1, 0, platform(IOMMU_ON))), Requirements{})
	// Asked together, each is judged on its own.
	testing.expect_value(
		t,
		unmet_requirements(report_of(1, 0, platform("null"), heartbeat("1")), {.Iommu, .No_Drops}),
		Requirements{.Iommu, .No_Drops},
	)
	testing.expect_value(t, unmet_requirements(report_of(5, 0, heartbeat("1")), {.Iommu}), Requirements{})
}

@(test)
requirements_are_read_by_name :: proc(t: ^testing.T) {
	required, ok := parse_requirements("iommu")
	testing.expect(t, ok)
	testing.expect_value(t, required, Requirements{.Iommu})
	required, ok = parse_requirements("iommu,heartbeat,no-drops")
	testing.expect(t, ok)
	testing.expect_value(t, required, Requirements{.Iommu, .Heartbeat, .No_Drops})
	rejected := []string{"", "IOMMU", "iommu,", "iommu,hsi", "no_drops"}
	for text in rejected {
		_, ok = parse_requirements(text)
		testing.expectf(t, !ok, "accepted %q", text)
	}
}
