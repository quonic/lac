// SPDX-License-Identifier: AGPL-3.0-or-later
package evidence

import "core:fmt"
import "core:slice"
import "core:testing"

@(private = "file")
IOMMU_ON :: `{"units":["dmar0"],"groups":{"DMA-FQ":10,"blocked":1},"passthrough":[],"dma_protection":null}`

@(private = "file")
platform :: proc(iommu: string) -> string {
	return fmt.tprintf(`{{"version":1,"type":"platform","secure_boot":true,"iommu":%s,"db":[]}}`, iommu)
}

@(private = "file")
kernel_state :: proc(iommu: string) -> string {
	return fmt.tprintf(`{{"version":1,"type":"kernel_state","tainted":0,"lockdown":"none","iommu":%s}}`, iommu)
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
	testing.expect_value(t, unmet(report_of(1, 0, platform(IOMMU_ON), `{"version":1,"type":"key"}`)), Requirements{})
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
	testing.expect_value(t, unmet(report_of(1, 0, `{"version":1,"type":"platform","secure_boot":true}`)), Requirements{.Iommu})
	testing.expect_value(t, unmet(report_of(3, 2, `{"version":1,"type":"heartbeat"}`)), Requirements{.Iommu})
	// A later report need not repeat what an earlier one said.
	testing.expect_value(t, unmet(report_of(5, 0, `{"version":1,"type":"heartbeat"}`)), Requirements{})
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
	testing.expect_value(t, unmet(report_of(5, 0, `{"version":1,"type":"test","iommu":null}`)), Requirements{})
}

@(private = "file")
heartbeat :: proc(dropped: string) -> string {
	return fmt.tprintf(`{{"version":1,"type":"heartbeat","count":4,"uptime_ns":4000000000,"interval_s":1,"last_seq":12,"dropped":%s}}`, dropped)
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
	testing.expect_value(t, no_drops(report_of(5, 0, `{"version":1,"type":"heartbeat","count":4}`)), Requirements{.No_Drops})
	// Nothing to go by, and other records cannot break it.
	testing.expect_value(t, no_drops(report_of(5, 0, `{"version":1,"type":"test","dropped":7}`)), Requirements{})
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

@(test)
attestation_requirements_name_registers :: proc(t: ^testing.T) {
	Case :: struct {
		text:     string,
		required: Attestation_Required,
	}
	cases := []Case {
		{"pcrs", #partial {.Pcrs = 0xff}},
		{"replayed", #partial {.Replayed = 0xff}},
		{"pcrs=0-7", #partial {.Pcrs = 0xff}},
		{"pcrs=0-7,14,replayed=4", #partial {.Pcrs = 0x40ff, .Replayed = 0x10}},
		{"pcrs=23,pcrs=0", #partial {.Pcrs = 1 << 23 | 1}},
		{"replayed=7,pcrs", #partial {.Pcrs = 0xff, .Replayed = 0x80}},
		{"pcrs=3-3", #partial {.Pcrs = 0x08}},
		{"pcrs=0,10", #partial {.Pcrs = 1 << 10 | 1}},
	}
	for c in cases {
		required, ok := parse_attestation_requirements(c.text)
		testing.expectf(t, ok, "refused %q", c.text)
		testing.expectf(t, required == c.required, "%q read as %v", c.text, required)
	}
	rejected := []string {
		"", "pcrs=", "pcrs=24", "pcrs=0-24", "pcrs=7-0", "pcrs=-1", "pcrs=1-", "pcrs=a",
		"pcrs,1", "1", "pcrs=0,", "iommu", "pcrs=0,iommu", "PCRS", "pcrs=007",
		"pcrs=00", "pcrs=07", "pcrs=0-07", "replayed=01",
	}
	for text in rejected {
		_, ok := parse_attestation_requirements(text)
		testing.expectf(t, !ok, "accepted %q", text)
	}
}

@(test)
attestation_requirements_are_met_by_the_registers :: proc(t: ^testing.T) {
	required := Attestation_Required {
		.Pcrs     = 0xff,
		.Replayed = 0x83,
	}
	all := u32(1) << PCR_COUNT - 1
	testing.expect_value(t, unmet_attestation_requirements(all, 0x83, required), Attestation_Requirements{})
	testing.expect_value(t, unmet_attestation_requirements(0x7f, 0xff, required), Attestation_Requirements{.Pcrs})
	testing.expect_value(t, unmet_attestation_requirements(all, 0x03, required), Attestation_Requirements{.Replayed})
	// A quote over no registers, with nothing replayed.
	testing.expect_value(t, unmet_attestation_requirements(0, 0, required), Attestation_Requirements{.Pcrs, .Replayed})
	// Nothing required, nothing unmet, whatever the quote covers.
	testing.expect_value(t, unmet_attestation_requirements(0, 0, {}), Attestation_Requirements{})
}
