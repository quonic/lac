// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// Whether the machine's IOMMU stands between its devices and its memory. A
// device that can write to memory directly (DMA) can read a game's memory
// without the kernel or lac seeing it: a PCIe card made to cheat is one. An
// IOMMU that translates a device's addresses keeps it to the memory its
// driver gave it.
//
// The kernel puts devices in groups the IOMMU can tell apart, and each group
// has a domain type:
//
//   DMA, DMA-FQ   addresses are translated: the device reaches only what it
//                 was given (FQ: unmapping is batched, a little later)
//   identity      passthrough: the device reaches all of memory
//   blocked       the device reaches nothing
//   unknown       managed by someone else, such as a virtual machine
//
// Root can switch a group whose devices have no driver to identity while the
// machine runs, so this is part of the kernel state lacd keeps checking, as
// well as of the platform record. A device added later shows up there too.
//
// Everything here is readable by an ordinary user. lacd states it; whether
// it is enough is the receiver's decision (see `lac-verify --require iommu`).

import "core:os"
import "core:slice"
import "core:strings"

IOMMU_UNITS :: "/sys/class/iommu"
IOMMU_GROUPS :: "/sys/kernel/iommu_groups"
THUNDERBOLT_DEVICES :: "/sys/bus/thunderbolt/devices"

// Writes the IOMMU state as a JSON object, or null if it cannot be read:
//
//   "units"           the IOMMUs the kernel uses: dmar* (Intel VT-d),
//                     ivhd* (AMD-Vi) or others; empty if none
//   "groups"          how many groups have each domain type
//   "passthrough"     the devices in identity groups, each as
//                     {"device":...,"id":"vendor:device","class":...},
//                     id and class null for a device that is not PCI
//   "dma_protection"  whether the kernel protects hot-plug ports from DMA
//                     before their devices are approved; null if the machine
//                     has no such ports (no Thunderbolt or USB4)
write_iommu :: proc(b: ^strings.Builder) {
	units, units_ok := sorted_names(IOMMU_UNITS)
	groups, groups_ok := sorted_names(IOMMU_GROUPS)
	if !units_ok || !groups_ok {
		strings.write_string(b, "null")
		return
	}

	strings.write_string(b, `{"units":[`)
	for unit, i in units {
		if i > 0 {
			strings.write_byte(b, ',')
		}
		write_json_string(b, transmute([]u8)unit)
	}

	counts := make(map[string]int, allocator = context.temp_allocator)
	passthrough := make([dynamic]string, context.temp_allocator)
	for group in groups {
		directory := strings.concatenate({IOMMU_GROUPS, "/", group}, context.temp_allocator)
		type := read_trimmed(strings.concatenate({directory, "/type"}, context.temp_allocator))
		if type == "" {
			type = "unreadable"
		}
		counts[type] += 1
		if type == "identity" {
			devices, _ := sorted_names(strings.concatenate({directory, "/devices"}, context.temp_allocator))
			append(&passthrough, ..devices)
		}
	}

	strings.write_string(b, `],"groups":{`)
	types, _ := slice.map_keys(counts, context.temp_allocator)
	slice.sort(types)
	for type, i in types {
		if i > 0 {
			strings.write_byte(b, ',')
		}
		write_json_string(b, transmute([]u8)type)
		strings.write_byte(b, ':')
		strings.write_int(b, counts[type])
	}

	strings.write_string(b, `},"passthrough":[`)
	slice.sort(passthrough[:])
	for device, i in passthrough {
		if i > 0 {
			strings.write_byte(b, ',')
		}
		write_pci_device(b, device)
	}

	strings.write_string(b, `],"dma_protection":`)
	write_dma_protection(b)
	strings.write_byte(b, '}')
}

// {"device":"0000:00:09.0","id":"1234:11e8","class":"0x00ff00"}
write_pci_device :: proc(b: ^strings.Builder, device: string) {
	directory := strings.concatenate({"/sys/bus/pci/devices/", device}, context.temp_allocator)
	vendor := strings.trim_prefix(read_trimmed(strings.concatenate({directory, "/vendor"}, context.temp_allocator)), "0x")
	product := strings.trim_prefix(read_trimmed(strings.concatenate({directory, "/device"}, context.temp_allocator)), "0x")
	class := read_trimmed(strings.concatenate({directory, "/class"}, context.temp_allocator))

	strings.write_string(b, `{"device":`)
	write_json_string(b, transmute([]u8)device)
	strings.write_string(b, `,"id":`)
	if vendor == "" || product == "" {
		strings.write_string(b, "null")
	} else {
		write_json_string(b, transmute([]u8)strings.concatenate({vendor, ":", product}, context.temp_allocator))
	}
	strings.write_string(b, `,"class":`)
	write_json_string_or_null(b, class)
	strings.write_byte(b, '}')
}

// True only if every Thunderbolt or USB4 domain says the IOMMU protects it.
write_dma_protection :: proc(b: ^strings.Builder) {
	entries, _ := sorted_names(THUNDERBOLT_DEVICES)
	domains, protected := 0, 0
	for entry in entries {
		if !strings.has_prefix(entry, "domain") {
			continue
		}
		domains += 1
		path := strings.concatenate({THUNDERBOLT_DEVICES, "/", entry, "/iommu_dma_protection"}, context.temp_allocator)
		if read_trimmed(path) == "1" {
			protected += 1
		}
	}
	if domains == 0 {
		strings.write_string(b, "null")
	} else {
		write_json_bool(b, protected == domains)
	}
}

// The names in a directory, sorted, so that the same state is always written
// the same way. A directory that does not exist is empty: the kernel leaves
// out the IOMMU directories on a machine without one.
sorted_names :: proc(path: string) -> (names: []string, ok: bool) {
	entries, err := os.read_all_directory_by_path(path, context.temp_allocator)
	if err == os.General_Error.Not_Exist {
		return nil, true
	}
	if err != nil {
		return nil, false
	}
	names = make([]string, len(entries), context.temp_allocator)
	for entry, i in entries {
		names[i] = entry.name
	}
	slice.sort(names)
	return names, true
}

// A small sysfs file without its line end; "" if it cannot be read.
read_trimmed :: proc(path: string) -> string {
	data, err := os.read_entire_file(path, context.temp_allocator)
	if err != nil {
		return ""
	}
	return strings.trim_space(string(data))
}
