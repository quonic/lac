// SPDX-License-Identifier: AGPL-3.0-or-later
package tpm

// EK certificates the machine keeps outside the TPM. Firmware TPMs (AMD's,
// Intel's) mostly hold none; their makers hand the certificate out online,
// by the key, and lac-ek-fetch fetches it, with the certificates of the
// chain above it, into SUPPLIED_EK_DIRECTORY. lacd reads them at every
// attestation and sends them apart from it, as it does the TPM's chain, for
// the receiver to fetch in pieces (evidence/certificates.odin). Nothing
// vouches for them, any more than for those the TPM holds: the receiver
// checks that one is for the TPM's EK and chains to a maker's root
// (evidence/ek.odin), and credential activation shows that the TPM has that
// EK.

import "core:os"
import "core:slice"
import "core:strings"

import "../evidence"

// EK certificates directly in it, further certificates of their chain in
// its "chain" directory: DER, one or more to a file.
SUPPLIED_EK_DIRECTORY :: "/var/lib/lac/ek"
SUPPLIED_CHAIN_DIRECTORY :: SUPPLIED_EK_DIRECTORY + "/chain"

// No more than this many certificates of each are sent: a TPM has an EK
// of each of a few kinds, and its chain is a few certificates long.
MAX_SUPPLIED :: 4
MAX_SUPPLIED_CHAIN :: 16

// The certificates kept in `directory` (SUPPLIED_EK_DIRECTORY unless a test
// says), in the order of their files' names: those that are not DER
// certificates, are larger than MAX_NV_SIZE or come after the limits are
// left out. None if the directory is not there.
read_supplied :: proc(
	directory := SUPPLIED_EK_DIRECTORY,
	allocator := context.allocator,
) -> (
	certificates: [][]u8,
	chain: [][]u8,
) {
	certificates = read_certificate_files(directory, MAX_SUPPLIED, allocator)
	chain_directory := strings.concatenate({directory, "/chain"}, context.temp_allocator)
	chain = read_certificate_files(chain_directory, MAX_SUPPLIED_CHAIN, allocator)
	return
}

@(private = "file")
read_certificate_files :: proc(directory: string, most: int, allocator := context.allocator) -> [][]u8 {
	list := make([dynamic][]u8, allocator)
	entries, err := os.read_all_directory_by_path(directory, context.temp_allocator)
	if err != nil {
		return list[:]
	}
	slice.sort_by(entries, proc(a, b: os.File_Info) -> bool {return a.name < b.name})
	for entry in entries {
		if entry.type != .Regular || entry.size <= 0 || entry.size > MAX_NV_SIZE || strings.has_prefix(entry.name, ".") {
			continue
		}
		data, read_err := os.read_entire_file(entry.fullpath, context.temp_allocator)
		if read_err != nil {
			continue
		}
		for certificate in evidence.split_certificates(data, context.temp_allocator) {
			if len(list) >= most {
				return list[:]
			}
			append(&list, slice.clone(certificate, allocator))
		}
	}
	return list[:]
}
