// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// lac-ek-fetch fetches the EK certificates of a TPM that holds none, from
// the TPM's maker, with the certificates of the chain above them, and keeps
// them where lacd reads them from at every attestation, to send apart from
// it (tpm.SUPPLIED_EK_DIRECTORY, /var/lib/lac/ek). Firmware TPMs, AMD's and
// Intel's, mostly hold no certificate; their makers hand it out online, at
// an address made from the EK's public key (evidence/ek_url.odin).
//
//   lac-ek-fetch [--dir <directory>] [--endorsement-auth <file>]
//
// Nothing it fetches is trusted, here or by the receiver: an EK certificate
// counts only if it is for the TPM's EK and chains to a root the receiver
// chose, and the certificates above it only as links of such a chain. So it
// does not matter that the addresses are plain http, as CA Issuers ones
// mostly are. It keeps an EK certificate only if it is for the key the TPM
// made, and a certificate above it only if it is named as the issuer of the
// one below; it stops at a root, which it does not keep (a receiver takes
// roots only from its own list).
//
// Fetching tells the maker which TPM asks, and from which address: what
// tpm2-tools' tpm2_getekcertificate tells it too. So it is not done unless
// the machine's owner runs this, or enables lac-ek-fetch.timer.
//
// It speaks to the TPM itself (as root, or in the group that owns
// /dev/tpmrm0) and fetches with curl. Where the endorsement hierarchy has a
// password, the EKs cannot be made without it: --endorsement-auth names a
// file with it, or systemd passes it as the credential "endorsement-auth",
// as it does to lacd. It writes each EK certificate as <template>.der in
// the directory and the certificates above it in its "chain" directory, by
// their SHA-256, replacing files of the same name; it removes nothing.
//
// It prints what it did, a line for each key and certificate. Exit status 0
// means every EK the TPM holds no certificate for now has one in the
// directory; 1 that some has not; 2 a wrong command line.

import "core:bytes"
import "core:crypto/x509"
import "core:fmt"
import "core:os"
import "core:strings"

import "../evidence"
import "../tpm"

// How many certificates above the EK certificate are followed, at most.
MAX_CHAIN :: 4

// Larger than any certificate, or Intel's answer holding one.
MAX_RESPONSE :: 65536

directory := tpm.SUPPLIED_EK_DIRECTORY

main :: proc() {
	auth_file := ""
	args := os.args[1:]
	for len(args) > 0 {
		switch {
		case len(args) >= 2 && args[0] == "--dir":
			directory = args[1]
		case len(args) >= 2 && args[0] == "--endorsement-auth":
			auth_file = args[1]
		case:
			fmt.eprintln("usage: lac-ek-fetch [--dir <directory>] [--endorsement-auth <file>]")
			os.exit(2)
		}
		args = args[2:]
	}

	t: tpm.Tpm
	t.endorsement_auth = read_endorsement_auth(auth_file)
	if !tpm.open_endorsement(&t) {
		fmt.eprintfln("lac-ek-fetch: cannot open %s (is this run as root, or in the group that owns it?)", tpm.TPM_DEVICE)
		os.exit(1)
	}
	keys := t.endorsement.keys[:]
	if len(keys) == 0 {
		if t.endorsement.auth_refused {
			fmt.eprintln("lac-ek-fetch: the TPM wants the endorsement hierarchy's password to make its EKs; give it with --endorsement-auth")
		} else {
			fmt.eprintln("lac-ek-fetch: the TPM made no endorsement key")
		}
		os.exit(1)
	}

	maker, maker_ok := tpm.manufacturer(&t)
	missing := 0
	for key in keys {
		if key.certificate != nil {
			fmt.printfln("%s: the TPM holds its certificate; nothing to fetch", key.template)
			continue
		}
		if !fetch_for(key, maker, maker_ok) {
			missing += 1
		}
	}
	tpm.close(&t)
	os.exit(1 if missing > 0 else 0)
}

// The endorsement hierarchy's password, from the file given or the systemd
// credential, as lacd reads it; nil if neither.
read_endorsement_auth :: proc(path: string) -> []u8 {
	path := path
	if path == "" {
		credentials := os.get_env("CREDENTIALS_DIRECTORY", context.temp_allocator)
		if credentials == "" {
			return nil
		}
		path = strings.concatenate({credentials, "/endorsement-auth"})
	}
	data, err := os.read_entire_file(path, context.allocator)
	if err != nil {
		if path != "" && os.exists(path) {
			fmt.eprintfln("lac-ek-fetch: cannot read %s", path)
			os.exit(1)
		}
		return nil
	}
	return transmute([]u8)strings.trim_suffix(strings.trim_suffix(string(data), "\n"), "\r")
}

// Fetches the certificate for `key` and the chain above it, and keeps them.
// True if the certificate is kept.
fetch_for :: proc(key: evidence.Ek, maker: u32, maker_ok: bool) -> bool {
	amd, intel, ok := evidence.ek_certificate_urls(key.public)
	url: string
	switch {
	case !ok:
		fmt.printfln("%s: the TPM's key cannot be read", key.template)
		return false
	case maker_ok && maker == evidence.TPM_MANUFACTURER_AMD:
		url = amd
	case maker_ok && maker == evidence.TPM_MANUFACTURER_INTEL:
		url = intel
	case:
		fmt.printfln(
			"%s: the TPM's maker (id:%08x) hands out no EK certificates online that lac knows of",
			key.template, maker,
		)
		return false
	}
	if url == "" {
		fmt.printfln("%s: its maker has no address for this kind of key", key.template)
		return false
	}

	certificate, problem := fetch_certificate(url)
	if problem != "" {
		fmt.printfln("%s: %s: %s", key.template, url, problem)
		return false
	}
	if !evidence.certificate_is_for_key(key.public, certificate) {
		fmt.printfln("%s: %s: the certificate is not for the TPM's key; not kept", key.template, url)
		return false
	}
	path := fmt.aprintf("%s/%s.der", directory, key.template)
	if problem = keep(path, certificate); problem != "" {
		fmt.printfln("%s: %s", key.template, problem)
		return false
	}
	fmt.printfln("%s: %s -> %s", key.template, url, path)
	fetch_chain(key.template, certificate)
	return true
}

// Follows the CA Issuers addresses up from `certificate`, keeping each
// issuer found, until a root or MAX_CHAIN.
fetch_chain :: proc(template: string, certificate: []u8) {
	below := certificate
	for _ in 0 ..< MAX_CHAIN {
		child, err := x509.parse(below, context.temp_allocator)
		if err != .None || bytes.equal(child.raw_subject, child.raw_issuer) {
			return
		}
		urls := evidence.ca_issuers(below)
		if len(urls) == 0 {
			fmt.printfln("%s: the certificate above names no address for its issuer", template)
			return
		}
		issuer: []u8
		for url in urls {
			fetched, problem := fetch_certificate(url)
			if problem != "" {
				fmt.printfln("%s: %s: %s", template, url, problem)
				continue
			}
			parent, parse_err := x509.parse(fetched, context.temp_allocator)
			if parse_err != .None || !bytes.equal(parent.raw_subject, child.raw_issuer) {
				fmt.printfln("%s: %s: not the certificate of the issuer named; not kept", template, url)
				continue
			}
			if bytes.equal(parent.raw_subject, parent.raw_issuer) {
				fmt.printfln("%s: %s: a root; not kept (a receiver takes roots only from its own list)", template, url)
				return
			}
			path := fmt.aprintf("%s/chain/%s.der", directory, evidence.to_hex(digest(fetched)))
			if problem = keep(path, fetched); problem != "" {
				fmt.printfln("%s: %s", template, problem)
				return
			}
			fmt.printfln("%s: %s -> %s", template, url, path)
			issuer = fetched
			break
		}
		if issuer == nil {
			return
		}
		below = issuer
	}
}

digest :: proc(data: []u8) -> []u8 {
	name := evidence.certificate_name(data)
	// "x509:<hex>"
	out := make([]u8, (len(name) - 5) / 2)
	evidence.from_hex(name[5:], out)
	return out
}

// Fetches `url` with curl, and reads a certificate from the answer.
fetch_certificate :: proc(url: string) -> (certificate: []u8, problem: string) {
	command := []string {
		"curl", "--silent", "--show-error", "--fail", "--location",
		"--proto", "=http,https", "--proto-redir", "=http,https",
		"--max-time", "30", "--max-filesize", fmt.tprint(MAX_RESPONSE),
		"--", url,
	}
	state, stdout, stderr, err := os.process_exec({command = command}, context.allocator)
	if err != nil {
		return nil, fmt.aprintf("cannot run curl (%v)", err)
	}
	if !state.exited || state.exit_code != 0 {
		message := strings.trim_space(string(stderr))
		return nil, message if message != "" else "curl failed"
	}
	if len(stdout) > MAX_RESPONSE {
		return nil, "the answer is too large"
	}
	certificate = evidence.certificate_from_response(stdout)
	if certificate == nil {
		return nil, "the answer is not a certificate"
	}
	return certificate, ""
}

// Writes `data` to `path`, by way of a file beside it that it then takes the
// place of, so that lacd never reads half of one.
keep :: proc(path: string, data: []u8) -> (problem: string) {
	dir, name := split_path(path)
	if err := os.make_directory_all(dir, os.Permissions_Read_All + os.Permissions_Execute_All + {.Write_User}); err != nil && !os.exists(dir) {
		return fmt.aprintf("cannot make %s", dir)
	}
	temporary := fmt.aprintf("%s/.%s.new", dir, name)
	if err := os.write_entire_file(temporary, data, {.Read_User, .Write_User, .Read_Group, .Read_Other}); err != nil {
		return fmt.aprintf("cannot write %s", temporary)
	}
	if err := os.rename(temporary, path); err != nil {
		os.remove(temporary)
		return fmt.aprintf("cannot write %s", path)
	}
	return ""
}

split_path :: proc(path: string) -> (dir, name: string) {
	slash := strings.last_index_byte(path, '/')
	if slash < 0 {
		return ".", path
	}
	return path[:slash], path[slash + 1:]
}
