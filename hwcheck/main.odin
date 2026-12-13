// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// lac-hwcheck tries lac's TPM checks on this machine's own TPM and firmware.
// The tests in tools/vmtest only ever see a software TPM and the firmware
// QEMU boots with; this is for a real machine, where TPMs and firmware differ
// in what they do.
//
//   lac-hwcheck [--save <directory>] [--ek-roots <directory>]
//               [--ek-roots-add <directory>] [--ek-cert <file>]
//               [--ek-chain <file or directory>] [--ek-supplied <directory>]
//               [--endorsement-auth <file>]
//
// It loads no eBPF and needs no lacd, so it does nothing a machine you care
// about would mind: it reads the TPM's registers, event log and EK
// certificates, and has the TPM make keys it does not keep, sign quotes
// with them and decrypt challenges made for them, and times how long it
// takes to sign. It needs to be
// root, or in the group that may use /dev/tpmrm0 and read the event log
// ("tss" on most distributions).
//
// It prints one "ok" or "not ok" line per check, then lines starting with
// "#" that describe what it found, and finally LAC_HWCHECK_RESULT=pass or
// fail. Exit status 0 means every check passed.
//
// --ek-roots checks the EK certificate against the certificates in a
// directory instead of the makers' ones built in, and --ek-roots-add against
// them as well as the built-in ones, as lac-verify's options of the same
// names do: for an authority the built-in ones do not have yet.
//
// --ek-cert names a file with the EK certificate, DER or PEM, for a TPM that
// does not hold its own: firmware TPMs, whose makers hand the certificate out
// online instead. tpm2_getekcertificate from tpm2-tools fetches it.
// --ek-chain names a file or directory of further certificates of its chain,
// which count only as links, never as roots, as lac-verify's option does.
//
// The EK certificates the machine keeps outside the TPM, which lac-ek-fetch
// fetches and lacd sends apart from the attestation, with the TPM's chain,
// are read from /var/lib/lac/ek as lacd reads
// them, or from the directory --ek-supplied names (with its "chain"
// directory), and checked as a receiver checks them.
//
// --endorsement-auth names a file with the endorsement hierarchy's password,
// for a machine whose owner set one, as lacd is given it (one newline at the
// end is not part of it). Without it, such a machine's EKs cannot be made
// unless one is kept in the TPM, and this says so.
//
// --save writes what it fetched and what the checks made of it to a new
// directory, to bring back to wherever lac is being worked on. Those files
// identify the machine. Where the EK certificate does not chain to a root
// lac knows, it also writes "authorities": the certificates of its chain the
// machine had, without the EK certificate, and a README.txt saying what is
// missing and where the certificate says it is, for asking that the missing
// authority be added to ekroots/ (docs/building.md).

import "core:crypto"
import "core:crypto/ecdsa"
import "core:bytes"
import "core:crypto/hash"
import "core:crypto/x509"
import "core:encoding/pem"
import "core:fmt"
import "core:os"
import "core:slice"
import "core:strings"
import "core:time"

import "../ekroots"
import "../evidence"
import "../tpm"

PCR_SYSFS :: "/sys/class/tpm/tpm0/pcr-sha256/"

failed := false
saved: map[string]string
roots_directory := ""
added_roots_directory := ""
certificate_file := ""
chain_path := ""
supplied_directory := tpm.SUPPLIED_EK_DIRECTORY
endorsement_auth_file := ""

ok :: proc(description: string) {
	fmt.printfln("ok - %s", description)
}

not_ok :: proc(description: string) {
	fmt.printfln("not ok - %s", description)
	failed = true
}

check :: proc(passed: bool, description: string) -> bool {
	if passed {
		ok(description)
	} else {
		not_ok(description)
	}
	return passed
}

note :: proc(format: string, args: ..any) {
	fmt.printf("# ")
	fmt.printfln(format, ..args)
}

main :: proc() {
	save_to := ""
	args := os.args[1:]
	for len(args) > 0 {
		switch {
		case len(args) >= 2 && args[0] == "--save":
			save_to = args[1]
		case len(args) >= 2 && args[0] == "--ek-roots":
			roots_directory = args[1]
		case len(args) >= 2 && args[0] == "--ek-roots-add":
			added_roots_directory = args[1]
		case len(args) >= 2 && args[0] == "--ek-cert":
			certificate_file = args[1]
		case len(args) >= 2 && args[0] == "--ek-chain":
			chain_path = args[1]
		case len(args) >= 2 && args[0] == "--ek-supplied":
			supplied_directory = args[1]
		case len(args) >= 2 && args[0] == "--endorsement-auth":
			endorsement_auth_file = args[1]
		case:
			fmt.eprintln("usage: lac-hwcheck [--save <directory>] [--ek-roots <directory>]")
			fmt.eprintln("                   [--ek-roots-add <directory>] [--ek-cert <file>]")
			fmt.eprintln("                   [--ek-chain <file or directory>] [--ek-supplied <directory>]")
			fmt.eprintln("                   [--endorsement-auth <file>]")
			os.exit(2)
		}
		args = args[2:]
	}

	check_tpm()

	if save_to != "" {
		save(save_to)
	}
	fmt.println("LAC_HWCHECK_RESULT=fail" if failed else "LAC_HWCHECK_RESULT=pass")
	os.exit(1 if failed else 0)
}

check_tpm :: proc() {
	t: tpm.Tpm
	if endorsement_auth_file != "" {
		data, err := os.read_entire_file(endorsement_auth_file, context.allocator)
		if !check(err == nil, fmt.aprintf("the endorsement hierarchy's password can be read from %s", endorsement_auth_file)) {
			return
		}
		t.endorsement_auth = transmute([]u8)strings.trim_suffix(strings.trim_suffix(string(data), "\n"), "\r")
	}
	if !check(tpm.open(&t), "the TPM can be opened, and makes a signing key (" + tpm.TPM_DEVICE + ")") {
		note("is there a TPM 2.0, and is this run as root or in the group that owns %s?", tpm.TPM_DEVICE)
		return
	}
	defer tpm.close(&t)
	note("the TPM's signing key (ak): %s", evidence.to_hex(t.ak[:]))
	switch t.ak_hierarchy {
	case tpm.TPM_RH_ENDORSEMENT:
		note("the signing key is made under the endorsement hierarchy")
	case tpm.TPM_RH_OWNER:
		note("the signing key is made under the owner hierarchy: the endorsement hierarchy has a password")
	case tpm.TPM_RH_NULL:
		note("the signing key is made under the null hierarchy, and changes at every reboot: the endorsement and owner hierarchies have passwords")
	}
	if t.endorsement.auth_refused {
		note("endorsement auth required: the endorsement hierarchy has a password, so some EKs could not be made; give it with --endorsement-auth")
	}

	// A nonce, as a receiver would send, and a stand-in for lacd's key.
	nonce_bytes: [16]u8
	key: [evidence.KEY_SIZE]u8
	crypto.rand_bytes(nonce_bytes[:])
	crypto.rand_bytes(key[:])
	nonce := strings.clone(evidence.to_hex(nonce_bytes[:]))
	key_hex := strings.clone(evidence.to_hex(key[:]))

	// And a stand-in for where a session's log stands.
	checkpoint := evidence.Checkpoint {
		session = 2,
		last    = 1,
	}
	crypto.rand_bytes(checkpoint.chain[:])

	quote, signature, values, quoted := tpm.attest(&t, evidence.qualifying_data(key[:], checkpoint, nonce))
	if !check(quoted, "the TPM quotes its registers") {
		return
	}
	// The logs of what was measured after boot, read after the quote as
	// lacd reads them.
	systemd_log = tpm.make_growing_log(tpm.SYSTEMD_LOG_PATH, evidence.MAX_LOG_SIZE[.Systemd], lock = true)
	ima_log = tpm.make_growing_log(tpm.IMA_LOG_PATH, evidence.MAX_LOG_SIZE[.Ima])
	tpm.update_growing_log(&systemd_log)
	tpm.update_growing_log(&ima_log)
	firmware_log = tpm.read_event_log()
	sizes := [evidence.Measurement_Log]int {
		.Firmware = len(firmware_log),
		.Systemd  = len(systemd_log.data),
		.Ima      = len(ima_log.data),
	}
	logs: [evidence.Measurement_Log]evidence.Log_State
	for size, which in sizes {
		logs[which] = {size = size} if size > 0 else {problem = "none"}
	}
	if systemd_log.too_large {
		logs[.Systemd] = {problem = "too large"}
	}
	if ima_log.too_large {
		logs[.Ima] = {problem = "too large"}
	}
	b := strings.builder_make()
	evidence.write_attestation(
		&b, nonce, key[:], checkpoint, t.ak[:], quote, signature[:], values,
		t.endorsement.keys[:], tpm.read_kernel_cmdline(), logs,
	)
	attestation := strings.to_string(b)
	saved["attestation.json"] = attestation
	note("attestation: %d bytes", len(attestation))
	check(len(attestation) <= evidence.MAX_REPLY, "the attestation fits in one reply")
	supplied, supplied_chain := tpm.read_supplied(supplied_directory)
	send_certificates(t.endorsement.chain[:], supplied, supplied_chain)

	result := evidence.verify_attestation(attestation, {nonce = nonce, key = key_hex})
	if !check(result.valid, "the quote verifies") {
		note("problem: %s", result.problem)
		return
	}
	note("registers quoted: %d", len(result.pcrs))
	check_against_kernel(result)
	check_event_log(result)
	check_endorsement(&t, result)
	check_activation(&t, result)
	check_signing_time(&t)
}

// How long the TPM takes to sign, which is what signing each report in the
// TPM, instead of with the key in lacd's memory, would cost lacd's only
// thread per report. Through /dev/tpmrm0 this includes the kernel saving and
// loading the key around each command.
check_signing_time :: proc(t: ^tpm.Tpm) {
	handle, point, made := tpm.create_signing_key(t)
	if !check(made, "the TPM makes a key that signs what it is given") {
		return
	}
	defer tpm.flush(t, handle)
	public_key: ecdsa.Public_Key
	if !check(ecdsa.public_key_set_bytes(&public_key, .SECP256R1, point[:]), "its public key is a P-256 point") {
		return
	}

	SIGNINGS :: 10
	message := transmute([]u8)string("a report statement\n")
	digest: evidence.Digest
	hash.hash_bytes_to_buffer(.SHA256, message, digest[:])
	times: [SIGNINGS]f64
	verified := true
	for &took in times {
		start := time.tick_now()
		signature, signed := tpm.sign(t, handle, digest)
		took = time.duration_milliseconds(time.tick_since(start))
		if !check(signed, "the TPM signs with it") {
			return
		}
		verified &&= ecdsa.verify_raw(&public_key, .SHA256, message, signature[:])
	}
	check(verified, "the TPM's signatures with it verify")
	slice.sort(times[:])
	note(
		"TPM2_Sign (ECDSA P-256), %d times: fastest %.1f ms, median %.1f ms, slowest %.1f ms",
		SIGNINGS, times[0], times[SIGNINGS / 2], times[SIGNINGS - 1],
	)
}

// Has the TPM answer a challenge made for each of its EKs, as a receiver
// makes them (lac-verify challenge), and one made for another key.
check_activation :: proc(t: ^tpm.Tpm, result: evidence.Attestation) {
	name := evidence.ak_name(t.ak[:])
	for key in result.ek {
		secret: [evidence.CREDENTIAL_SECRET_SIZE]u8
		crypto.rand_bytes(secret[:])
		challenge, problem := evidence.make_credential(key.public, name, secret[:])
		if problem != "" {
			not_ok(fmt.aprintf("a challenge can be made for the %s EK", key.template))
			note("problem: %s", problem)
			continue
		}
		parsed, _ := evidence.parse_challenge(challenge)
		given, refused := tpm.activate_credential(t, parsed)
		check(
			refused == .None && string(given) == string(secret[:]),
			fmt.aprintf("the TPM answers a challenge made for its %s EK and its signing key", key.template),
		)
		if refused == .Auth_Required {
			note("problem: endorsement auth required; give the endorsement hierarchy's password with --endorsement-auth")
		} else if refused != .None {
			note("problem: %v", refused)
		}
	}
	if len(result.ek) == 0 {
		return
	}
	// The same, for a key the TPM does not have.
	other := slice.clone(name)
	other[len(other) - 1] ~= 1
	secret: [evidence.CREDENTIAL_SECRET_SIZE]u8
	challenge, _ := evidence.make_credential(result.ek[0].public, other, secret[:])
	parsed, _ := evidence.parse_challenge(challenge)
	_, refused := tpm.activate_credential(t, parsed)
	check(refused == .Refused, "the TPM refuses a challenge made for a key it does not have")
}

// The certificates sent apart from the attestation, as lac-verify put them
// back together.
sent: [evidence.Certificate_List][][]u8

// Sends the TPM's chain and the certificates the machine keeps in pieces,
// as lacd sends them, and puts them back together, as lac-verify does.
send_certificates :: proc(chain, supplied, supplied_chain: [][]u8) {
	all := [evidence.Certificate_List][][]u8 {
		.Chain          = chain,
		.Supplied       = supplied,
		.Supplied_Chain = supplied_chain,
	}
	b := strings.builder_make()
	for certificates, which in all {
		list := evidence.join_certificates(certificates)
		for offset := 0; offset == 0 || offset < len(list.data); offset += evidence.CERTIFICATES_PIECE {
			evidence.write_certificates_piece(&b, which, list, offset)
		}
	}
	pieces := strings.to_string(b)
	saved["certificates.jsonl"] = pieces
	assembled, _, problem := evidence.assemble_certificates(pieces)
	same := problem == ""
	for which in evidence.Certificate_List {
		same &&= len(assembled[which]) == len(all[which])
		for certificate, i in assembled[which] {
			same &&= i < len(all[which]) && slice.equal(certificate, all[which][i])
		}
	}
	check(same, "the certificates sent apart from the attestation survive being sent in pieces")
	sent = assembled if same else all
}

check_endorsement :: proc(t: ^tpm.Tpm, result: evidence.Attestation) {
	e := &t.endorsement
	indices := make([dynamic]string)
	for index in e.nv_present {
		append(&indices, fmt.aprintf("%08x", index))
	}
	note("NV indices where EK certificates and templates are kept: %v", indices[:])
	note("certificates of the EK's chain held by the TPM: %d", len(e.chain))
	if !check(len(result.ek) > 0, "the TPM makes an endorsement key from a standard template") {
		if e.auth_refused {
			note("problem: endorsement auth required; give the endorsement hierarchy's password with --endorsement-auth")
		}
		return
	}
	with_certificate := 0
	for key in result.ek {
		note("EK %s (NV %08x): certificate %s", key.template, key.nv_index, "held" if key.certificate != nil else "not held")
		if key.certificate != nil {
			with_certificate += 1
			saved[fmt.aprintf("ek-%s.der", key.template)] = string(key.certificate)
		}
	}
	for certificate, i in e.chain {
		saved[fmt.aprintf("ek-chain-%d.der", i)] = string(certificate)
	}
	if len(sent[.Supplied]) > 0 || len(sent[.Supplied_Chain]) > 0 {
		note(
			"EK certificates kept outside the TPM, in %s: %d, and %d of their chain",
			supplied_directory, len(sent[.Supplied]), len(sent[.Supplied_Chain]),
		)
	}
	for certificate, i in sent[.Supplied] {
		saved[fmt.aprintf("ek-supplied-%d.der", i)] = string(certificate)
	}
	for certificate, i in sent[.Supplied_Chain] {
		saved[fmt.aprintf("ek-chain-supplied-%d.der", i)] = string(certificate)
	}
	extra := evidence.Ek_Extra {
		supplied       = sent[.Supplied],
		supplied_chain = sent[.Supplied_Chain],
	}
	if chain_path != "" {
		problem: string
		if extra.receiver_chain, problem = ekroots.read_chain(chain_path); !check(problem == "", fmt.aprintf("the certificates given can be read from %s", chain_path)) {
			return
		}
		note("further certificates of the EK's chain given: %d", len(extra.receiver_chain))
	}
	if certificate_file != "" {
		data, err := os.read_entire_file(certificate_file, context.allocator)
		if !check(err == nil, fmt.aprintf("the EK certificate given can be read from %s", certificate_file)) {
			return
		}
		extra.receiver = data
		if block, _, pem_err := pem.decode(data); pem_err == nil && block != nil {
			extra.receiver = block.data[:]
		}
		note("EK certificate given: %s", certificate_file)
	} else if !check(with_certificate > 0 || len(extra.supplied) > 0, "the TPM, or the machine, holds a certificate for its EK") {
		note("some makers, of firmware TPMs most of all, hand it out online instead")
		note("lac-ek-fetch fetches it to %s, where lacd sends it along from; or give it with --ek-cert", tpm.SUPPLIED_EK_DIRECTORY)
		return
	}

	store := ekroots.bundled()
	if roots_directory != "" {
		problem: string
		if store, problem = ekroots.from_directory(roots_directory); problem != "" {
			not_ok(problem)
			return
		}
	}
	if added_roots_directory != "" {
		if problem := ekroots.add_directory(&store, added_roots_directory); problem != "" {
			not_ok(problem)
			return
		}
		note("EK authorities added from: %s", added_roots_directory)
	}
	ek := evidence.check_ek(result.ek, sent[.Chain], extra, &store)
	if roots_directory == "" {
		ek.roots_as_of = ekroots.as_of()
		note("EK roots built in as of %s", ek.roots_as_of)
	}
	b := strings.builder_make()
	strings.write_byte(&b, '{')
	evidence.write_ek_check(&b, ek)
	strings.write_byte(&b, '}')
	saved["ek.json"] = strings.to_string(b)

	if ek.certificate_from != "" {
		note("EK certificate checked: %s (from: %s)", ek.certificate, ek.certificate_from)
	}
	check(ek.problem != "certificate not readable", "the EK certificate can be read")
	check(ek.problem != "key does not match", "the EK certificate is for the key the TPM makes")
	if !check(ek.verified, "the EK certificate chains to a TPM maker's root lac knows") {
		note("problem: %s", ek.problem)
		note("issued by: %s", ek.issuer)
		if ek.problem != "key does not match" && ek.problem != "certificate not readable" {
			leaf := checked_certificate(ek, result, extra)
			for url in evidence.ca_issuers(leaf) {
				note("its issuer's certificate is at: %s", url)
			}
			authorities := make([dynamic]Authority)
			for certificate in e.chain {
				append(&authorities, Authority{certificate, "the TPM"})
			}
			for certificate in sent[.Supplied_Chain] {
				append(&authorities, Authority{certificate, "kept by the machine (lac-ek-fetch)"})
			}
			for certificate in extra.receiver_chain {
				append(&authorities, Authority{certificate, "given with --ek-chain"})
			}
			hand_off(ek, leaf, authorities[:])
			note("with --save, \"authorities\" holds what to send to have the missing authority added; see docs/building.md")
		}
	} else {
		note("root: %s", ek.root)
		if ek.issuer_matched_by == "key_id" {
			note("its issuer is a certificate the TPM holds, found by key identifier: none has the name it gives")
		}
		if ek.weak != "" {
			note("the chain holds only with a %s signature", ek.weak)
		}
	}
	note("TPM maker %s, model %s, version %s", ek.manufacturer, ek.model, ek.version)
}

// The EK certificate the check was of, found among those it could have
// been by its name (`ek.certificate`); nil if none.
checked_certificate :: proc(ek: evidence.Ek_Check, result: evidence.Attestation, extra: evidence.Ek_Extra) -> []u8 {
	candidates := make([dynamic][]u8, context.temp_allocator)
	for key in result.ek {
		if key.certificate != nil {
			append(&candidates, key.certificate)
		}
	}
	append(&candidates, ..sent[.Supplied])
	if extra.receiver != nil {
		append(&candidates, extra.receiver)
	}
	for certificate in candidates {
		if evidence.certificate_name(certificate, context.temp_allocator) == ek.certificate {
			return certificate
		}
	}
	return nil
}

// A certificate of an EK's chain, and where it came from.
Authority :: struct {
	der:  []u8,
	from: string,
}

// Saves, as "authorities", what a maintainer needs to add a missing
// authority to ekroots/: the certificates of the chain the machine had and a
// README.txt about them. The EK certificate stays out: it is this TPM's own.
hand_off :: proc(ek: evidence.Ek_Check, leaf: []u8, authorities: []Authority) {
	b := strings.builder_make()
	strings.write_string(&b, "lac could not chain this TPM's EK certificate to a TPM maker's root it knows.\n\n")
	fmt.sbprintfln(&b, "TPM maker:          %s, model %s, version %s", ek.manufacturer, ek.model, ek.version)
	fmt.sbprintfln(&b, "Problem:            %s", ek.problem)
	fmt.sbprintfln(&b, "Issuer:             %s", ek.issuer)
	if certificate, err := x509.parse(leaf, context.temp_allocator); err == .None && len(certificate.authority_key_id) > 0 {
		fmt.sbprintfln(&b, "Issuer's key ID:    %s", evidence.to_hex(certificate.authority_key_id))
	}
	for url in evidence.ca_issuers(leaf) {
		fmt.sbprintfln(&b, "Issuer's certificate is at: %s", url)
	}
	if ek.roots_as_of != "" {
		fmt.sbprintfln(&b, "lac's roots as of:  %s", ek.roots_as_of)
	}

	seen := make(map[string]bool)
	listed := 0
	for authority in authorities {
		name := evidence.certificate_name(authority.der)
		if seen[name] {
			continue
		}
		seen[name] = true
		certificate, err := x509.parse(authority.der, context.temp_allocator)
		if err != .None {
			continue
		}
		if listed == 0 {
			strings.write_string(&b, "\nCertificates of the chain this machine had, in this directory by SHA-256:\n")
		}
		listed += 1
		file := fmt.aprintf("%s.der", name[len("x509:"):])
		saved[fmt.aprintf("authorities/%s", file)] = string(authority.der)
		fmt.sbprintfln(&b, "\n  %s", file)
		fmt.sbprintfln(&b, "    subject: %s", dn(certificate.raw_subject))
		fmt.sbprintfln(&b, "    issuer:  %s", dn(certificate.raw_issuer))
		if bytes.equal(certificate.raw_subject, certificate.raw_issuer) {
			strings.write_string(&b, "    (a root: it issued itself)\n")
		}
		fmt.sbprintfln(&b, "    from:    %s", authority.from)
		for url in evidence.ca_issuers(authority.der) {
			fmt.sbprintfln(&b, "    its issuer's certificate is at: %s", url)
		}
	}
	if listed == 0 {
		strings.write_string(&b, "\nThe machine had no certificates of the chain above the EK certificate.\n")
	}
	strings.write_string(&b, `
The EK certificate itself is not here: it identifies this TPM. The
certificates above it are the maker's authorities, most of which the maker
shares among many TPMs; some makers give each TPM an authority of its own
(AMD Pluton TPMs do), which identifies it as well, so look before sharing.

To have the missing authority added to lac, open an issue with this file and
the certificates. Nothing here is trusted as it is: whoever adds it fetches
it from the maker and compares, as docs/building.md says.
`)
	saved["authorities/README.txt"] = strings.to_string(b)
}

dn :: proc(raw: []u8) -> string {
	attributes, err := x509.parse_dn(raw, context.temp_allocator)
	if err != .None {
		return "?"
	}
	return x509.dn_string(attributes)
}

// The kernel reads the same registers; register 10 is left out, as the
// kernel's measurement of files may have changed it since.
check_against_kernel :: proc(result: evidence.Attestation) {
	compared, differ := 0, 0
	next := 0
	for index in 0 ..< u32(evidence.PCR_COUNT) {
		if result.pcr_mask >> index & 1 == 0 {
			continue
		}
		value := result.pcrs[next]
		next += 1
		text, err := os.read_entire_file(fmt.tprintf("%s%d", PCR_SYSFS, index), context.temp_allocator)
		if err != nil || index == 10 {
			continue
		}
		compared += 1
		if strings.to_lower(strings.trim_space(string(text)), context.temp_allocator) != value {
			differ += 1
			note("register %d: quoted %s, the kernel shows %s", index, value, strings.trim_space(string(text)))
		}
	}
	if compared == 0 {
		note("the kernel does not show the registers (%s); not compared", PCR_SYSFS)
		return
	}
	check(differ == 0, "the quoted registers are the ones the kernel shows")
}

// The event logs, as read right after the quote.
firmware_log: []u8
systemd_log, ima_log: tpm.Growing_Log

check_event_log :: proc(result: evidence.Attestation) {
	log := firmware_log
	if !check(log != nil, "the TPM event log can be read (" + tpm.EVENT_LOG_PATH + ")") {
		return
	}
	note("event log: %d bytes", len(log))
	note("systemd's log: %d bytes (%s)", len(systemd_log.data), tpm.SYSTEMD_LOG_PATH)
	note("IMA's log: %d bytes (%s)", len(ima_log.data), tpm.IMA_LOG_PATH)

	// As lacd sends them and lac-verify puts them back together.
	b := strings.builder_make()
	all := [evidence.Measurement_Log][]u8 {
		.Firmware = log,
		.Systemd  = systemd_log.data[:],
		.Ima      = ima_log.data[:],
	}
	for data, which in all {
		digest: evidence.Digest
		hash.hash_bytes_to_buffer(.SHA256, data, digest[:])
		for offset := 0; offset < len(data); offset += evidence.EVENT_LOG_PIECE {
			evidence.write_event_log_piece(&b, which, data, digest, offset)
		}
	}
	pieces := strings.to_string(b)
	saved["eventlog.jsonl"] = pieces
	assembled, problems, problem := evidence.assemble_event_logs(pieces)
	same := problem == ""
	for which in evidence.Measurement_Log {
		same &&= problems[which] == "" && slice.equal(assembled[which], all[which])
	}
	check(same, "the event logs survive being sent in pieces")

	events, parse_problem := evidence.parse_event_log(log)
	if !check(parse_problem == "", "the event log can be read as a TCG crypto-agile log") {
		note("problem: %s", parse_problem)
		return
	}
	runtime_log :: proc(data: []u8) -> Maybe(evidence.Runtime_Log) {
		return evidence.Runtime_Log{data = data} if len(data) > 0 else nil
	}
	boot := evidence.read_boot(
		log,
		result.pcr_mask,
		result.pcr_values,
		cmdline = result.cmdline,
		systemd = runtime_log(systemd_log.data[:]),
		ima = runtime_log(ima_log.data[:]),
	)
	check(boot.problem == "", "the event log can be replayed")
	check(boot.unexplained & 0xff == 0, "the firmware's registers (0 to 7) replay to the quoted values")
	check(boot.mismatched == 0, "every event read from the log agrees with its digest")
	if os.exists("/sys/firmware/efi") {
		check(boot.secure_boot != nil, "the log says, in a register that replays, whether Secure Boot is on")
	} else {
		note("not booted through UEFI, so there is no Secure Boot state to look for")
	}

	b = strings.builder_make()
	strings.write_byte(&b, '{')
	evidence.write_boot(&b, boot)
	strings.write_byte(&b, '}')
	saved["boot.json"] = strings.to_string(b)
	note("registers replayed: %v", registers(boot.replayed))
	note("registers not explained by the log: %v", registers(boot.unexplained))
	if secure_boot, known := boot.secure_boot.?; known {
		note("secure boot: %v", secure_boot)
	}
	for authority in boot.authorities {
		note("authority: %s %s", authority.variable, authority.key)
	}
	for application in boot.boot_applications {
		note("boot application: %s %s", application.digest, application.claimed_path)
	}
	for cmdline in boot.kernel_cmdlines {
		note("kernel command line, register %d, from %s: %s", cmdline.register, cmdline.source, cmdline.text)
	}
	if _, known := boot.kernel_cmdline.?; !known {
		note("kernel command line: none that the log shows (the kernel's: %s)", result.cmdline)
	}
	if systemd, given := boot.systemd.?; given {
		note("systemd's log: %d records, %d covered by the quote, problem: %q", systemd.records, systemd.used, systemd.problem)
		for measurement in systemd.measurements {
			note("systemd measured, register %d, %s: %s", measurement.register, measurement.type, measurement.text)
		}
	}
	if ima, given := boot.ima.?; given {
		note(
			"IMA's log: %d entries, %d covered by the quote, %d violations, problem: %q",
			ima.entries, ima.used, ima.violations, ima.problem,
		)
	}

	// Which kinds of event there are, for working out what else is worth
	// reading on machines like this one.
	counts: map[[2]u32]int
	for event in events {
		counts[{event.pcr, event.type}] += 1
	}
	kinds := make([dynamic][2]u32)
	for kind in counts {
		append(&kinds, kind)
	}
	slice.sort_by(kinds[:], proc(a, b: [2]u32) -> bool {
		return a[0] < b[0] || (a[0] == b[0] && a[1] < b[1])
	})
	for kind in kinds {
		note("events: register %d, type 0x%08x: %d", kind[0], kind[1], counts[kind])
	}
}

registers :: proc(mask: u32) -> []int {
	list := make([dynamic]int)
	for index in 0 ..< 32 {
		if mask >> uint(index) & 1 != 0 {
			append(&list, index)
		}
	}
	return list[:]
}

save :: proc(directory: string) {
	if err := os.make_directory(directory, {.Read_User, .Write_User, .Execute_User}); err != nil {
		fmt.eprintfln("lac-hwcheck: cannot make %s (it must not exist yet): %v", directory, err)
		failed = true
		return
	}
	names := make([dynamic]string)
	for name in saved {
		append(&names, name)
	}
	slice.sort(names[:])
	for name in names {
		path := strings.concatenate({directory, "/", name})
		if slash := strings.last_index_byte(path, '/'); slash > len(directory) {
			os.make_directory_all(path[:slash], {.Read_User, .Write_User, .Execute_User})
		}
		if err := os.write_entire_file(path, saved[name], {.Read_User, .Write_User}); err != nil {
			fmt.eprintfln("lac-hwcheck: cannot write %s: %v", path, err)
			failed = true
		}
	}
	fmt.eprintfln("lac-hwcheck: saved %d files in %s.", len(names), directory)
	fmt.eprintln("lac-hwcheck: they identify this machine (its TPM's key, its firmware and what it booted,")
	fmt.eprintln("lac-hwcheck: and where IMA measures files, which files were used);")
	fmt.eprintln("lac-hwcheck: share them only with people you would tell that to.")
}
