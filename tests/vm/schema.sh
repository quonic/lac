# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Sourced by guest.sh and service.sh, which define $build, $work, check, ok
# and not_ok. Keeps what lac-verify prints, and at the end checks it, the
# records lacd printed and lac-verify's state files against the schemas in
# docs/schema, in strict mode: a record, verdict or field a schema does not
# describe fails, as does one that is not as it says. See tools/schema.
#
# schema_init <lac-verify>: makes $lac_verify, which runs that lac-verify and
#   keeps a copy of what it prints. The tests call it in place of lac-verify.
# schema_check <file of records>...: the checks, as "ok"/"not ok" lines.

schema_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../docs/schema" && pwd)

schema_init() {
	local program=$1
	verdicts_dir=$work/verdicts
	mkdir -p "$verdicts_dir"
	lac_verify=$work/lac-verify
	cat >"$lac_verify" <<-EOF
		#!/bin/bash
		# lac-verify, keeping what it prints for tests/vm/schema.sh.
		case "\${1:-}" in
		nonce | report | attest | challenge | activation | ek-url) ;;
		*) exec "$program" "\$@" ;;
		esac
		out=\$(mktemp "$verdicts_dir/\$1.XXXXXX")
		"$program" "\$@" >"\$out"
		status=\$?
		cat "\$out"
		exit \$status
	EOF
	chmod +x "$lac_verify"
}

# meets <schema> <file>...: whether every line of the files meets the schema,
# showing the first that do not.
meets() {
	local schema=$1 status
	shift
	"$build/schema-check" --strict "$schema_dir/$schema" "$@" >"$work/schema.out"
	status=$?
	if [ $status -ne 0 ]; then
		head -n 20 "$work/schema.out"
		tail -n 1 "$work/schema.out"
	fi
	return $status
}

schema_check() {
	local file kind files count lines

	if [ ! -x "$build/schema-check" ]; then
		not_ok "the schema check is built ($build/schema-check)"
		return
	fi
	echo '{"version":1,"type":"pulse","count":1}' >"$work/unknown.jsonl"
	check "the schema check refuses a record the schema does not describe" \
		eval '! "$build/schema-check" --strict "$schema_dir/record.schema.json" "$work/unknown.jsonl" >/dev/null'

	lines=$(cat "$@" | grep -c .)
	check "the $lines records lacd printed meet record.schema.json" meets record.schema.json "$@"

	# A valid report's verdict is followed by its records.
	: >"$work/report.verdicts"
	: >"$work/report.records"
	for file in "$verdicts_dir"/report.*; do
		[ -e "$file" ] || continue
		head -n 1 "$file" >>"$work/report.verdicts"
		tail -n +2 "$file" >>"$work/report.records"
	done
	count=$(grep -c . "$work/report.verdicts")
	check "lac-verify was asked for verdicts on reports ($count)" [ "$count" -gt 0 ]
	check "the $count verdicts of lac-verify report meet verdict-report.schema.json" \
		meets verdict-report.schema.json "$work/report.verdicts"
	lines=$(grep -c . "$work/report.records")
	check "the $lines records of the reports it found valid meet record.schema.json" \
		meets record.schema.json "$work/report.records"

	for kind in attest challenge activation nonce ek-url; do
		files=("$verdicts_dir/$kind".*)
		[ -e "${files[0]}" ] || continue
		count=$(cat "${files[@]}" | grep -c .)
		check "the $count verdicts of lac-verify $kind meet verdict-$kind.schema.json" \
			meets "verdict-$kind.schema.json" "${files[@]}"
	done

	files=()
	while IFS= read -r file; do
		files+=("$file")
	done < <(find "$work" -maxdepth 1 -type f -name '*.state' -size +0)
	if [ ${#files[@]} -gt 0 ]; then
		check "the ${#files[@]} state files lac-verify wrote meet state.schema.json" meets state.schema.json "${files[@]}"
	fi
}
