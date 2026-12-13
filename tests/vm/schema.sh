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
#   schema_least, set before, says how many lines of each kind there must at
#   least be, so that a check of nothing does not pass: "records" (those in
#   the files given), "report" (verdicts), "report-records" (the records
#   that follow the valid ones), "attest", "challenge", "activation",
#   "nonce", "ek-url" and "state" (files). A kind it does not name must have
#   one line, except ek-url and state, which may have none.

schema_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../docs/schema" && pwd)
declare -A schema_least=()

# enough <kind> <count> <what>: whether there are at least as many as
# schema_least asks for.
enough() {
	local least=${schema_least[$1]:-1}
	case $1 in ek-url | state) least=${schema_least[$1]:-0} ;; esac
	check "there are at least $least $3 ($2)" [ "$2" -ge "$least" ]
}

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
	enough records "$lines" "records lacd printed"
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
	enough report "$count" "verdicts of lac-verify report"
	check "the $count verdicts of lac-verify report meet verdict-report.schema.json" \
		meets verdict-report.schema.json "$work/report.verdicts"
	lines=$(grep -c . "$work/report.records")
	enough report-records "$lines" "records of the reports lac-verify found valid"
	check "the $lines records of the reports it found valid meet record.schema.json" \
		meets record.schema.json "$work/report.records"

	for kind in attest challenge activation nonce ek-url; do
		files=("$verdicts_dir/$kind".*)
		count=0
		[ -e "${files[0]}" ] && count=$(cat "${files[@]}" | grep -c .)
		enough "$kind" "$count" "verdicts of lac-verify $kind"
		[ "$count" -gt 0 ] || continue
		check "the $count verdicts of lac-verify $kind meet verdict-$kind.schema.json" \
			meets "verdict-$kind.schema.json" "${files[@]}"
	done

	files=()
	while IFS= read -r file; do
		files+=("$file")
	done < <(find "$work" -maxdepth 1 -type f -name '*.state' -size +0)
	enough state "${#files[@]}" "state files lac-verify wrote"
	if [ ${#files[@]} -gt 0 ]; then
		check "the ${#files[@]} state files lac-verify wrote meet state.schema.json" meets state.schema.json "${files[@]}"
	fi
}
