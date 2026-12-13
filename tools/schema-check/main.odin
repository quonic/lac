// SPDX-License-Identifier: AGPL-3.0-or-later
package main

// Checks files of JSON lines against a schema in docs/schema, for the tests;
// see tools/schema. Every line that is not empty must meet the schema.
//
//   schema-check [--strict] <schema> <file>...
//
// --strict also refuses a property the schema does not describe. Prints
// each line that fails, with why, and exits 1 if any does; 2 if the schema
// or a file cannot be read.

import "core:fmt"
import "core:os"
import "core:strings"

import "../schema"

main :: proc() {
	args := os.args[1:]
	strict := len(args) > 0 && args[0] == "--strict"
	if strict {
		args = args[1:]
	}
	if len(args) < 1 {
		fmt.eprintln("usage: schema-check [--strict] <schema> <file>...")
		os.exit(2)
	}
	text, err := os.read_entire_file(args[0], context.allocator)
	if err != nil {
		fmt.eprintfln("schema-check: cannot read %s", args[0])
		os.exit(2)
	}
	s, problem := schema.load(string(text))
	if problem != "" {
		fmt.eprintfln("schema-check: %s: %s", args[0], problem)
		os.exit(2)
	}

	checked, failed := 0, 0
	for path in args[1:] {
		data, read_err := os.read_entire_file(path, context.allocator)
		if read_err != nil {
			fmt.eprintfln("schema-check: cannot read %s", path)
			os.exit(2)
		}
		rest := string(data)
		number := 0
		for line in strings.split_lines_iterator(&rest) {
			number += 1
			if strings.trim_space(line) == "" {
				continue
			}
			checked += 1
			if why := schema.validate_text(&s, line, strict); why != "" {
				failed += 1
				shown := line if len(line) <= 300 else fmt.tprintf("%s…", line[:300])
				fmt.printfln("%s:%d: %s\n  %s", path, number, why, shown)
			}
			free_all(context.temp_allocator)
		}
	}
	fmt.printfln("schema-check: %s: %d lines checked, %d do not meet it", args[0], checked, failed)
	os.exit(1 if failed > 0 else 0)
}
