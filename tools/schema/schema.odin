// SPDX-License-Identifier: AGPL-3.0-or-later
package schema

// The part of JSON Schema (draft 2020-12) that the schemas in docs/schema
// use, and nothing more, for the tests to check what lacd and lac-verify
// print against them without a validator from elsewhere.
//
// A schema that uses a keyword not listed in KEYWORDS is refused when it is
// loaded, so a schema cannot rely on something this does not check. $ref
// only reaches into the same document, and only to a place that holds a
// schema: the root, a member of "$defs" or "properties", the schema of
// "items", "additionalProperties" or "propertyNames", or an alternative of
// "allOf", "anyOf" or "oneOf". A $ref that leads back to itself without
// going further into the instance ({"$ref":"#"}) is refused too. Patterns
// are matched with core:text/regex and are written anchored (^...$).
//
// Integers are compared exactly, also those too large for 64 bits, which
// are kept as floats rather than wrapped round. For that, a number in a
// schema ("minimum", "maximum", "const", "enum") must be below 2^53 in
// size, so that no float an instance holds can fall on the wrong side of it.
//
// Strict mode treats every object the instance holds as if its schema said
// "unevaluatedProperties": false: a property is refused unless some
// "properties" or "additionalProperties" that applied to that object, in
// the schema itself, a $ref, an "allOf" or the alternative of a "oneOf" or
// "anyOf" that matched, accounted for it. A schema of true accounts for no
// property, and the items of an array to which no "items" applied are
// checked against true, so an object in either may have no properties. The
// schemas leave properties open, so that a receiver accepts fields added
// later; the tests check in strict mode, so that a field lacd prints and the
// schema does not describe fails them.
//
// "x-strict-enum" is this validator's own keyword: the values a field takes
// today, where a later lacd may add more without a new record version. A
// standard validator ignores it, as JSON Schema has it ignore keywords it
// does not know, and so accepts any value of the field's "type"; strict mode
// requires one of the values listed, as "enum" would.

import "core:encoding/json"
import "core:fmt"
import "core:math"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:text/regex"

KEYWORDS := []string {
	// Annotations, not checked.
	"$schema", "$id", "$comment", "title", "description", "examples",
	"$defs",
	"$ref",
	"type",
	"enum",
	"const",
	"properties",
	"required",
	"additionalProperties",
	"propertyNames",
	"items",
	"oneOf",
	"anyOf",
	"allOf",
	"pattern",
	"minimum",
	"maximum",
	// This validator's own; see above.
	"x-strict-enum",
}

// The size below which a number in a schema must be; see above.
EXACT_LIMIT :: f64(1 << 53)

TYPES := []string{"null", "boolean", "integer", "number", "string", "array", "object"}

Schema :: struct {
	root:      json.Value,
	patterns:  map[string]regex.Regular_Expression,
	// While loading: the places that hold a schema, as JSON pointers
	// ("#/$defs/name"), and the $refs, by the place of the schema that
	// has each.
	positions: map[string]struct{},
	references: [dynamic]Reference,
}

@(private)
Reference :: struct {
	at, target: string,
}

// Reads a schema and checks that it uses only what this validator knows.
// Everything is allocated with `allocator`.
load :: proc(text: string, allocator := context.allocator) -> (schema: Schema, problem: string) {
	context.allocator = allocator
	value, err := parse(text)
	if err != nil {
		return {}, fmt.aprintf("not JSON: %v", err)
	}
	schema.root = value
	schema.patterns = make(map[string]regex.Regular_Expression)
	schema.positions = make(map[string]struct{})
	schema.references = make([dynamic]Reference)
	if problem = check_schema(&schema, value, "#"); problem != "" {
		return {}, problem
	}
	for reference in schema.references {
		if reference.target not_in schema.positions {
			return {}, fmt.aprintf("%s/$ref: %q does not lead to a schema in this document", reference.at, reference.target)
		}
	}
	stack := make([dynamic]string)
	for reference in schema.references {
		at_schema, _ := resolve(&schema, reference.at)
		if problem = check_in_place(&schema, at_schema, reference.at, &stack); problem != "" {
			return {}, problem
		}
	}
	return schema, ""
}

// Reads JSON as json.parse_string does, but keeps an integer too large for
// 64 bits, which that wraps round (2^64 - 1 reads as -1), as a float of
// about its size. The text is read a second time with every number as a
// float, and an integer that does not agree with its float did not fit.
parse :: proc(text: string, allocator := context.allocator) -> (value: json.Value, err: json.Error) {
	value = json.parse_string(text, .JSON, true, allocator) or_return
	rough, _ := json.parse_string(text, .JSON, false, context.temp_allocator)
	return unwrap(value, rough), nil
}

@(private)
unwrap :: proc(exact, rough: json.Value) -> json.Value {
	#partial switch e in exact {
	case json.Integer:
		if f, is_float := rough.(json.Float); is_float && f64(e) != f {
			return json.Float(f)
		}
	case json.Array:
		r, _ := rough.(json.Array)
		for &item, i in e {
			if i < len(r) {
				item = unwrap(item, r[i])
			}
		}
	case json.Object:
		r, _ := rough.(json.Object)
		for key, &item in e {
			item = unwrap(item, r[key] or_else nil)
		}
	}
	return exact
}

// A name as a token of a JSON pointer.
@(private)
escape :: proc(name: string) -> string {
	escaped, _ := strings.replace_all(name, "~", "~0")
	escaped, _ = strings.replace_all(escaped, "/", "~1")
	return escaped
}

// Follows the schemas that apply at the same place in the instance as the
// one at `at` ($ref and the alternatives of allOf, anyOf and oneOf), and
// says if that leads back to one already on the way there: checking an
// instance against it would never end.
@(private)
check_in_place :: proc(schema: ^Schema, value: json.Value, at: string, stack: ^[dynamic]string) -> string {
	for seen in stack {
		if seen == at {
			return fmt.aprintf("%s: a $ref leads back here without going further into the instance", at)
		}
	}
	object, is_object := value.(json.Object)
	if !is_object {
		return ""
	}
	append(stack, at)
	defer pop(stack)
	if reference, has := object["$ref"].(json.String); has {
		target, _ := resolve(schema, reference)
		if problem := check_in_place(schema, target, reference, stack); problem != "" {
			return problem
		}
	}
	for key in ([]string{"allOf", "anyOf", "oneOf"}) {
		parts, _ := object[key].(json.Array)
		for part, i in parts {
			if problem := check_in_place(schema, part, fmt.tprintf("%s/%s/%d", at, key, i), stack); problem != "" {
				return problem
			}
		}
	}
	return ""
}

// Checks one schema and the schemas within it.
@(private)
check_schema :: proc(schema: ^Schema, value: json.Value, at: string) -> string {
	schema.positions[at] = {}
	#partial switch v in value {
	case json.Boolean:
		return ""
	case json.Object:
		for key, item in v {
			known := false
			for keyword in KEYWORDS {
				known ||= key == keyword
			}
			if !known {
				return fmt.aprintf("%s: keyword %q is not one this validator knows", at, key)
			}
			if key == "$ref" {
				if reference, ok := item.(json.String); ok {
					append(&schema.references, Reference{at, reference})
				}
			}
			if problem := check_keyword(schema, key, item, fmt.aprintf("%s/%s", at, escape(key))); problem != "" {
				return problem
			}
		}
		return ""
	}
	return fmt.aprintf("%s: a schema is an object or a boolean", at)
}

@(private)
check_keyword :: proc(schema: ^Schema, key: string, item: json.Value, at: string) -> string {
	switch key {
	case "$defs", "properties":
		members, ok := item.(json.Object)
		if !ok {
			return fmt.aprintf("%s: not an object", at)
		}
		for name, member in members {
			if problem := check_schema(schema, member, fmt.aprintf("%s/%s", at, escape(name))); problem != "" {
				return problem
			}
		}
	case "additionalProperties", "propertyNames", "items":
		return check_schema(schema, item, at)
	case "oneOf", "anyOf", "allOf":
		alternatives, ok := item.(json.Array)
		if !ok || len(alternatives) == 0 {
			return fmt.aprintf("%s: not a non-empty array", at)
		}
		for alternative, i in alternatives {
			if problem := check_schema(schema, alternative, fmt.aprintf("%s/%d", at, i)); problem != "" {
				return problem
			}
		}
	case "$ref":
		reference, ok := item.(json.String)
		if !ok {
			return fmt.aprintf("%s: not a string", at)
		}
		if _, found := resolve(schema, reference); !found {
			return fmt.aprintf("%s: %q does not lead to a schema in this document", at, reference)
		}
		// That it leads to a schema, not only to a value, is checked
		// once every schema in the document is known.
	case "type":
		names: []json.Value
		#partial switch v in item {
		case json.String:
			names = {v}
		case json.Array:
			names = v[:]
		}
		if len(names) == 0 {
			return fmt.aprintf("%s: not a type or a list of types", at)
		}
		for name in names {
			text, _ := name.(json.String)
			known := false
			for type in TYPES {
				known ||= text == type
			}
			if !known {
				return fmt.aprintf("%s: %v is not a type", at, name)
			}
		}
	case "enum", "x-strict-enum":
		if _, ok := item.(json.Array); !ok {
			return fmt.aprintf("%s: not an array", at)
		}
		return check_exact(item, at)
	case "const":
		return check_exact(item, at)
	case "required":
		names, ok := item.(json.Array)
		if !ok {
			return fmt.aprintf("%s: not an array", at)
		}
		for name in names {
			if _, is_string := name.(json.String); !is_string {
				return fmt.aprintf("%s: %v is not a property name", at, name)
			}
		}
	case "pattern":
		text, ok := item.(json.String)
		if !ok {
			return fmt.aprintf("%s: not a string", at)
		}
		if text not_in schema.patterns {
			compiled, err := regex.create(text, {.No_Capture})
			if err != nil {
				return fmt.aprintf("%s: %v", at, err)
			}
			schema.patterns[text] = compiled
		}
	case "minimum", "maximum":
		#partial switch _ in item {
		case json.Integer, json.Float:
		case:
			return fmt.aprintf("%s: not a number", at)
		}
		return check_exact(item, at)
	}
	return ""
}

// Refuses a number in `value` too large to compare exactly; see above.
@(private)
check_exact :: proc(value: json.Value, at: string) -> string {
	#partial switch v in value {
	case json.Integer, json.Float:
		n, _ := number(value)
		if abs(n) >= EXACT_LIMIT {
			return fmt.aprintf("%s: %v is too large a number for this validator to compare exactly (2^53 or more)", at, value)
		}
	case json.Array:
		for item, i in v {
			if problem := check_exact(item, fmt.tprintf("%s/%d", at, i)); problem != ""{
				return problem
			}
		}
	case json.Object:
		for key, item in v {
			if problem := check_exact(item, fmt.tprintf("%s/%s", at, escape(key))); problem != "" {
				return problem
			}
		}
	}
	return ""
}

// The schema a reference within the document leads to: "#" or "#/a/b",
// a JSON pointer.
@(private)
resolve :: proc(schema: ^Schema, reference: string) -> (target: json.Value, found: bool) {
	if !strings.has_prefix(reference, "#") {
		return
	}
	target = schema.root
	pointer := reference[1:]
	if pointer == "" {
		return target, true
	}
	if !strings.has_prefix(pointer, "/") {
		return
	}
	for token in strings.split(pointer[1:], "/", context.temp_allocator) {
		name, _ := strings.replace_all(token, "~1", "/", context.temp_allocator)
		name, _ = strings.replace_all(name, "~0", "~", context.temp_allocator)
		#partial switch v in target {
		case json.Object:
			target, found = v[name]
		case json.Array:
			index, read := strconv.parse_int(name, 10)
			found = read && index >= 0 && index < len(v) && (name == "0" || name[0] != '0')
			if found {
				target = v[index]
			}
		case:
			found = false
		}
		if !found {
			return
		}
	}
	return target, true
}

// Why `instance` does not meet `schema`, as "<JSON pointer>: <reason>", or
// "" if it does. Allocates with the temporary allocator.
validate :: proc(schema: ^Schema, instance: json.Value, strict := false) -> string {
	context.allocator = context.temp_allocator
	c := Checker{schema, strict}
	progress := 0
	if failure, failed := check_location(&c, schema.root, instance, "", &progress).?; failed {
		return fmt.tprintf("%s: %s", failure.path if failure.path != "" else "/", failure.reason)
	}
	return ""
}

// As validate, for a JSON text.
validate_text :: proc(schema: ^Schema, text: string, strict := false) -> string {
	instance, err := parse(text, context.temp_allocator)
	if err != nil {
		return fmt.tprintf("not JSON: %v", err)
	}
	return validate(schema, instance, strict)
}

@(private)
Checker :: struct {
	schema: ^Schema,
	strict: bool,
}

@(private)
Failure :: struct {
	path:     string,
	reason:   string,
	// How many "const"s the instance met on the way to the failure. Of the
	// alternatives of a oneOf none of which matched, the one that got
	// furthest is the one meant: an event record whose kind is wrong
	// fails at its kind, not at "type".
	progress: int,
	// Set when the failure is a "const" not met; the value expected.
	expected: Maybe(json.Value),
}

// What the schemas that applied to an instance accounted for: the
// properties of an object, or the items of an array.
@(private)
Evaluated :: struct {
	properties: map[string]struct{},
	items:      bool,
}

// Checks an instance against a schema at a location of its own (the root,
// a property's value or an item), and in strict mode that every property
// of an object instance was accounted for, and that the items of an array
// no "items" applied to have no properties.
@(private)
check_location :: proc(c: ^Checker, schema, instance: json.Value, path: string, progress: ^int) -> Maybe(Failure) {
	evaluated: Evaluated
	if failure, failed := check(c, schema, instance, path, &evaluated, progress).?; failed {
		return failure
	}
	if !c.strict {
		return nil
	}
	#partial switch v in instance {
	case json.Object:
		for key in v {
			if key not_in evaluated.properties {
				return Failure{path = child(path, key), reason = "not described by the schema", progress = progress^}
			}
		}
	case json.Array:
		if !evaluated.items {
			for item, i in v {
				if failure, failed := check_location(c, json.Boolean(true), item, fmt.tprintf("%s/%d", path, i), progress).?; failed {
					return failure
				}
			}
		}
	}
	return nil
}

@(private)
child :: proc(path, name: string) -> string {
	escaped, _ := strings.replace_all(name, "~", "~0")
	escaped, _ = strings.replace_all(escaped, "/", "~1")
	return fmt.tprintf("%s/%s", path, escaped)
}

// Checks `instance` against `schema` in place, adding to `evaluated` the
// properties of an object instance that the schema accounted for, and to
// `progress` the "const"s met.
@(private)
check :: proc(
	c: ^Checker,
	schema, instance: json.Value,
	path: string,
	evaluated: ^Evaluated,
	progress: ^int,
) -> Maybe(Failure) {
	fail :: proc(path, reason: string, progress: ^int) -> Maybe(Failure) {
		return Failure{path = path, reason = reason, progress = progress^}
	}

	#partial switch s in schema {
	case json.Boolean:
		if !s {
			return fail(path, "not allowed here", progress)
		}
		// true accounts for no property: in strict mode an object it is
		// the whole schema of has none.
		return nil
	case json.Object:
		// Each keyword below, in an order that reports the most telling
		// failure first.
		if expected, has := s["const"]; has {
			if !equal(instance, expected) {
				failure := Failure {
					path     = path,
					reason   = fmt.tprintf("%s is not %s", show(instance), show(expected)),
					progress = progress^,
					expected = expected,
				}
				return failure
			}
			progress^ += 1
		}
		if type, has := s["type"]; has && !has_type(instance, type) {
			return fail(path, fmt.tprintf("%s is not of type %s", show(instance), show(type)), progress)
		}
		for keyword in ([]string{"enum", "x-strict-enum"}) {
			values, has := s[keyword].(json.Array)
			if !has || keyword == "x-strict-enum" && !c.strict {
				continue
			}
			found := false
			for value in values {
				found ||= equal(instance, value)
			}
			if !found {
				return fail(path, fmt.tprintf("%s is not one of %s", show(instance), show(s[keyword])), progress)
			}
		}
		if pattern, has := s["pattern"].(json.String); has {
			if text, is_string := instance.(json.String); is_string {
				if _, matched := regex.match(c.schema.patterns[pattern], text); !matched {
					return fail(path, fmt.tprintf("%s does not match %s", show(instance), pattern), progress)
				}
			}
		}
		if minimum, has := s["minimum"]; has {
			if n, is_number := number(instance); is_number {
				least, _ := number(minimum)
				if n < least {
					return fail(path, fmt.tprintf("%s is below %s", show(instance), show(minimum)), progress)
				}
			}
		}
		if maximum, has := s["maximum"]; has {
			if n, is_number := number(instance); is_number {
				most, _ := number(maximum)
				if n > most {
					return fail(path, fmt.tprintf("%s is above %s", show(instance), show(maximum)), progress)
				}
			}
		}
		// What the schema says of the instance itself comes before what
		// the schemas it refers to and combines say: those are where
		// records and events differ, and so where they fail.
		if object, is_object := instance.(json.Object); is_object {
			if failure, failed := check_object(c, s, object, path, evaluated, progress).?; failed {
				return failure
			}
		}
		if array, is_array := instance.(json.Array); is_array {
			if items, has := s["items"]; has {
				evaluated.items = true
				for item, i in array {
					if failure, failed := check_location(c, items, item, fmt.tprintf("%s/%d", path, i), progress).?; failed {
						return failure
					}
				}
			}
		}
		if reference, has := s["$ref"].(json.String); has {
			target, _ := resolve(c.schema, reference)
			if failure, failed := check(c, target, instance, path, evaluated, progress).?; failed {
				return failure
			}
		}
		if parts, has := s["allOf"].(json.Array); has {
			for part in parts {
				if failure, failed := check(c, part, instance, path, evaluated, progress).?; failed {
					return failure
				}
			}
		}
		if alternatives, has := s["oneOf"].(json.Array); has {
			if failure, failed := check_alternatives(c, alternatives[:], instance, path, evaluated, progress, true).?; failed {
				return failure
			}
		}
		if alternatives, has := s["anyOf"].(json.Array); has {
			if failure, failed := check_alternatives(c, alternatives[:], instance, path, evaluated, progress, false).?; failed {
				return failure
			}
		}
	}
	return nil
}

// Every property is checked before a failure is returned, so that the
// "const"s met count towards `progress` whatever the order of the
// properties.
@(private)
check_object :: proc(
	c: ^Checker,
	s: json.Object,
	object: json.Object,
	path: string,
	evaluated: ^Evaluated,
	progress: ^int,
) -> Maybe(Failure) {
	first: Maybe(Failure)
	properties, has_properties := s["properties"].(json.Object)
	// In order, so that the same instance always fails the same way.
	keys, _ := slice.map_keys(object)
	slice.sort(keys)
	for key in keys {
		value := object[key]
		failure: Maybe(Failure)
		if names, has := s["propertyNames"]; has {
			if failure = check_location(c, names, key, child(path, key), progress); failure != nil {
				f := failure.?
				f.reason = fmt.tprintf("the name %s", f.reason)
				failure = f
			}
		}
		if property, declared := properties[key]; has_properties && declared {
			evaluated.properties[key] = {}
			if f := check_location(c, property, value, child(path, key), progress); failure == nil {
				failure = f
			}
		} else if additional, has := s["additionalProperties"]; has {
			evaluated.properties[key] = {}
			if f := check_location(c, additional, value, child(path, key), progress); failure == nil {
				failure = f
			}
		}
		if first == nil {
			first = failure
		}
	}
	if names, has := s["required"].(json.Array); has && first == nil {
		for name in names {
			if name.(json.String) not_in object {
				first = Failure{path = path, reason = fmt.tprintf("%q is missing", name.(json.String))}
				break
			}
		}
	}
	if failure, failed := first.?; failed {
		failure.progress = progress^
		return failure
	}
	return nil
}

// oneOf (`exactly_one`) or anyOf. The properties evaluated are those of
// the alternatives that matched.
@(private)
check_alternatives :: proc(
	c: ^Checker,
	alternatives: []json.Value,
	instance: json.Value,
	path: string,
	evaluated: ^Evaluated,
	progress: ^int,
	exactly_one: bool,
) -> Maybe(Failure) {
	matched := 0
	failures := make([dynamic]Failure)
	for alternative in alternatives {
		branch: Evaluated
		branch_progress := 0
		if failure, failed := check(c, alternative, instance, path, &branch, &branch_progress).?; failed {
			append(&failures, failure)
			continue
		}
		matched += 1
		progress^ += branch_progress
		for key in branch.properties {
			evaluated.properties[key] = {}
		}
		evaluated.items ||= branch.items
	}
	if exactly_one && matched > 1 {
		return Failure{path = path, reason = fmt.tprintf("matches %d alternatives of a oneOf, not one", matched), progress = progress^}
	}
	if matched > 0 {
		return nil
	}

	// None matched: say why the one that got furthest did not. If those
	// all failed on a "const" at the same place, the value is none of
	// those the schema knows there.
	best := 0
	for failure in failures {
		best = max(best, failure.progress)
	}
	furthest := make([dynamic]Failure)
	for failure in failures {
		if failure.progress == best {
			append(&furthest, failure)
		}
	}
	all_constants := true
	for failure in furthest {
		all_constants &&= failure.expected != nil && failure.path == furthest[0].path
	}
	result := furthest[0]
	if all_constants && len(furthest) > 1 {
		b := strings.builder_make()
		for failure, i in furthest {
			fmt.sbprintf(&b, "%s%s", ", " if i > 0 else "", show(failure.expected.?))
		}
		at := result.path
		value := lookup(instance, strings.trim_prefix(at, path))
		result.reason = fmt.tprintf("%s is none of those known: %s", show(value), strings.to_string(b))
	}
	result.progress += progress^
	return result
}

// The value at a JSON pointer below `instance`; null if there is none.
@(private)
lookup :: proc(instance: json.Value, pointer: string) -> json.Value {
	value := instance
	if pointer == "" {
		return value
	}
	for token in strings.split(strings.trim_prefix(pointer, "/"), "/") {
		object, is_object := value.(json.Object)
		if !is_object {
			return json.Null{}
		}
		value = object[token] or_else json.Null{}
	}
	return value
}

@(private)
has_type :: proc(instance: json.Value, type: json.Value) -> bool {
	#partial switch t in type {
	case json.String:
		return is_type(instance, t)
	case json.Array:
		for name in t {
			if is_type(instance, name.(json.String)) {
				return true
			}
		}
	}
	return false
}

@(private)
is_type :: proc(instance: json.Value, type: string) -> bool {
	switch v in instance {
	case json.Null:
		return type == "null"
	case json.Boolean:
		return type == "boolean"
	case json.Integer:
		return type == "integer" || type == "number"
	case json.Float:
		// A number with no fraction is an integer, however it is written,
		// as is one too large for 64 bits.
		return type == "number" || type == "integer" && !math.is_inf(v) && math.trunc(v) == v
	case json.String:
		return type == "string"
	case json.Array:
		return type == "array"
	case json.Object:
		return type == "object"
	}
	return false
}

@(private)
number :: proc(value: json.Value) -> (n: f64, ok: bool) {
	#partial switch v in value {
	case json.Integer:
		return f64(v), true
	case json.Float:
		return v, true
	}
	return
}

// Equality as JSON Schema has it: numbers by value, objects whatever the
// order of their members.
@(private)
equal :: proc(a, b: json.Value) -> bool {
	if x, is_number := number(a); is_number {
		y, also := number(b)
		return also && x == y
	}
	switch x in a {
	case json.Null:
		_, ok := b.(json.Null)
		return ok
	case json.Boolean:
		y, ok := b.(json.Boolean)
		return ok && x == y
	case json.String:
		y, ok := b.(json.String)
		return ok && x == y
	case json.Array:
		y, ok := b.(json.Array)
		if !ok || len(x) != len(y) {
			return false
		}
		for item, i in x {
			if !equal(item, y[i]) {
				return false
			}
		}
		return true
	case json.Object:
		y, ok := b.(json.Object)
		if !ok || len(x) != len(y) {
			return false
		}
		for key, item in x {
			other, found := y[key]
			if !found || !equal(item, other) {
				return false
			}
		}
		return true
	case json.Integer, json.Float:
	}
	return false
}

// A value as JSON, cut short if long.
@(private)
show :: proc(value: json.Value) -> string {
	data, err := json.marshal(value, {spec = .JSON}, context.temp_allocator)
	if err != nil {
		return "?"
	}
	text := string(data)
	if len(text) > 80 {
		return fmt.tprintf("%s…", text[:80])
	}
	return text
}
