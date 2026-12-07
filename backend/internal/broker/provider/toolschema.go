package provider

import "strings"

// Tool-schema normalization (§32.1). Agent tool schemas are pydantic-generated
// (via the OpenAI Agents SDK) and carry JSON-Schema/OpenAI keys that some
// providers' function-declaration dialects REJECT. Gemini's dialect is the
// strictest (an OpenAPI-3.0 subset that 400s on any unknown key — confirmed live
// on `additionalProperties`), so it gets a WHITELIST projection here rather than
// a fragile per-key blacklist: any key Gemini does not support — present or
// future, from any agent — is dropped, `$ref` is resolved, unsupported `format`
// values are dropped, and Optional/Union `anyOf` is collapsed to `nullable`.

// geminiSchemaAllow is the set of schema keys Gemini's functionDeclarations
// OpenAPI-3.0 subset accepts. Everything else is projected out.
var geminiSchemaAllow = map[string]bool{
	"type": true, "format": true, "description": true, "nullable": true,
	"enum": true, "items": true, "properties": true, "required": true,
	"minItems": true, "maxItems": true, "minimum": true, "maximum": true,
	"pattern": true, "propertyOrdering": true, "anyOf": true,
}

// geminiFormatAllow is the set of `format` VALUES Gemini honors (§32.1 #14).
// A pydantic HttpUrl/EmailStr/UUID emits uri/email/uuid, which Gemini 400s on;
// those values are dropped (the field stays, just untyped-format).
var geminiFormatAllow = map[string]bool{
	"enum": true, "date-time": true,
	"float": true, "double": true,
	"int32": true, "int64": true, "uint32": true, "uint64": true,
}

const maxRefDepth = 32 // cycle guard for $ref resolution

// sanitizeGeminiParams projects a tool parameters schema onto Gemini's
// supported subset. Returns nil for a nil schema OR a no-argument tool (an
// empty-property object), so the adapter omits `parameters` entirely — Gemini
// 400s on {"type":"object","properties":{}} (§32.1 #13).
func sanitizeGeminiParams(schema map[string]any) map[string]any {
	if schema == nil {
		return nil
	}
	defs := collectDefs(schema)
	projected := geminiProject(resolveRefs(schema, defs, 0))
	m, _ := projected.(map[string]any)
	if isEmptyObjectSchema(m) {
		return nil
	}
	return m
}

// collectDefs gathers the local $defs/definitions blocks for $ref resolution.
func collectDefs(schema map[string]any) map[string]any {
	defs := map[string]any{}
	for _, k := range []string{"$defs", "definitions"} {
		if d, ok := schema[k].(map[string]any); ok {
			for name, v := range d {
				defs[name] = v
			}
		}
	}
	return defs
}

// resolveRefs deep-copies v, inlining local "#/$defs/Name" (or definitions)
// references and dropping the $defs/definitions blocks. Cycles are bounded by
// maxRefDepth (a self-referential schema collapses to {} rather than looping).
func resolveRefs(v any, defs map[string]any, depth int) any {
	if depth > maxRefDepth {
		return map[string]any{}
	}
	switch t := v.(type) {
	case map[string]any:
		return resolveRefsInMap(t, defs, depth)
	case []any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = resolveRefs(t[i], defs, depth)
		}
		return out
	default:
		return v
	}
}

// resolveRefsInMap resolves one schema object: a string $ref is replaced by
// its target, and every other object is copied without its $defs blocks.
func resolveRefsInMap(t map[string]any, defs map[string]any, depth int) any {
	if ref, ok := t["$ref"].(string); ok {
		return resolveOneRef(ref, defs, depth)
	}
	out := make(map[string]any, len(t))
	for k, val := range t {
		if k == "$defs" || k == "definitions" {
			continue
		}
		out[k] = resolveRefs(val, defs, depth)
	}
	return out
}

// resolveOneRef inlines the target of ref one level deeper.
func resolveOneRef(ref string, defs map[string]any, depth int) any {
	if target := lookupDef(ref, defs); target != nil {
		return resolveRefs(target, defs, depth+1)
	}
	return map[string]any{} // unresolvable ref → empty (projection drops it)
}

// lookupDef resolves the trailing name of a local $ref against defs.
func lookupDef(ref string, defs map[string]any) any {
	i := strings.LastIndex(ref, "/")
	if i < 0 {
		return defs[ref]
	}
	return defs[ref[i+1:]]
}

// geminiProject projects a resolved schema onto Gemini's supported subset. It
// is STRUCTURE-AWARE: `properties` is an object whose KEYS are arbitrary
// property names (kept) and whose VALUES are schemas (recursed); `items`/`anyOf`
// are nested schema(s) (recursed); `required`/`enum`/`propertyOrdering` are
// value arrays (copied verbatim). Every other allowed key is a scalar. Keys not
// in geminiSchemaAllow are dropped; unsupported `format` values are dropped.
func geminiProject(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return geminiProjectMap(t)
	case []any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = geminiProject(t[i])
		}
		return out
	default:
		return v
	}
}

// geminiProjectMap projects one schema object: Optional anyOf is collapsed
// first, then each allowed key is kept or projected and the rest dropped.
func geminiProjectMap(m map[string]any) map[string]any {
	if collapsed := collapseNullableAnyOf(m); collapsed != nil {
		m = collapsed
	}
	out := make(map[string]any, len(m))
	for k, val := range m {
		if !geminiSchemaAllow[k] {
			continue
		}
		if nv, keep := geminiProjectValue(k, val); keep {
			out[k] = nv
		}
	}
	return out
}

// geminiProjectValue projects the value of one allowed key. keep is false
// when the key must be left out of the result.
func geminiProjectValue(k string, val any) (projected any, keep bool) {
	switch k {
	case "properties":
		return geminiProjectProperties(val)
	case "items", "anyOf":
		return geminiProject(val), true // nested schema(s)
	case "format":
		s, ok := val.(string)
		return val, !ok || geminiFormatAllow[s] // keep only supported format values (§32.1 #14)
	default:
		return val, true // type/description/nullable/required/enum/min*/max*/pattern
	}
}

// geminiProjectProperties projects a `properties` object. Its values are
// schemas and its names are kept; a value that is not an object is dropped.
func geminiProjectProperties(val any) (any, bool) {
	pm, ok := val.(map[string]any)
	if !ok {
		return nil, false
	}
	np := make(map[string]any, len(pm))
	for name, sub := range pm {
		np[name] = geminiProject(sub) // values are schemas; names are kept
	}
	return np, true
}

// collapseNullableAnyOf turns pydantic's Optional/Union shape
// {"anyOf":[{...X...},{"type":"null"}]} into the sibling schema merged with X
// plus nullable:true (§32.1 #12). Returns nil when the node is not that shape.
func collapseNullableAnyOf(m map[string]any) map[string]any {
	raw, ok := m["anyOf"].([]any)
	if !ok {
		return nil
	}
	nonNull := singleNonNullBranch(raw)
	if nonNull == nil {
		return nil // genuine multi-branch union — leave anyOf for Gemini to handle
	}
	return mergeNullable(m, nonNull)
}

// anyOfBranches counts the branches of an anyOf list.
type anyOfBranches struct {
	nonNull map[string]any // the last non-null branch seen
	nulls   int
	others  int
}

// countAnyOfBranches sorts anyOf branches into null and non-null ones. ok is
// false when a branch is not an object.
func countAnyOfBranches(raw []any) (c anyOfBranches, ok bool) {
	for _, b := range raw {
		bm, isMap := b.(map[string]any)
		if !isMap {
			return anyOfBranches{}, false
		}
		if tp, _ := bm["type"].(string); tp == "null" {
			c.nulls++
		} else {
			c.nonNull = bm
			c.others++
		}
	}
	return c, true
}

// singleNonNullBranch returns X for an anyOf of exactly one X plus null
// branch(es), and nil for any other shape.
func singleNonNullBranch(raw []any) map[string]any {
	c, ok := countAnyOfBranches(raw)
	if !ok || c.nulls == 0 || c.others != 1 {
		return nil
	}
	return c.nonNull
}

// mergeNullable merges the sibling keys of m (without anyOf) with the
// non-null branch, the branch winning, and marks the result nullable.
func mergeNullable(m, nonNull map[string]any) map[string]any {
	merged := make(map[string]any, len(m)+len(nonNull))
	for k, v := range m {
		if k != "anyOf" {
			merged[k] = v
		}
	}
	for k, v := range nonNull {
		merged[k] = v
	}
	merged["nullable"] = true
	return merged
}

// isEmptyObjectSchema reports whether m is an object schema with no properties —
// a no-arg tool. Gemini rejects such a parameters block, so the adapter omits it.
func isEmptyObjectSchema(m map[string]any) bool {
	if m == nil {
		return true
	}
	if tp, _ := m["type"].(string); tp != "object" {
		return false
	}
	props, ok := m["properties"].(map[string]any)
	return !ok || len(props) == 0
}
