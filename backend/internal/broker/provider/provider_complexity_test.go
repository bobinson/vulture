package provider

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

// These tests pin the exact current output of the functions split up for
// lower complexity, so the split cannot change what they return.

func TestBuildAnthropicRequest_EmptyRequestPinned(t *testing.T) {
	got := buildAnthropicRequest(CompletionRequest{Model: "m", MaxTokens: -3})
	want := anthRequest{Model: "m", MaxTokens: anthropicMaxTokensFloor}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
	if got.ToolChoice != nil {
		t.Fatalf("tool_choice must be a nil interface, got %#v", got.ToolChoice)
	}
	b, _ := json.Marshal(got)
	if string(b) != `{"model":"m","max_tokens":4096,"messages":null}` {
		t.Fatalf("wire = %s", b)
	}
}

func TestBuildAnthropicRequest_AllRolesPinned(t *testing.T) {
	req := CompletionRequest{
		Model:     "claude-sonnet-4-6",
		MaxTokens: 77,
		Messages: []Message{
			{Role: "system", Content: "s1"},
			{Role: "system", Content: ""},
			{Role: "user", Content: "u1"},
			{Role: "assistant", ToolCalls: []ToolCall{
				{ID: "c1", Name: "f1", Arguments: `{"a":1}`},
				{ID: "c2", Name: "f2", Arguments: " "},
			}},
			{Role: "tool", ToolCallID: "c1", Content: "r1"},
			{Role: "assistant", Content: "a1"},
			{Role: "system", Content: "s2"},
			{Role: "weird", Content: "w1"},
		},
	}
	got := buildAnthropicRequest(req)
	want := anthRequest{
		Model: "claude-sonnet-4-6", MaxTokens: 77, System: "s1\ns2",
		Messages: []anthMessage{
			{Role: "user", Content: "u1"},
			{Role: "assistant", Content: []anthToolUseBlock{
				{Type: "tool_use", ID: "c1", Name: "f1", Input: json.RawMessage(`{"a":1}`)},
				{Type: "tool_use", ID: "c2", Name: "f2", Input: json.RawMessage(`{}`)},
			}},
			{Role: "user", Content: []anthToolResultBlock{{Type: "tool_result", ToolUseID: "c1", Content: "r1"}}},
			{Role: "assistant", Content: "a1"},
			{Role: "user", Content: "w1"},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v\nwant %#v", got, want)
	}
}

func TestBuildAnthropicRequest_ToolsAndChoicePinned(t *testing.T) {
	tools := []ToolDef{{Name: "a"}, {Name: "b", Parameters: map[string]any{"type": "object"}}}
	cases := []struct {
		name   string
		tools  []ToolDef
		choice string
		want   any
	}{
		{"required with tools", tools, "required", map[string]string{"type": "any"}},
		{"auto with tools", tools, "auto", map[string]string{"type": "auto"}},
		{"unknown with tools", tools, "bogus", nil},
		{"auto without tools", nil, "auto", nil},
	}
	for _, c := range cases {
		got := buildAnthropicRequest(CompletionRequest{Model: "m", MaxTokens: 1, Tools: c.tools, ToolChoice: c.choice})
		if !reflect.DeepEqual(got.ToolChoice, c.want) {
			t.Errorf("%s: tool_choice = %#v, want %#v", c.name, got.ToolChoice, c.want)
		}
		if c.want == nil && got.ToolChoice != nil {
			t.Errorf("%s: tool_choice must be a nil interface", c.name)
		}
		if len(got.Tools) != len(c.tools) {
			t.Errorf("%s: tools = %d, want %d", c.name, len(got.Tools), len(c.tools))
		}
	}
	got := buildAnthropicRequest(CompletionRequest{Model: "m", MaxTokens: 1, Tools: tools})
	wantTools := []anthTool{
		{Name: "a", InputSchema: map[string]any{"type": "object"}},
		{Name: "b", InputSchema: map[string]any{"type": "object"}},
	}
	if !reflect.DeepEqual(got.Tools, wantTools) {
		t.Fatalf("tools = %#v", got.Tools)
	}
}

func TestBuildAnthropicRequest_TemperaturePinned(t *testing.T) {
	cases := []struct {
		model string
		has   bool
		temp  float64
		want  *float64
	}{
		{"claude-sonnet-4-6", true, 1.5, ptrF(1)},
		{"claude-sonnet-4-6", true, -2, ptrF(0)},
		{"claude-sonnet-4-6", true, 0.3, ptrF(0.3)},
		{"claude-sonnet-4-6", false, 0.3, nil},
		{"claude-opus-5-5", true, 0.3, nil},
	}
	for _, c := range cases {
		got := buildAnthropicRequest(CompletionRequest{Model: c.model, MaxTokens: 1, HasTemperature: c.has, Temperature: c.temp})
		if !reflect.DeepEqual(got.Temperature, c.want) {
			t.Errorf("%s has=%v t=%v: temperature = %v, want %v", c.model, c.has, c.temp, got.Temperature, c.want)
		}
	}
}

func ptrF(f float64) *float64 { return &f }

func TestResolveRefs_Pinned(t *testing.T) {
	defs := map[string]any{"A": map[string]any{"type": "string"}}
	in := map[string]any{
		"$defs":       map[string]any{"A": 1},
		"definitions": map[string]any{"B": 2},
		"properties": map[string]any{
			"x": map[string]any{"$ref": "#/$defs/A"},
			"y": map[string]any{"$ref": "#/$defs/Missing"},
			"z": map[string]any{"$ref": "A"},
		},
		"list":   []any{map[string]any{"$ref": "#/definitions/A"}, "s", 3.0},
		"scalar": true,
	}
	want := map[string]any{
		"properties": map[string]any{
			"x": map[string]any{"type": "string"},
			"y": map[string]any{},
			"z": map[string]any{"type": "string"},
		},
		"list":   []any{map[string]any{"type": "string"}, "s", 3.0},
		"scalar": true,
	}
	if got := resolveRefs(in, defs, 0); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v", got)
	}
	if got := resolveRefs("plain", defs, 0); got != "plain" {
		t.Fatalf("scalar = %#v", got)
	}
	if got := resolveRefs(in, defs, maxRefDepth+1); !reflect.DeepEqual(got, map[string]any{}) {
		t.Fatalf("over depth = %#v", got)
	}
	// A non-string $ref is not a reference; it is copied as a normal key.
	odd := map[string]any{"$ref": 5.0}
	if got := resolveRefs(odd, defs, 0); !reflect.DeepEqual(got, odd) {
		t.Fatalf("non-string ref = %#v", got)
	}
	// A self-referential def collapses to {} at the depth bound.
	self := map[string]any{"S": map[string]any{"$ref": "#/$defs/S"}}
	if got := resolveRefs(map[string]any{"$ref": "#/$defs/S"}, self, 0); !reflect.DeepEqual(got, map[string]any{}) {
		t.Fatalf("cycle = %#v", got)
	}
}

func TestCollapseNullableAnyOf_Pinned(t *testing.T) {
	null := map[string]any{"type": "null"}
	str := map[string]any{"type": "string", "description": "inner"}
	cases := []struct {
		name string
		in   map[string]any
		want map[string]any
	}{
		{"no anyOf", map[string]any{"type": "string"}, nil},
		{"anyOf not a list", map[string]any{"anyOf": "x"}, nil},
		{"non-map branch", map[string]any{"anyOf": []any{str, "x", null}}, nil},
		{"no null branch", map[string]any{"anyOf": []any{str}}, nil},
		{"only null", map[string]any{"anyOf": []any{null}}, nil},
		{"two non-null", map[string]any{"anyOf": []any{str, str, null}}, nil},
		{"empty list", map[string]any{"anyOf": []any{}}, nil},
		{"nil map branch", map[string]any{"anyOf": []any{map[string]any(nil), null}}, nil},
		{"two nulls", map[string]any{"anyOf": []any{null, str, null}},
			map[string]any{"type": "string", "description": "inner", "nullable": true}},
		{"collapses", map[string]any{"anyOf": []any{null, str}, "description": "outer", "title": "T"},
			map[string]any{"type": "string", "description": "inner", "title": "T", "nullable": true}},
		{"nullable overrides branch", map[string]any{"anyOf": []any{map[string]any{"nullable": false}, null}},
			map[string]any{"nullable": true}},
	}
	for _, c := range cases {
		got := collapseNullableAnyOf(c.in)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %#v, want %#v", c.name, got, c.want)
		}
		if c.want == nil && got != nil {
			t.Errorf("%s: want nil map", c.name)
		}
	}
}

func TestGeminiProject_Pinned(t *testing.T) {
	in := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"title":                "dropped",
		"properties": map[string]any{
			"u": map[string]any{"type": "string", "format": "uri", "title": "x"},
			"d": map[string]any{"type": "string", "format": "date-time"},
			"n": map[string]any{"type": "integer", "format": 5.0},
			"o": map[string]any{"anyOf": []any{map[string]any{"type": "integer"}, map[string]any{"type": "null"}}},
		},
		"items":    map[string]any{"type": "string", "default": "x"},
		"anyOf":    []any{map[string]any{"type": "string", "title": "a"}, 7.0},
		"required": []any{"u"},
		"enum":     []any{"a", map[string]any{"title": "kept as is"}},
	}
	want := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"u": map[string]any{"type": "string"},
			"d": map[string]any{"type": "string", "format": "date-time"},
			"n": map[string]any{"type": "integer", "format": 5.0},
			"o": map[string]any{"type": "integer", "nullable": true},
		},
		"items":    map[string]any{"type": "string"},
		"anyOf":    []any{map[string]any{"type": "string"}, 7.0},
		"required": []any{"u"},
		"enum":     []any{"a", map[string]any{"title": "kept as is"}},
	}
	if got := geminiProject(in); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v\nwant %#v", got, want)
	}
	// A properties value that is not an object is dropped entirely.
	if got := geminiProject(map[string]any{"properties": []any{1}}); !reflect.DeepEqual(got, map[string]any{}) {
		t.Fatalf("bad properties = %#v", got)
	}
	if got := geminiProject("s"); got != "s" {
		t.Fatalf("scalar = %#v", got)
	}
	if got := geminiProject([]any{map[string]any{"title": "t", "type": "x"}}); !reflect.DeepEqual(got, []any{map[string]any{"type": "x"}}) {
		t.Fatalf("list = %#v", got)
	}
	if got := geminiProject([]any{}); !reflect.DeepEqual(got, []any{}) {
		t.Fatalf("empty list = %#v", got)
	}
}

func TestStatusError_Pinned(t *testing.T) {
	cases := []struct {
		status int
		want   error
	}{
		{100, ErrProviderUnavailable}, {199, ErrProviderUnavailable},
		{200, nil}, {204, nil}, {299, nil},
		{300, ErrProviderUnavailable}, {399, ErrProviderUnavailable},
		{400, ErrProviderBadRequest}, {401, ErrProviderAuth}, {403, ErrProviderAuth},
		{404, ErrModelNotFound}, {408, ErrProviderUnavailable}, {409, ErrModelNotFound},
		{413, ErrProviderBadRequest}, {422, ErrProviderBadRequest}, {429, ErrRateLimited},
		{499, ErrProviderBadRequest}, {500, ErrProviderUnavailable}, {503, ErrProviderUnavailable},
		{600, ErrProviderUnavailable}, {0, ErrProviderUnavailable}, {-1, ErrProviderUnavailable},
	}
	for _, c := range cases {
		err := statusError(c.status)
		if c.want == nil {
			if err != nil {
				t.Errorf("%d: got %v, want nil", c.status, err)
			}
			continue
		}
		if !errors.Is(err, c.want) {
			t.Errorf("%d: got %v, want %v", c.status, err, c.want)
			continue
		}
		wantText := c.want.Error() + ": upstream status " + itoa(c.status)
		if err.Error() != wantText {
			t.Errorf("%d: text %q, want %q", c.status, err.Error(), wantText)
		}
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
