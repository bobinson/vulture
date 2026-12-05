package pluginregistry

import (
	"strings"
	"testing"
)

// These tests pin the exact error text of the manifest checks, so the
// split into smaller helpers cannot change what a caller sees.

func TestValidatePluginBlock_ErrorText(t *testing.T) {
	long := func(n int) string { return strings.Repeat("a", n+1) }
	cases := []struct {
		name string
		edit func(p *PluginBlock)
		want string
	}{
		{"name missing", func(p *PluginBlock) { p.Name = "" }, "[plugin].name: required"},
		{"name bad", func(p *PluginBlock) { p.Name = "Bad Name" }, `[plugin].name "Bad Name": must match ` + nameRE.String()},
		{"version missing", func(p *PluginBlock) { p.Version = "" }, "[plugin].version: required"},
		{"version bad", func(p *PluginBlock) { p.Version = "v1" }, `[plugin].version "v1": must be semver`},
		{"api bad", func(p *PluginBlock) { p.APIVersion = "v9" }, `[plugin].api_version "v9": only "` + APIVersionV1 + `" is supported`},
		{"publisher missing", func(p *PluginBlock) { p.Publisher = "" }, "[plugin].publisher: required"},
		{"description missing", func(p *PluginBlock) { p.Description = "" }, "[plugin].description: required"},
		{"display long", func(p *PluginBlock) { p.DisplayName = long(maxDisplayNameLen) }, "[plugin].display_name: exceeds"},
		{"publisher long", func(p *PluginBlock) { p.Publisher = long(maxPublisherLen) }, "[plugin].publisher: exceeds"},
		{"description long", func(p *PluginBlock) { p.Description = long(maxDescriptionLen) }, "[plugin].description: exceeds"},
		{"license long", func(p *PluginBlock) { p.License = long(maxLicenseLen) }, "[plugin].license: exceeds"},
		{"ok", func(p *PluginBlock) {}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := minimalManifest()
			tc.edit(&m.Plugin)
			assertErrPrefix(t, validatePluginBlock(&m.Plugin), tc.want)
		})
	}
}

func TestValidatePluginBlock_FirstErrorWins(t *testing.T) {
	// Several faults at once: the earliest check in the old order wins.
	p := PluginBlock{Name: "ok", Version: "1.0.0", APIVersion: APIVersionV1,
		Publisher: "", Description: "", DisplayName: strings.Repeat("a", maxDisplayNameLen+1)}
	assertErrPrefix(t, validatePluginBlock(&p), "[plugin].publisher: required")
	p.Publisher = strings.Repeat("a", maxPublisherLen+1)
	p.Description = "d"
	assertErrPrefix(t, validatePluginBlock(&p), "[plugin].display_name: exceeds")
}

func TestValidateTrustBlock_ErrorText(t *testing.T) {
	cases := []struct {
		name string
		tb   TrustBlock
		want string
	}{
		{"tier bad", TrustBlock{Tier: "nope"}, `[trust].tier "nope": must be one of in-tree, community-signed, user-supplied`},
		{"signed no sig", TrustBlock{Tier: TierCommunitySigned}, "[trust].signature: required when tier=community-signed"},
		{"sig bad", TrustBlock{Tier: TierInTree, Signature: "http://x"}, `[trust].signature "http://x": must match cosign://… pattern`},
		{"user no ack", TrustBlock{Tier: TierUserSupplied}, "[trust].required_ack: must list at least one ack for tier=user-supplied"},
		{"ack unknown", TrustBlock{Tier: TierInTree, RequiredAck: []string{"bogus"}}, `[trust].required_ack: "bogus" is not a recognised ack`},
		{"ack dup", TrustBlock{Tier: TierInTree, RequiredAck: []string{"network-egress", "network-egress"}}, `[trust].required_ack: "network-egress" listed more than once`},
		{"ok", TrustBlock{Tier: TierInTree, RequiredAck: []string{"network-egress", "host-network"}}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tb := tc.tb
			assertErrPrefix(t, validateTrustBlock(&tb), tc.want)
		})
	}
}

func TestValidateRuntimeBlock_ErrorText(t *testing.T) {
	cases := []struct {
		name string
		rb   RuntimeBlock
		want string
	}{
		{"type bad", RuntimeBlock{Type: "vm"}, `[runtime].type "vm": must be one of in-tree, container, host-binary`},
		{"in-tree no module", RuntimeBlock{Type: RuntimeInTree}, "[runtime].module_path: required for type=in-tree"},
		{"container no image", RuntimeBlock{Type: RuntimeContainer}, "[runtime].image: required for type=container"},
		{"container low port", RuntimeBlock{Type: RuntimeContainer, Image: "i", Port: 80}, "[runtime].port 80: must be 1024-65535 for type=container"},
		{"container high port", RuntimeBlock{Type: RuntimeContainer, Image: "i", Port: 70000}, "[runtime].port 70000: must be 1024-65535 for type=container"},
		{"container ok", RuntimeBlock{Type: RuntimeContainer, Image: "i", Port: 8080}, ""},
		{"host no exe", RuntimeBlock{Type: RuntimeHostBinary}, "[runtime].executable: required for type=host-binary"},
		{"host port zero", RuntimeBlock{Type: RuntimeHostBinary, Executable: "x"}, ""},
		{"host low port", RuntimeBlock{Type: RuntimeHostBinary, Executable: "x", Port: 10}, "[runtime].port 10: must be 1024-65535 when set"},
		{"host high port", RuntimeBlock{Type: RuntimeHostBinary, Executable: "x", Port: 65536}, "[runtime].port 65536: must be 1024-65535 when set"},
		{"network bad", RuntimeBlock{Type: RuntimeInTree, ModulePath: "m", Network: "wan"}, `[runtime].network "wan": must be one of none, internal, host`},
		{"env secret", RuntimeBlock{Type: RuntimeInTree, ModulePath: "m", Env: map[string]any{"required": []string{"VULTURE_JWT_SECRET"}}}, `[runtime].env.required: "VULTURE_JWT_SECRET" is a protected backend secret`},
		{"ok", RuntimeBlock{Type: RuntimeInTree, ModulePath: "m", Network: "none"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rb := tc.rb
			assertErrPrefix(t, validateRuntimeBlock(&rb), tc.want)
		})
	}
}

func TestValidateCapability_ErrorText(t *testing.T) {
	cases := []struct {
		name string
		c    Capability
		want string
	}{
		{"phase bad", Capability{Phase: "x"}, `phase "x": must be one of scan, discover, prove, validate`},
		{"no emits", Capability{Phase: PhaseScan}, "emits: at least one event required"},
		{"emit bad", Capability{Phase: PhaseScan, Emits: []string{"finding", "zzz"}}, `emits "zzz": not a recognised event name`},
		{"missing required", Capability{Phase: PhaseScan, Emits: []string{"result"}}, `emits: phase=scan requires "finding" in emits`},
		{"lang bad", Capability{Phase: PhaseScan, Emits: []string{"finding"}, Languages: []string{"cobol"}}, `languages "cobol": not a recognised language`},
		{"cwe bad", Capability{Phase: PhaseScan, Emits: []string{"finding"}, MatchesCWE: []string{"CWE-x"}}, `matches_cwe "CWE-x": must match CWE-\d{1,5}`},
		{"ok", Capability{Phase: PhaseScan, Emits: []string{"finding"}, Languages: []string{"go"}, MatchesCWE: []string{"CWE-79"}}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.c
			assertErrPrefix(t, validateCapability(&c), tc.want)
		})
	}
}

func TestValidateRuntimeType_UnknownTypeIsNoOp(t *testing.T) {
	// validateRuntimeBlock rejects unknown types first; the per-type step
	// itself has nothing to check for them.
	if err := validateRuntimeType(&RuntimeBlock{Type: "vm"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

// assertErrPrefix checks err is nil when want is empty, else that the
// error text starts with want.
func assertErrPrefix(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return
	}
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("got %v, want prefix %q", err, want)
	}
}
