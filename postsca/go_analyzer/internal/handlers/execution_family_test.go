package handlers

import (
	"runtime"
	"runtime/debug"
	"slices"
	"testing"
)

func TestLinkedModuleOwnership(t *testing.T) {
	info := &debug.BuildInfo{GoVersion: runtime.Version(), Path: "example.com/tool/cmd",
		Main: debug.Module{Path: "example.com/tool"},
		Deps: []*debug.Module{{Path: "example.com/lib/child", Version: "v1.2.0"}}}
	owners := func() []string { return imageModules(info, "example.com/tool/cmd", "example.com/tool") }
	if !slices.Equal(owners(), []string{"example.com/lib/child", "example.com/tool"}) {
		t.Fatal("expected the exact module owners of the selected executable")
	}
	info.Deps[0].Replace = &debug.Module{Path: "../other"}
	if owners() != nil {
		t.Fatal("unverified replacement accepted")
	}
	info.Deps[0].Replace = nil
	info.Path = "example.com/other/cmd"
	if owners() != nil {
		t.Fatal("different executable accepted")
	}
}

func TestFamilyAbsenceRequiresBothInventoriesAndExactPackage(t *testing.T) {
	model := executionFamily{pkg: "example.com/fixture", symbols: []string{"(*T).Run"}}
	unrelated := &executableInventory{names: map[string]bool{"main.main": true, "runtime.main": true, "vendor/example.com/fixture.(*T).Run": true}}
	live := &executableInventory{names: map[string]bool{"main.main": true, "runtime.main": true, "example.com/fixture.(*T).Run-fm": true}}
	if !familyAbsent(model, []*executableInventory{unrelated, unrelated}) {
		t.Fatal("an independently vendored copy cannot veto the target implementation")
	}
	for _, controls := range [][]*executableInventory{{unrelated}, {unrelated, nil}, {unrelated, {}}, {live, unrelated}, {unrelated, live}} {
		if familyAbsent(model, controls) {
			t.Fatal("missing inventory or retained function wrapper")
		}
	}
}

func TestFrameReaderDoesNotProveEndpointUse(t *testing.T) {
	const prefix = "golang.org/x/net/http2."
	for role, entry := range map[string]string{
		"http2_client": "(*ClientConn).readLoop",
		"http2_server": "(*serverConn).serve",
	} {
		family := executionFamilies[role]
		frames := &executableInventory{names: map[string]bool{
			"main.main": true, "runtime.main": true, prefix + "(*Framer).ReadFrame": true,
		}}
		live := &executableInventory{names: map[string]bool{
			"main.main": true, "runtime.main": true, prefix + entry: true,
		}}
		if !familyAbsent(family, []*executableInventory{frames, frames}) ||
			familyAbsent(family, []*executableInventory{frames, live}) ||
			familyAbsent(family, []*executableInventory{live, frames}) {
			t.Errorf("%s: endpoint absence must hold in both builds independently of the frame reader", role)
		}
	}
}
