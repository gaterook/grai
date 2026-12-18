package gpp

import "testing"

func TestVerifyLoadedConnectorContract(t *testing.T) {
	read := ToolDefinition{Name: "read", DefaultMode: ModeReadOnly, ProdDefaultMode: ModeApproval}
	write := ToolDefinition{Name: "write", DefaultMode: ModeApproval}
	hashes := make(map[string]string)
	for _, d := range []ToolDefinition{read, write} {
		h, err := PublishedDefinitionHash(d)
		if err != nil {
			t.Fatal(err)
		}
		hashes[d.Name] = h
	}
	spec := HostSpec{TypeToolHashes: map[string]map[string]string{"db": hashes}}
	verify := func(list ...ToolDefinition) error {
		return verifyLoadedTools(LoadedResult{Type: "db", Tools: list}, spec)
	}
	if err := verify(write, read); err != nil {
		t.Fatal(err)
	}
	mode, risk := read, read
	mode.ProdDefaultMode = ModeBypass
	risk.Risk.PrivateData = true
	for name, list := range map[string][]ToolDefinition{
		"missing": {read}, "extra": {read, write, read}, "duplicate": {read, read},
		"policy": {mode, write}, "risk": {risk, write}, "unknown": {read, {Name: "other"}},
	} {
		if verify(list...) == nil {
			t.Errorf("accepted %s tool contract", name)
		}
	}
}
