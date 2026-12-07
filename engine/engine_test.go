package main

import (
	"encoding/json"
	"testing"
)

func sp(s string) *string { return &s }

func mustRule(t *testing.T, js string) *CompiledRule {
	t.Helper()
	var r Rule
	if err := json.Unmarshal([]byte(js), &r); err != nil {
		t.Fatal(err)
	}
	cr, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	return cr
}

func ev(js string) map[string]any {
	var m map[string]any
	_ = json.Unmarshal([]byte(js), &m)
	return m
}

func TestModifiersAndCase(t *testing.T) {
	cr := mustRule(t, `{"selections":{"sel":{"groups":[[
		{"field":"Image","mods":["endswith"],"values":["\\powershell.exe"]},
		{"field":"CommandLine","mods":["contains","windash"],"values":["-enc"]}]]}},
		"condition":"sel"}`)
	cases := map[string]bool{
		`{"Image":"C:\\Windows\\PowerShell.EXE","CommandLine":"powershell -EnC abc"}`: true,
		`{"Image":"C:\\Windows\\powershell.exe","CommandLine":"powershell /enc abc"}`: true,
		`{"Image":"C:\\Windows\\powershell.exe","CommandLine":"powershell -File x"}`:  false,
		`{"Image":"C:\\Windows\\cmd.exe","CommandLine":"-enc"}`:                       false,
		`{"CommandLine":"-enc"}`: false,
	}
	for e, want := range cases {
		if got := cr.Match(ev(e)); got != want {
			t.Errorf("%s: got %v want %v", e, got, want)
		}
	}
}

func TestConditionGrammar(t *testing.T) {
	cr := mustRule(t, `{"selections":{
		"sel_a":{"groups":[[{"field":"A","mods":[],"values":["1"]}]]},
		"sel_b":{"groups":[[{"field":"B","mods":[],"values":["1"]}]]},
		"filter":{"groups":[[{"field":"User","mods":["startswith"],"values":["svc_"]}]]}},
		"condition":"1 of sel_* and not filter"}`)
	if !cr.Match(ev(`{"A":"1","User":"bob"}`)) {
		t.Error("expected match")
	}
	if cr.Match(ev(`{"B":1,"User":"svc_backup"}`)) {
		t.Error("filter should exclude")
	}
	cr2 := mustRule(t, `{"selections":{
		"x":{"groups":[[{"field":"A","mods":[],"values":["1"]}]]},
		"y":{"groups":[[{"field":"B","mods":[],"values":["1"]}]]}},
		"condition":"all of them"}`)
	if cr2.Match(ev(`{"A":"1"}`)) || !cr2.Match(ev(`{"A":"1","B":"1"}`)) {
		t.Error("all of them broken")
	}
}

func TestAllNullExistsRegexNumeric(t *testing.T) {
	cr := mustRule(t, `{"selections":{"s":{"groups":[[
		{"field":"CommandLine","mods":["contains","all"],"values":["comsvcs","minidump"]},
		{"field":"Parent","mods":[],"values":[null]},
		{"field":"Port","mods":["gte"],"values":["1024"]},
		{"field":"Host","mods":["re"],"values":["^srv-[0-9]+$"]}]]}},"condition":"s"}`)
	if !cr.Match(ev(`{"CommandLine":"rundll32 comsvcs.dll MiniDump","Port":4444,"Host":"srv-12"}`)) {
		t.Error("expected match")
	}
	if cr.Match(ev(`{"CommandLine":"rundll32 comsvcs.dll","Port":4444,"Host":"srv-12"}`)) {
		t.Error("all modifier broken")
	}
	if cr.Match(ev(`{"CommandLine":"comsvcs minidump","Parent":"x","Port":4444,"Host":"srv-12"}`)) {
		t.Error("null check broken")
	}
	cr2 := mustRule(t, `{"selections":{"s":{"groups":[[{"field":"X","mods":["exists"],"values":["false"]}]]}},"condition":"s"}`)
	if !cr2.Match(ev(`{"Y":1}`)) || cr2.Match(ev(`{"X":1}`)) {
		t.Error("exists broken")
	}
}

func TestKeywordsWildcardNested(t *testing.T) {
	cr := mustRule(t, `{"selections":{
		"kw":{"keywords":["mimikatz"]},
		"w":{"groups":[[{"field":"proc.name","mods":[],"values":["*cert*.exe"]}]]}},
		"condition":"kw or w"}`)
	if !cr.Match(ev(`{"msg":"Invoke-Mimikatz loaded"}`)) {
		t.Error("keyword")
	}
	if !cr.Match(ev(`{"proc":{"name":"CertUtil.exe"}}`)) {
		t.Error("nested wildcard")
	}
	if cr.Match(ev(`{"proc":{"name":"notepad.exe"}}`)) {
		t.Error("false positive")
	}
}

func TestErrors(t *testing.T) {
	bad := []string{
		`{"selections":{"s":{"groups":[[{"field":"A","mods":["bogus"],"values":["1"]}]]}},"condition":"s"}`,
		`{"selections":{"s":{"groups":[[{"field":"A","mods":[],"values":["1"]}]]}},"condition":"s and missing"}`,
		`{"selections":{"s":{"groups":[[{"field":"A","mods":[],"values":["1"]}]]}},"condition":"(s"}`,
		`{"selections":{"s":{"groups":[[{"field":"A","mods":["re"],"values":["("]}]]}},"condition":"s"}`,
		`{"selections":{},"condition":"s"}`,
	}
	for _, b := range bad {
		var r Rule
		_ = json.Unmarshal([]byte(b), &r)
		if _, err := Compile(r); err == nil {
			t.Errorf("expected error for %s", b)
		}
	}
	// one broken rule must not break others
	resp := Evaluate(evalRequest{
		Rules: []evalRule{
			{ID: "bad", Rule: Rule{Condition: "x"}},
			{ID: "ok", Rule: Rule{Selections: map[string]Selection{"s": {Groups: [][]FieldMatch{{{Field: "A", Values: []*string{sp("1")}}}}}}, Condition: "s"}},
		},
		Events: []map[string]any{{"A": "1"}, {"A": "2"}},
	})
	if resp.Results[0].Error == "" || len(resp.Results[1].Matches) != 1 {
		t.Errorf("isolation broken: %+v", resp)
	}
}

func TestExtendedModifiers(t *testing.T) {
	// base64offset|contains on "IEX" must match all three alignments of base64 text containing it
	cr := mustRule(t, `{"selections":{"s":{"groups":[[{"field":"C","mods":["base64offset","contains"],"values":["Invoke-Mimikatz"]}]]}},"condition":"s"}`)
	for _, pre := range []string{"", "a", "ab"} {
		enc := base64Std(pre + "Invoke-Mimikatz -Dump")
		if !cr.Match(ev(`{"C":"powershell -e ` + enc + `"}`)) {
			t.Errorf("base64offset missed prefix %q (%s)", pre, enc)
		}
	}
	cr2 := mustRule(t, `{"selections":{"s":{"groups":[[{"field":"C","mods":["wide","base64offset","contains"],"values":["ping"]}]]}},"condition":"s"}`)
	if !cr2.Match(ev(`{"C":"-enc ` + base64Std(encUTF16("x ping y", false, false)) + `"}`)) {
		t.Error("wide|base64offset failed")
	}
	cr3 := mustRule(t, `{"selections":{"s":{"groups":[[{"field":"DestinationIp","mods":["cidr"],"values":["10.0.0.0/8","192.168.0.0/16"]}]]}},"condition":"not s"}`)
	if cr3.Match(ev(`{"DestinationIp":"10.2.3.4"}`)) || !cr3.Match(ev(`{"DestinationIp":"8.8.8.8"}`)) {
		t.Error("cidr")
	}
	cr4 := mustRule(t, `{"selections":{"s":{"groups":[[{"field":"TargetUserName","mods":["fieldref"],"values":["SubjectUserName"]}]]}},"condition":"s"}`)
	if !cr4.Match(ev(`{"TargetUserName":"Bob","SubjectUserName":"bob"}`)) || cr4.Match(ev(`{"TargetUserName":"a","SubjectUserName":"b"}`)) {
		t.Error("fieldref")
	}
	cr5 := mustRule(t, `{"selections":{"s":{"groups":[[{"field":"X","mods":["re","i"],"values":["^abc"]}]]}},"condition":"s"}`)
	if !cr5.Match(ev(`{"X":"ABCdef"}`)) {
		t.Error("re|i")
	}
}

func TestSigmaEscapes(t *testing.T) {
	// YAML '\\\\\?\\GLOBALROOT' arrives as \\\\\?\\GLOBALROOT → literal \\?\GLOBALROOT
	cr := mustRule(t, `{"selections":{"s":{"groups":[[{"field":"C","mods":["contains"],"values":["\\\\\\\\\\?\\\\GLOBALROOT"]}]]}},"condition":"s"}`)
	if !cr.Match(ev(`{"C":"copy \\\\?\\GLOBALROOT\\Device"}`)) {
		t.Error("escaped ? should be literal")
	}
	if cr.Match(ev(`{"C":"copy \\\\X\\GLOBALROOT"}`)) {
		t.Error("escaped ? must not act as wildcard")
	}
	w := mustRule(t, `{"selections":{"s":{"groups":[[{"field":"C","mods":[],"values":["a*c"]}]]}},"condition":"s"}`)
	if !w.Match(ev(`{"C":"abbbc"}`)) {
		t.Error("wildcard")
	}
	k := mustRule(t, `{"selections":{"s":{"keywords":["foo","bar"],"kw_mods":["all"]}},"condition":"s"}`)
	if k.Match(ev(`{"m":"foo"}`)) || !k.Match(ev(`{"m":"foo","n":"xbarx"}`)) {
		t.Error("keyword all")
	}
}
