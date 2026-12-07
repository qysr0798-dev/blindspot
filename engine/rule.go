// Package main — BLINDSPOT detection engine.
// Evaluates normalized Sigma rules (JSON form produced by the API) against events.
// Standard library only, so it builds fully offline.
package main

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

// FieldMatch is one "Field|mod1|mod2: [values]" entry of a Sigma selection.
// A nil value means "field is null / absent".
type FieldMatch struct {
	Field  string    `json:"field"`
	Mods   []string  `json:"mods"`
	Values []*string `json:"values"`
}

// Selection is a Sigma search identifier: either OR-of-AND groups of field
// matches, or a keyword list.
type Selection struct {
	Groups   [][]FieldMatch `json:"groups"`
	Keywords []string       `json:"keywords"`
	KwMods   []string       `json:"kw_mods"`
}

// Rule is the normalized rule the engine evaluates.
type Rule struct {
	Selections map[string]Selection `json:"selections"`
	Condition  string               `json:"condition"`
}

// ---------- compiled form ----------

type matcher func(ev map[string]any) bool

type compiledField struct {
	field    string
	all      bool
	exists   *bool
	tests    []func(string) bool
	nulls    bool     // a nil value is present → match when field absent
	fieldref []string // |fieldref: compare with other fields of the same event
	refOp    string
}

type CompiledRule struct {
	sels map[string]matcher
	cond node
}

var knownMods = map[string]bool{
	"contains": true, "startswith": true, "endswith": true, "re": true, "i": true, "m": true, "s": true,
	"all": true, "cased": true, "exists": true, "windash": true, "cidr": true, "fieldref": true,
	"base64": true, "base64offset": true, "wide": true, "utf16le": true, "utf16be": true, "utf16": true,
	"lt": true, "lte": true, "gt": true, "gte": true,
}

func encUTF16(s string, bigEndian, bom bool) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 0, 2*len(u)+2)
	if bom {
		b = append(b, 0xFF, 0xFE)
	}
	for _, c := range u {
		if bigEndian {
			b = binary.BigEndian.AppendUint16(b, c)
		} else {
			b = binary.LittleEndian.AppendUint16(b, c)
		}
	}
	return string(b)
}

// escapeLit protects a computed literal from wildcard interpretation.
func escapeLit(s string) string {
	r := strings.NewReplacer("\\", "\\\\", "*", "\\*", "?", "\\?")
	return r.Replace(s)
}

// base64Offsets returns the three offset-independent base64 fragments of v (Sigma |base64offset).
func base64Offsets(v string) []string {
	out := []string{}
	starts := []int{0, 2, 3}
	ends := []int{0, 3, 2}
	for i := 0; i < 3; i++ {
		enc := base64.StdEncoding.EncodeToString(append(make([]byte, i), []byte(v)...))
		st := starts[i]
		en := len(enc) - ends[(len(v)+i)%3]
		if st < en {
			out = append(out, enc[st:en])
		}
	}
	return out
}

// transformValue applies value modifiers in the order written.
func transformValue(mods []string, v string) []string {
	enc := false
	for _, m := range mods {
		switch m {
		case "base64", "base64offset", "wide", "utf16le", "utf16be", "utf16":
			enc = true
		}
	}
	if enc {
		v = unescape(v)
	}
	vals := []string{v}
	for _, m := range mods {
		var next []string
		for _, x := range vals {
			switch m {
			case "windash":
				next = append(next, windashVariants(x)...)
			case "wide", "utf16le":
				next = append(next, encUTF16(x, false, false))
			case "utf16be":
				next = append(next, encUTF16(x, true, false))
			case "utf16":
				next = append(next, encUTF16(x, false, true))
			case "base64":
				next = append(next, escapeLit(base64.StdEncoding.EncodeToString([]byte(x))))
			case "base64offset":
				for _, y := range base64Offsets(x) {
					next = append(next, escapeLit(y))
				}
			default:
				next = append(next, x)
			}
		}
		vals = next
	}
	return vals
}

func hasMod(mods []string, m string) bool {
	for _, x := range mods {
		if x == m {
			return true
		}
	}
	return false
}

// windashVariants expands a leading "-" option into the dash characters
// Windows command lines accept.
func windashVariants(v string) []string {
	out := []string{v}
	if strings.Contains(v, "-") {
		for _, d := range []string{"/", "–", "—", "―"} {
			out = append(out, strings.ReplaceAll(v, "-", d))
		}
	}
	return out
}

func buildTest(mods []string, val string) (func(string) bool, error) {
	cased := hasMod(mods, "cased")
	if hasMod(mods, "cidr") {
		_, nw, err := net.ParseCIDR(val)
		if err != nil {
			return nil, fmt.Errorf("bad CIDR %q", val)
		}
		return func(s string) bool {
			ip := net.ParseIP(strings.TrimSpace(s))
			return ip != nil && nw.Contains(ip)
		}, nil
	}
	if hasMod(mods, "re") {
		pat := val
		flags := ""
		for _, f := range []string{"i", "m", "s"} {
			if hasMod(mods, f) {
				flags += f
			}
		}
		if flags != "" {
			pat = "(?" + flags + ")" + pat
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("bad regex %q: %v", val, err)
		}
		return re.MatchString, nil
	}
	for _, op := range []string{"lt", "lte", "gt", "gte"} {
		if hasMod(mods, op) {
			n, err := strconv.ParseFloat(val, 64)
			if err != nil {
				return nil, fmt.Errorf("modifier %s needs a number, got %q", op, val)
			}
			o := op
			return func(s string) bool {
				x, err := strconv.ParseFloat(s, 64)
				if err != nil {
					return false
				}
				switch o {
				case "lt":
					return x < n
				case "lte":
					return x <= n
				case "gt":
					return x > n
				default:
					return x >= n
				}
			}, nil
		}
	}
	toks, hasWild := sigmaTokens(val)
	if !hasWild {
		lit := ""
		for _, t := range toks {
			lit += t.lit
		}
		want := lit
		if !cased {
			want = strings.ToLower(lit)
		}
		norm := func(s string) string {
			if cased {
				return s
			}
			return strings.ToLower(s)
		}
		switch {
		case hasMod(mods, "contains"):
			return func(s string) bool { return strings.Contains(norm(s), want) }, nil
		case hasMod(mods, "startswith"):
			return func(s string) bool { return strings.HasPrefix(norm(s), want) }, nil
		case hasMod(mods, "endswith"):
			return func(s string) bool { return strings.HasSuffix(norm(s), want) }, nil
		default:
			return func(s string) bool { return norm(s) == want }, nil
		}
	}
	lead, trail := "", ""
	switch {
	case hasMod(mods, "contains"):
		lead, trail = ".*", ".*"
	case hasMod(mods, "startswith"):
		trail = ".*"
	case hasMod(mods, "endswith"):
		lead = ".*"
	}
	var b strings.Builder
	b.WriteString("(?s)")
	if !cased {
		b.WriteString("(?i)")
	}
	b.WriteString("^" + lead)
	for _, t := range toks {
		switch t.wild {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(t.lit))
		}
	}
	b.WriteString(trail + "$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil, err
	}
	return re.MatchString, nil
}

type sigmaTok struct {
	lit  string
	wild rune
}

// sigmaTokens splits a Sigma value into literals and wildcards. Sigma escaping:
// \\ is a backslash, \* and \? are literal; any other backslash is literal.
func sigmaTokens(v string) ([]sigmaTok, bool) {
	var toks []sigmaTok
	var cur strings.Builder
	wild := false
	rs := []rune(v)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		if r == '\\' && i+1 < len(rs) && (rs[i+1] == '*' || rs[i+1] == '?' || rs[i+1] == '\\') {
			cur.WriteRune(rs[i+1])
			i++
			continue
		}
		if r == '*' || r == '?' {
			if cur.Len() > 0 {
				toks = append(toks, sigmaTok{lit: cur.String()})
				cur.Reset()
			}
			toks = append(toks, sigmaTok{wild: r})
			wild = true
			continue
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		toks = append(toks, sigmaTok{lit: cur.String()})
	}
	return toks, wild
}

// unescape returns the literal text of a Sigma value (used before encoding modifiers).
func unescape(v string) string {
	toks, _ := sigmaTokens(v)
	var b strings.Builder
	for _, t := range toks {
		if t.wild != 0 {
			b.WriteRune(t.wild)
		} else {
			b.WriteString(t.lit)
		}
	}
	return b.String()
}

func compileField(fm FieldMatch) (*compiledField, error) {
	for _, m := range fm.Mods {
		if !knownMods[m] {
			return nil, fmt.Errorf("unsupported modifier %q on field %s", m, fm.Field)
		}
	}
	cf := &compiledField{field: fm.Field, all: hasMod(fm.Mods, "all")}
	if hasMod(fm.Mods, "fieldref") {
		for _, v := range fm.Values {
			if v != nil {
				cf.fieldref = append(cf.fieldref, *v)
			}
		}
		cf.refOp = "equals"
		for _, op := range []string{"contains", "startswith", "endswith"} {
			if hasMod(fm.Mods, op) {
				cf.refOp = op
			}
		}
		if len(cf.fieldref) == 0 {
			return nil, fmt.Errorf("fieldref on %s has no field", fm.Field)
		}
		return cf, nil
	}
	if hasMod(fm.Mods, "exists") {
		want := len(fm.Values) == 0 || fm.Values[0] == nil || strings.ToLower(*fm.Values[0]) == "true"
		cf.exists = &want
		return cf, nil
	}
	for _, v := range fm.Values {
		if v == nil {
			cf.nulls = true
			continue
		}
		vals := transformValue(fm.Mods, *v)
		var group []func(string) bool
		for _, vv := range vals {
			t, err := buildTest(fm.Mods, vv)
			if err != nil {
				return nil, err
			}
			group = append(group, t)
		}
		// windash variants of one value are OR-ed together.
		g := group
		cf.tests = append(cf.tests, func(s string) bool {
			for _, f := range g {
				if f(s) {
					return true
				}
			}
			return false
		})
	}
	if len(cf.tests) == 0 && !cf.nulls {
		return nil, fmt.Errorf("field %s has no values", fm.Field)
	}
	return cf, nil
}

func (cf *compiledField) match(ev map[string]any) bool {
	vals, present := lookup(ev, cf.field)
	if cf.fieldref != nil {
		if !present {
			return false
		}
		check := func(ref string) bool {
			rv, ok := lookup(ev, ref)
			if !ok {
				return false
			}
			for _, a := range vals {
				for _, b := range rv {
					a2, b2 := strings.ToLower(a), strings.ToLower(b)
					switch cf.refOp {
					case "contains":
						if strings.Contains(a2, b2) {
							return true
						}
					case "startswith":
						if strings.HasPrefix(a2, b2) {
							return true
						}
					case "endswith":
						if strings.HasSuffix(a2, b2) {
							return true
						}
					default:
						if a2 == b2 {
							return true
						}
					}
				}
			}
			return false
		}
		for _, ref := range cf.fieldref {
			ok := check(ref)
			if cf.all && !ok {
				return false
			}
			if !cf.all && ok {
				return true
			}
		}
		return cf.all
	}
	if cf.exists != nil {
		return present == *cf.exists
	}
	if !present {
		return cf.nulls
	}
	if cf.all {
		for _, t := range cf.tests {
			ok := false
			for _, s := range vals {
				if t(s) {
					ok = true
					break
				}
			}
			if !ok {
				return false
			}
		}
		return len(cf.tests) > 0
	}
	for _, t := range cf.tests {
		for _, s := range vals {
			if t(s) {
				return true
			}
		}
	}
	return false
}

func compileSelection(name string, s Selection) (matcher, error) {
	if len(s.Keywords) > 0 {
		var tests []func(string) bool
		mods := s.KwMods
		if !hasMod(mods, "contains") && !hasMod(mods, "re") && !hasMod(mods, "startswith") && !hasMod(mods, "endswith") {
			mods = append(append([]string{}, mods...), "contains")
		}
		for _, k := range s.Keywords {
			t, err := buildTest(mods, k)
			if err != nil {
				return nil, fmt.Errorf("selection %s: %v", name, err)
			}
			tests = append(tests, t)
		}
		kwAll := hasMod(s.KwMods, "all")
		return func(ev map[string]any) bool {
			strs := allStrings(ev)
			if kwAll {
				for _, t := range tests {
					ok := false
					for _, s := range strs {
						if t(s) {
							ok = true
							break
						}
					}
					if !ok {
						return false
					}
				}
				return true
			}
			for _, t := range tests {
				for _, s := range strs {
					if t(s) {
						return true
					}
				}
			}
			return false
		}, nil
	}
	if len(s.Groups) == 0 {
		return nil, fmt.Errorf("selection %s is empty", name)
	}
	var groups [][]*compiledField
	for _, g := range s.Groups {
		var cg []*compiledField
		for _, fm := range g {
			cf, err := compileField(fm)
			if err != nil {
				return nil, fmt.Errorf("selection %s: %v", name, err)
			}
			cg = append(cg, cf)
		}
		groups = append(groups, cg)
	}
	return func(ev map[string]any) bool {
		for _, g := range groups {
			ok := true
			for _, cf := range g {
				if !cf.match(ev) {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
		return false
	}, nil
}

// Compile validates and compiles a rule.
func Compile(r Rule) (*CompiledRule, error) {
	if len(r.Selections) == 0 {
		return nil, fmt.Errorf("rule has no selections")
	}
	cr := &CompiledRule{sels: map[string]matcher{}}
	for name, s := range r.Selections {
		m, err := compileSelection(name, s)
		if err != nil {
			return nil, err
		}
		cr.sels[name] = m
	}
	names := make([]string, 0, len(r.Selections))
	for n := range r.Selections {
		names = append(names, n)
	}
	n, err := ParseCondition(r.Condition, names)
	if err != nil {
		return nil, err
	}
	cr.cond = n
	return cr, nil
}

// Match evaluates the rule against one event.
func (cr *CompiledRule) Match(ev map[string]any) bool {
	cache := map[string]bool{}
	return cr.cond.eval(func(name string) bool {
		if v, ok := cache[name]; ok {
			return v
		}
		v := cr.sels[name](ev)
		cache[name] = v
		return v
	})
}

// ---------- event helpers ----------

func toStrings(v any) ([]string, bool) {
	switch t := v.(type) {
	case nil:
		return nil, false
	case string:
		return []string{t}, true
	case float64:
		return []string{strconv.FormatFloat(t, 'f', -1, 64)}, true
	case bool:
		return []string{strconv.FormatBool(t)}, true
	case []any:
		var out []string
		for _, x := range t {
			s, ok := toStrings(x)
			if ok {
				out = append(out, s...)
			}
		}
		return out, len(out) > 0
	default:
		return []string{fmt.Sprint(t)}, true
	}
}

func lookup(ev map[string]any, field string) ([]string, bool) {
	if v, ok := ev[field]; ok {
		return toStrings(v)
	}
	if strings.Contains(field, ".") {
		var cur any = ev
		for _, part := range strings.Split(field, ".") {
			m, ok := cur.(map[string]any)
			if !ok {
				return nil, false
			}
			cur, ok = m[part]
			if !ok {
				return nil, false
			}
		}
		return toStrings(cur)
	}
	return nil, false
}

func allStrings(v any) []string {
	var out []string
	switch t := v.(type) {
	case map[string]any:
		for _, x := range t {
			out = append(out, allStrings(x)...)
		}
	case []any:
		for _, x := range t {
			out = append(out, allStrings(x)...)
		}
	default:
		if s, ok := toStrings(t); ok {
			out = append(out, s...)
		}
	}
	return out
}
