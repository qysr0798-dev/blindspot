package main

import (
	"fmt"
	"path"
	"strings"
	"unicode"
)

// node is a boolean expression over selection names.
type node interface {
	eval(sel func(string) bool) bool
}

type orNode struct{ kids []node }
type andNode struct{ kids []node }
type notNode struct{ kid node }
type refNode struct{ name string }
type quantNode struct {
	all   bool
	names []string
}

func (n orNode) eval(s func(string) bool) bool {
	for _, k := range n.kids {
		if k.eval(s) {
			return true
		}
	}
	return false
}
func (n andNode) eval(s func(string) bool) bool {
	for _, k := range n.kids {
		if !k.eval(s) {
			return false
		}
	}
	return true
}
func (n notNode) eval(s func(string) bool) bool { return !n.kid.eval(s) }
func (n refNode) eval(s func(string) bool) bool { return s(n.name) }
func (n quantNode) eval(s func(string) bool) bool {
	if n.all {
		for _, x := range n.names {
			if !s(x) {
				return false
			}
		}
		return true
	}
	for _, x := range n.names {
		if s(x) {
			return true
		}
	}
	return false
}

func tokenize(c string) []string {
	var toks []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for _, r := range c {
		switch {
		case r == '(' || r == ')':
			flush()
			toks = append(toks, string(r))
		case unicode.IsSpace(r):
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return toks
}

type parser struct {
	toks  []string
	pos   int
	names []string
}

func (p *parser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}
func (p *parser) next() string { t := p.peek(); p.pos++; return t }

// ParseCondition parses a Sigma condition string.
func ParseCondition(c string, names []string) (node, error) {
	c = strings.TrimSpace(c)
	if c == "" {
		return nil, fmt.Errorf("empty condition")
	}
	p := &parser{toks: tokenize(c), names: names}
	n, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("unexpected token %q in condition", p.peek())
	}
	return n, nil
}

func (p *parser) parseOr() (node, error) {
	l, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	kids := []node{l}
	for strings.EqualFold(p.peek(), "or") {
		p.next()
		r, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		kids = append(kids, r)
	}
	if len(kids) == 1 {
		return l, nil
	}
	return orNode{kids}, nil
}

func (p *parser) parseAnd() (node, error) {
	l, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	kids := []node{l}
	for strings.EqualFold(p.peek(), "and") {
		p.next()
		r, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		kids = append(kids, r)
	}
	if len(kids) == 1 {
		return l, nil
	}
	return andNode{kids}, nil
}

func (p *parser) parseNot() (node, error) {
	if strings.EqualFold(p.peek(), "not") {
		p.next()
		k, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return notNode{k}, nil
	}
	return p.parsePrimary()
}

func (p *parser) parsePrimary() (node, error) {
	t := p.next()
	switch {
	case t == "":
		return nil, fmt.Errorf("condition ended unexpectedly")
	case t == "(":
		n, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.next() != ")" {
			return nil, fmt.Errorf("missing closing parenthesis")
		}
		return n, nil
	case t == ")":
		return nil, fmt.Errorf("unexpected ')'")
	case t == "1" || strings.EqualFold(t, "all") || strings.EqualFold(t, "any"):
		if !strings.EqualFold(p.next(), "of") {
			return nil, fmt.Errorf("expected 'of' after %q", t)
		}
		target := p.next()
		if target == "" {
			return nil, fmt.Errorf("missing target after 'of'")
		}
		var matched []string
		for _, n := range p.names {
			if strings.EqualFold(target, "them") {
				if !strings.HasPrefix(n, "_") {
					matched = append(matched, n)
				}
				continue
			}
			if ok, _ := path.Match(target, n); ok {
				matched = append(matched, n)
			}
		}
		if len(matched) == 0 {
			return nil, fmt.Errorf("'%s of %s' matches no selection", t, target)
		}
		return quantNode{all: strings.EqualFold(t, "all"), names: matched}, nil
	default:
		for _, n := range p.names {
			if n == t {
				return refNode{t}, nil
			}
		}
		return nil, fmt.Errorf("condition references unknown selection %q", t)
	}
}
