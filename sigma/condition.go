package sigma

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

// ParseCondition parses a Sigma condition string against compiled selections.
//
//	expr   := term ("or" term)*
//	term   := factor ("and" factor)*
//	factor := "not" factor | "(" expr ")" | ("1"|"all") "of" (pattern|"them") | IDENT
func ParseCondition(cond string, sels map[string]Node) (Node, error) {
	if strings.Contains(cond, "|") {
		return nil, fmt.Errorf("condition %q: aggregation not supported", cond)
	}
	cond = strings.NewReplacer("(", " ( ", ")", " ) ").Replace(cond)
	p := &condParser{toks: strings.Fields(cond), sels: sels}
	n, err := p.expr()
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.toks) {
		return nil, fmt.Errorf("unexpected %q in condition", p.toks[p.pos])
	}
	return n, nil
}

type condParser struct {
	toks []string
	pos  int
	sels map[string]Node
}

func (p *condParser) peekKw(kw string) bool {
	return p.pos < len(p.toks) && strings.EqualFold(p.toks[p.pos], kw)
}

func (p *condParser) next() (string, error) {
	if p.pos >= len(p.toks) {
		return "", fmt.Errorf("unexpected end of condition")
	}
	p.pos++
	return p.toks[p.pos-1], nil
}

func (p *condParser) expr() (Node, error) {
	return p.chain("or", p.term, func(ns []Node) Node { return Or(ns) })
}

func (p *condParser) term() (Node, error) {
	return p.chain("and", p.factor, func(ns []Node) Node { return And(ns) })
}

func (p *condParser) chain(kw string, sub func() (Node, error), wrap func([]Node) Node) (Node, error) {
	var nodes []Node
	for {
		n, err := sub()
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
		if !p.peekKw(kw) {
			break
		}
		p.pos++
	}
	return single(nodes, wrap), nil
}

func single(nodes []Node, wrap func([]Node) Node) Node {
	if len(nodes) == 1 {
		return nodes[0]
	}
	return wrap(nodes)
}

func (p *condParser) factor() (Node, error) {
	tok, err := p.next()
	if err != nil {
		return nil, err
	}
	switch {
	case strings.EqualFold(tok, "not"):
		n, err := p.factor()
		if err != nil {
			return nil, err
		}
		return Not{n}, nil
	case tok == "(":
		n, err := p.expr()
		if err != nil {
			return nil, err
		}
		if t, err := p.next(); err != nil || t != ")" {
			return nil, fmt.Errorf("missing ) in condition")
		}
		return n, nil
	case p.peekKw("of"):
		return p.quantifier(tok)
	case tok == ")":
		return nil, fmt.Errorf("unexpected ) in condition")
	}
	n, ok := p.sels[tok]
	if !ok {
		return nil, fmt.Errorf("unknown selection %q", tok)
	}
	return n, nil
}

func (p *condParser) quantifier(count string) (Node, error) {
	p.pos++ // "of"
	pattern, err := p.next()
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(pattern, "them") {
		pattern = "*"
	}
	names := make([]string, 0, len(p.sels))
	for name := range p.sels {
		if ok, _ := path.Match(pattern, name); ok {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no selection matches %q", pattern)
	}
	sort.Strings(names)
	nodes := make([]Node, len(names))
	for i, name := range names {
		nodes[i] = p.sels[name]
	}
	switch {
	case count == "1":
		return single(nodes, func(ns []Node) Node { return Or(ns) }), nil
	case strings.EqualFold(count, "all"):
		return single(nodes, func(ns []Node) Node { return And(ns) }), nil
	}
	return nil, fmt.Errorf("unsupported quantifier %q (only 1 or all)", count)
}
