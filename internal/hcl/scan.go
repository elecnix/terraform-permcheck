package hcl

import (
	"strconv"
	"strings"
)

// tokenKind classifies a token of a terraform file.
type tokenKind int

const (
	tokIdent tokenKind = iota
	tokString
	tokHeredoc
	tokNumber
	tokPunct
)

// token is one lexical element of a .tf file. A string or heredoc token
// carries its content without the delimiters.
type token struct {
	kind tokenKind
	text string
	line int
	// interp is set on a string or heredoc that holds a ${...} or %{...}
	// sequence. Such a value is a template, not a constant, so the evaluator
	// treats it as unknown.
	interp bool
}

// exprAttr is one top-level attribute of a block, with its expression as the
// tokens that make it up.
type exprAttr struct {
	name string
	toks []token
	text string // the expression rendered for a person
	line int
}

// bodyBlock is one block of a terraform file that matters to a check: a
// resource, a data source, an ephemeral resource, an action, a query list
// block, a variable, a module call, an import or a locals block.
type bodyBlock struct {
	kind  string // "resource", "data", "ephemeral", "action", "list", "variable", "module", "import" or "locals"
	typ   string // resource, data, ephemeral, action and list: the terraform type
	name  string // resource, data, ephemeral, action, list, variable and module: the label
	file  string
	line  int
	attrs []exprAttr // in the order they appear
	// blocks are the nested blocks of a body read by scanBodyNested, such as
	// the lifecycle block of a resource.
	blocks []*bodyBlock
	// actionRefs lists the actions a resource block's lifecycle action_trigger
	// blocks name, as "type.name".
	actionRefs []string
}

// attr returns the attribute called name.
func (b *bodyBlock) attr(name string) (exprAttr, bool) {
	for _, a := range b.attrs {
		if a.name == name {
			return a, true
		}
	}
	return exprAttr{}, false
}

// tokenize splits terraform source into tokens, dropping comments. Strings,
// heredocs and block comments are scanned whole, so a brace or a keyword
// inside one is never read as structure.
func tokenize(src string) []token {
	var toks []token
	line := 1
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '#' || (c == '/' && i+1 < len(src) && src[i+1] == '/'):
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			i += 2
			for i < len(src) {
				if src[i] == '\n' {
					line++
				}
				if src[i] == '*' && i+1 < len(src) && src[i+1] == '/' {
					i += 2
					break
				}
				i++
			}
		case c == '"':
			start := line
			var b strings.Builder
			interp := false
			i++
			for i < len(src) {
				ch := src[i]
				if ch == '\\' && i+1 < len(src) {
					b.WriteByte(src[i+1])
					i += 2
					continue
				}
				if ch == '\n' {
					line++
				}
				if ch == '"' {
					i++
					break
				}
				if (ch == '$' || ch == '%') && i+1 < len(src) && src[i+1] == '{' {
					interp = true
				}
				b.WriteByte(ch)
				i++
			}
			toks = append(toks, token{kind: tokString, text: b.String(), line: start, interp: interp})
		case c == '<' && i+1 < len(src) && src[i+1] == '<':
			tok, next, nextLine := scanHeredoc(src, i, line)
			if next < 0 {
				toks = append(toks, token{kind: tokPunct, text: "<", line: line})
				i++
				continue
			}
			toks = append(toks, tok)
			i, line = next, nextLine
		case isIdentStart(c):
			j := i
			for j < len(src) && isIdentChar(src[j]) {
				j++
			}
			toks = append(toks, token{kind: tokIdent, text: src[i:j], line: line})
			i = j
		case c >= '0' && c <= '9':
			j := i
			for j < len(src) && (isDigit(src[j]) || src[j] == '.' || src[j] == 'e' || src[j] == 'E') {
				j++
			}
			toks = append(toks, token{kind: tokNumber, text: src[i:j], line: line})
			i = j
		default:
			if i+1 < len(src) {
				switch two := src[i : i+2]; two {
				case "==", "!=", "<=", ">=", "&&", "||", "=>":
					toks = append(toks, token{kind: tokPunct, text: two, line: line})
					i += 2
					continue
				}
			}
			toks = append(toks, token{kind: tokPunct, text: string(c), line: line})
			i++
		}
	}
	return toks
}

// scanHeredoc reads a heredoc that starts at i, the first '<' of "<<", and
// returns the token, the index just past the closing marker, and the line
// number there. It returns a negative index when the text is not a heredoc.
func scanHeredoc(src string, i, line int) (token, int, int) {
	j := i + 2
	if j < len(src) && src[j] == '-' {
		j++
	}
	k := j
	for k < len(src) && isIdentChar(src[k]) {
		k++
	}
	marker := src[j:k]
	if marker == "" {
		return token{}, -1, line
	}
	for k < len(src) && src[k] != '\n' {
		k++
	}
	if k < len(src) {
		k++
		line++
	}
	var b strings.Builder
	interp := false
	for {
		end := strings.IndexByte(src[k:], '\n')
		var content string
		last := false
		if end < 0 {
			content = src[k:]
			last = true
		} else {
			content = src[k : k+end]
		}
		if strings.TrimSpace(content) == marker {
			return token{kind: tokHeredoc, text: b.String(), line: line, interp: interp}, k + end + 1, line + 1
		}
		if strings.Contains(content, "${") || strings.Contains(content, "%{") {
			interp = true
		}
		b.WriteString(content)
		b.WriteByte('\n')
		if last {
			return token{kind: tokHeredoc, text: b.String(), line: line, interp: interp}, len(src), line + 1
		}
		k += end + 1
		line++
	}
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentChar(c byte) bool {
	return isIdentStart(c) || isDigit(c) || c == '-'
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isPunct(t token, text string) bool { return t.kind == tokPunct && t.text == text }

// scanBlocks returns the top-level blocks of a file that matter to a check.
// Every other block, such as a provider or an output, is skipped whole.
func scanBlocks(file string, toks []token) []*bodyBlock {
	var out []*bodyBlock
	for i := 0; i < len(toks); {
		t := toks[i]
		if t.kind != tokIdent {
			i++
			continue
		}
		switch t.text {
		case "resource", "data", "ephemeral":
			labels, open, ok := blockLabels(toks, i+1, 2)
			if !ok {
				i++
				continue
			}
			attrs, actionRefs, next := scanResourceBody(toks, open)
			out = append(out, &bodyBlock{kind: t.text, typ: labels[0], name: labels[1], file: file, line: t.line, attrs: attrs, actionRefs: actionRefs})
			i = next
		case "action", "list":
			labels, open, ok := blockLabels(toks, i+1, 2)
			if !ok {
				i++
				continue
			}
			attrs, next := scanBody(toks, open)
			out = append(out, &bodyBlock{kind: t.text, typ: labels[0], name: labels[1], file: file, line: t.line, attrs: attrs})
			i = next
		case "variable", "module":
			labels, open, ok := blockLabels(toks, i+1, 1)
			if !ok {
				i++
				continue
			}
			attrs, next := scanBody(toks, open)
			name := ""
			if len(labels) == 1 {
				name = labels[0]
			}
			out = append(out, &bodyBlock{kind: t.text, name: name, file: file, line: t.line, attrs: attrs})
			i = next
		case "import":
			if i+1 < len(toks) && isPunct(toks[i+1], "{") {
				attrs, next := scanBody(toks, i+1)
				out = append(out, &bodyBlock{kind: "import", file: file, line: t.line, attrs: attrs})
				i = next
				continue
			}
			i++
		case "locals":
			if i+1 < len(toks) && isPunct(toks[i+1], "{") {
				attrs, next := scanBody(toks, i+1)
				out = append(out, &bodyBlock{kind: "locals", name: "locals", file: file, line: t.line, attrs: attrs})
				i = next
				continue
			}
			i++
		default:
			if open := blockOpen(toks, i); open >= 0 {
				_, next := scanBody(toks, open)
				i = next
				continue
			}
			i++
		}
	}
	return out
}

// blockLabels reads n string labels followed by an opening brace, starting
// at i. It returns the labels and the index of the brace.
func blockLabels(toks []token, i, n int) ([]string, int, bool) {
	labels := make([]string, 0, n)
	for k := 0; k < n; k++ {
		if i >= len(toks) || toks[i].kind != tokString || toks[i].interp {
			return nil, 0, false
		}
		labels = append(labels, toks[i].text)
		i++
	}
	if i >= len(toks) || !isPunct(toks[i], "{") {
		return nil, 0, false
	}
	return labels, i, true
}

// blockOpen reports the index of the opening brace of the block that starts
// at i, an identifier, when one starts there. A block is an identifier
// followed by zero, one or two labels and a brace. An attribute assignment
// is not a block.
func blockOpen(toks []token, i int) int {
	if i >= len(toks) || toks[i].kind != tokIdent {
		return -1
	}
	j := i + 1
	for labels := 0; labels < 3 && j < len(toks); labels++ {
		if toks[j].kind == tokString || toks[j].kind == tokIdent {
			j++
			continue
		}
		break
	}
	if j < len(toks) && isPunct(toks[j], "{") {
		return j
	}
	return -1
}

// scanBody reads the body whose opening brace is at toks[open]. It returns
// the body's top-level attributes and the index just past its closing brace.
// A nested block is skipped whole, so its attributes are not taken for the
// body's own.
func scanBody(toks []token, open int) ([]exprAttr, int) {
	attrs, _, next := scanBodyNested(toks, open)
	return attrs, next
}

// scanBodyNested is scanBody that also returns the body's nested blocks, each
// as a bodyBlock of its own kind with its own top-level attributes and its
// own nested blocks. It returns the top-level attributes, the nested blocks
// and the index just past the closing brace.
func scanBodyNested(toks []token, open int) ([]exprAttr, []*bodyBlock, int) {
	var attrs []exprAttr
	var blocks []*bodyBlock
	i := open + 1
	for i < len(toks) {
		if isPunct(toks[i], "}") {
			return attrs, blocks, i + 1
		}
		if toks[i].kind == tokIdent {
			if i+1 < len(toks) && isPunct(toks[i+1], "=") {
				expr, next := scanExpr(toks, i+2)
				attrs = append(attrs, exprAttr{name: toks[i].text, toks: expr, text: renderTokens(expr), line: toks[i].line})
				i = next
				continue
			}
			if nested := blockOpen(toks, i); nested >= 0 {
				childAttrs, childBlocks, next := scanBodyNested(toks, nested)
				blocks = append(blocks, &bodyBlock{kind: toks[i].text, line: toks[i].line, attrs: childAttrs, blocks: childBlocks})
				i = next
				continue
			}
		}
		i++
	}
	return attrs, blocks, i
}

// scanResourceBody is scanBody for a resource block that also collects the
// actions its lifecycle action_trigger blocks name, as "type.name".
func scanResourceBody(toks []token, open int) ([]exprAttr, []string, int) {
	attrs, blocks, next := scanBodyNested(toks, open)
	var refs []string
	for _, b := range blocks {
		if b.kind != "lifecycle" {
			continue
		}
		for _, trig := range b.blocks {
			if trig.kind != "action_trigger" {
				continue
			}
			a, ok := trig.attr("actions")
			if !ok {
				continue
			}
			refs = append(refs, actionReferences(a.toks)...)
		}
	}
	return attrs, refs, next
}

// actionReferences returns the actions an action_trigger actions expression
// names, as "type.name". It reads each traversal action.<type>.<name>, which
// terraform writes with a for_each or count key as action.<type>.<name>["k"] or
// action.<type>.<name>[0] and resolves to the same block.
func actionReferences(toks []token) []string {
	var refs []string
	for i := 0; i+4 < len(toks); i++ {
		if toks[i].kind != tokIdent || toks[i].text != "action" || !isPunct(toks[i+1], ".") || toks[i+2].kind != tokIdent || !isPunct(toks[i+3], ".") || toks[i+4].kind != tokIdent {
			continue
		}
		if i > 0 && isPunct(toks[i-1], ".") {
			continue
		}
		refs = append(refs, toks[i+2].text+"."+toks[i+4].text)
		i += 4
	}
	return refs
}

// scanExpr reads the expression that starts at i. It ends at the closing
// brace of the enclosing body, or at the start of the next attribute or
// nested block when that starts on a later line. Brackets, parentheses and
// object braces keep an expression open across lines.
func scanExpr(toks []token, i int) ([]token, int) {
	start := i
	depth := 0
	lastLine := -1
	for i < len(toks) {
		t := toks[i]
		if depth == 0 && i > start {
			if isPunct(t, "}") {
				break
			}
			if t.kind == tokIdent && t.line > lastLine && i+1 < len(toks) {
				if n := toks[i+1]; n.kind == tokPunct && (n.text == "=" || n.text == "{") {
					break
				}
			}
		}
		switch {
		case isPunct(t, "("), isPunct(t, "["), isPunct(t, "{"):
			depth++
		case isPunct(t, ")"), isPunct(t, "]"), isPunct(t, "}"):
			if depth > 0 {
				depth--
			}
		}
		lastLine = t.line
		i++
	}
	return toks[start:i], i
}

// renderTokens renders an expression for a person. It keeps the operators and
// the structure, and quotes a string, but it is a label, not source code to
// parse again.
func renderTokens(toks []token) string {
	var b strings.Builder
	prev := ""
	for _, t := range toks {
		s := t.text
		switch t.kind {
		case tokString:
			s = strconv.Quote(t.text)
		case tokHeredoc:
			s = strconv.Quote(strings.TrimSuffix(t.text, "\n"))
		}
		if b.Len() > 0 && !tightBefore(s) && !tightAfter(prev) {
			b.WriteByte(' ')
		}
		b.WriteString(s)
		prev = s
	}
	return b.String()
}

// tightBefore reports whether s binds to what precedes it without a space.
func tightBefore(s string) bool {
	switch s {
	case ",", ")", "]", "}", ".", "(":
		return true
	}
	return false
}

// tightAfter reports whether s binds to what follows it without a space.
func tightAfter(s string) bool {
	switch s {
	case "(", "[", ".":
		return true
	}
	return false
}

// importTarget reads the resource address an import block's to attribute
// names: a traversal of a resource type, a name and an optional count or
// for_each index, such as aws_s3_bucket.logs or aws_s3_bucket.logs[0]. The
// name keeps the index as terraform addresses it. It reports false for any
// other expression, since the block then names no resource type.
func importTarget(b *bodyBlock) (typ, name string, ok bool) {
	to, ok := b.attr("to")
	if !ok {
		return "", "", false
	}
	toks := to.toks
	if len(toks) < 3 || toks[0].kind != tokIdent || !isPunct(toks[1], ".") || toks[2].kind != tokIdent {
		return "", "", false
	}
	typ, name = toks[0].text, toks[2].text
	rest := toks[3:]
	if len(rest) == 0 {
		return typ, name, true
	}
	if len(rest) != 3 || !isPunct(rest[0], "[") || !isPunct(rest[2], "]") {
		return "", "", false
	}
	switch key := rest[1]; {
	case key.kind == tokNumber:
		return typ, name + "[" + key.text + "]", true
	case key.kind == tokString && !key.interp:
		return typ, name + "[" + strconv.Quote(key.text) + "]", true
	}
	return "", "", false
}

// literalString returns the value of an attribute that is a single string
// with no template sequence.
func literalString(a exprAttr) (string, bool) {
	if len(a.toks) == 1 && a.toks[0].kind == tokString && !a.toks[0].interp {
		return a.toks[0].text, true
	}
	return "", false
}
