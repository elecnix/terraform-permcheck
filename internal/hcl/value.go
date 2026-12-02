package hcl

import (
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// kind is the kind of a terraform value the evaluator knows.
type kind int

const (
	kUnknown kind = iota
	kNull
	kBool
	kNumber
	kString
	kList
	kObject
)

// value is what the evaluator knows about a terraform expression's result.
// The zero value is unknown, which is the answer whenever the expression
// reads something the files do not show, such as a resource attribute or a
// computed value.
type value struct {
	kind kind
	b    bool
	num  float64
	str  string
	// length is the number of items of a list or keys of an object, or -1
	// when the evaluator does not know it.
	length int
	// nonEmpty is set when the collection is known to hold at least one
	// item even though its length is unknown.
	nonEmpty bool
	items    []value          // list items, when known
	entries  map[string]value // object entries, when known
}

func unknownValue() value { return value{kind: kUnknown} }

func nullValue() value { return value{kind: kNull} }

func boolValue(b bool) value { return value{kind: kBool, b: b} }

func numberValue(n float64) value { return value{kind: kNumber, num: n} }

func stringValue(s string) value { return value{kind: kString, str: s} }

func listValue(items []value) value {
	return value{kind: kList, length: len(items), items: items}
}

func emptyObject() value {
	return value{kind: kObject, length: 0, entries: map[string]value{}}
}

func unknownList() value   { return value{kind: kList, length: -1} }
func unknownObject() value { return value{kind: kObject, length: -1} }

// empty reports whether the value is a collection that holds no item. It
// answers unknown when the evaluator cannot tell.
func (v value) empty() tri {
	switch v.kind {
	case kList, kObject:
		if v.length == 0 {
			return triTrue
		}
		if v.length > 0 || v.nonEmpty {
			return triFalse
		}
	}
	return triUnknown
}

// tri is a three-valued answer, for a question the files may not settle.
type tri int

const (
	triUnknown tri = iota
	triTrue
	triFalse
)

// bool converts a decided tri to its bool. A caller checks triUnknown first.
func (t tri) bool() bool { return t == triTrue }

// equal compares two values. It answers unknown when either is unknown, or
// when a part it would have to compare is.
func equal(a, b value) tri {
	if a.kind == kUnknown || b.kind == kUnknown {
		return triUnknown
	}
	if a.kind == kNull || b.kind == kNull {
		if a.kind == b.kind {
			return triTrue
		}
		return triFalse
	}
	if a.kind != b.kind {
		return triUnknown
	}
	switch a.kind {
	case kBool:
		return triOf(a.b == b.b)
	case kNumber:
		return triOf(a.num == b.num)
	case kString:
		return triOf(a.str == b.str)
	case kList:
		if a.length >= 0 && b.length >= 0 && a.length != b.length {
			return triFalse
		}
		if a.length == 0 && b.length == 0 {
			return triTrue
		}
		if a.items == nil || b.items == nil || len(a.items) != len(b.items) {
			return triUnknown
		}
		for i := range a.items {
			if t := equal(a.items[i], b.items[i]); t != triTrue {
				return t
			}
		}
		return triTrue
	case kObject:
		if a.length >= 0 && b.length >= 0 && a.length != b.length {
			return triFalse
		}
		if a.length == 0 && b.length == 0 {
			return triTrue
		}
		if a.entries == nil || b.entries == nil || len(a.entries) != len(b.entries) {
			return triUnknown
		}
		for k, av := range a.entries {
			bv, ok := b.entries[k]
			if !ok {
				return triFalse
			}
			if t := equal(av, bv); t != triTrue {
				return t
			}
		}
		return triTrue
	}
	return triUnknown
}

func triOf(b bool) tri {
	if b {
		return triTrue
	}
	return triFalse
}

// fingerprint identifies a value's content, for deciding whether two module
// contexts bind the same inputs. The note that explains a binding is left
// out: it is prose, and the value is what decides a count.
func (v value) fingerprint() string {
	var b strings.Builder
	v.writeFingerprint(&b)
	return b.String()
}

func (v value) writeFingerprint(b *strings.Builder) {
	switch v.kind {
	case kNull:
		b.WriteString("null")
	case kBool:
		b.WriteString(strconv.FormatBool(v.b))
	case kNumber:
		b.WriteString(strconv.FormatFloat(v.num, 'g', -1, 64))
	case kString:
		b.WriteString(strconv.Quote(v.str))
	case kList:
		b.WriteString("list[")
		b.WriteString(strconv.Itoa(v.length))
		for _, it := range v.items {
			b.WriteByte(',')
			it.writeFingerprint(b)
		}
		b.WriteByte(']')
	case kObject:
		b.WriteString("object[")
		b.WriteString(strconv.Itoa(v.length))
		keys := make([]string, 0, len(v.entries))
		for k := range v.entries {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			b.WriteString(k)
			b.WriteByte('=')
			v.entries[k].writeFingerprint(b)
			b.WriteByte(',')
		}
		b.WriteByte(']')
	default:
		b.WriteString("unknown")
	}
}

// describe renders a value for a person, in a phrase such as "null" or
// "an empty list".
func (v value) describe() string {
	switch v.kind {
	case kNull:
		return "null"
	case kBool:
		return strconv.FormatBool(v.b)
	case kNumber:
		return strconv.FormatFloat(v.num, 'g', -1, 64)
	case kString:
		return strconv.Quote(v.str)
	case kList:
		if v.length == 0 {
			return "an empty list"
		}
		if v.length > 0 {
			return "a list of " + strconv.Itoa(v.length)
		}
		return "a list"
	case kObject:
		if v.length == 0 {
			return "an empty object"
		}
		if v.length > 0 {
			return "an object of " + strconv.Itoa(v.length) + " keys"
		}
		return "an object"
	}
	return "an unknown value"
}

// varBinding is one variable of a module instance: its value and, when the
// value is null, a clause that says why.
type varBinding struct {
	v    value
	note string
}

// evalEnv is what an expression of a module instance can read: the values
// its call binds, and the module's own locals.
type evalEnv struct {
	vars       map[string]varBinding
	locals     map[string]exprAttr
	localCache map[string]value
	localBusy  map[string]bool
}

func newEnv() *evalEnv {
	return &evalEnv{vars: map[string]varBinding{}, locals: map[string]exprAttr{}, localCache: map[string]value{}, localBusy: map[string]bool{}}
}

// lookupVar returns the value bound to a variable and appends the note that
// explains a null.
func (e *evalEnv) lookupVar(name string, notes *[]string) value {
	b, ok := e.vars[name]
	if !ok {
		return unknownValue()
	}
	if b.note != "" {
		*notes = append(*notes, b.note)
	}
	return b.v
}

// lookupLocal evaluates a local of the module, once. A local that refers to
// itself, through another local, is unknown.
func (e *evalEnv) lookupLocal(name string, notes *[]string) value {
	if v, ok := e.localCache[name]; ok {
		return v
	}
	a, ok := e.locals[name]
	if !ok {
		return unknownValue()
	}
	if e.localBusy[name] {
		return unknownValue()
	}
	e.localBusy[name] = true
	v, n := evalExpr(e, a)
	e.localBusy[name] = false
	e.localCache[name] = v
	*notes = append(*notes, n...)
	return v
}

// evalExpr evaluates an attribute expression in an environment. It returns
// the value and the notes of the variable bindings it read.
func evalExpr(env *evalEnv, a exprAttr) (value, []string) {
	if len(a.toks) == 0 {
		return unknownValue(), nil
	}
	p := &exprParser{toks: a.toks, env: env}
	v := p.ternary()
	if p.bad || p.pos != len(p.toks) {
		return unknownValue(), p.notes
	}
	return v, p.notes
}

// exprParser is a recursive-descent parser over the tokens of one
// expression. Everything terraform allows that it does not model leaves the
// result unknown, which keeps a resource checked rather than skipping it.
type exprParser struct {
	toks  []token
	pos   int
	env   *evalEnv
	notes []string
	bad   bool
}

func (p *exprParser) at(text string) bool {
	return p.pos < len(p.toks) && isPunct(p.toks[p.pos], text)
}

func (p *exprParser) eat(text string) bool {
	if p.at(text) {
		p.pos++
		return true
	}
	return false
}

func (p *exprParser) ternary() value {
	cond := p.or()
	if !p.eat("?") {
		return cond
	}
	a := p.ternary()
	if !p.eat(":") {
		p.bad = true
		return unknownValue()
	}
	b := p.ternary()
	return choose(cond, a, b)
}

// choose is the value of "cond ? a : b". A condition the files do not
// settle leaves the result known only when both branches agree.
func choose(cond, a, b value) value {
	if cond.kind == kBool {
		if cond.b {
			return a
		}
		return b
	}
	if a.kind != kUnknown && b.kind == a.kind && equal(a, b) == triTrue {
		return a
	}
	if a.kind == kList && b.kind == kList && a.length >= 0 && a.length == b.length {
		return value{kind: kList, length: a.length, nonEmpty: a.length > 0}
	}
	if a.kind == kObject && b.kind == kObject && a.length >= 0 && a.length == b.length {
		return value{kind: kObject, length: a.length, nonEmpty: a.length > 0}
	}
	return unknownValue()
}

func (p *exprParser) or() value {
	v := p.and()
	for p.eat("||") {
		r := p.and()
		v = boolOr(v, r)
	}
	return v
}

func (p *exprParser) and() value {
	v := p.cmp()
	for p.eat("&&") {
		r := p.cmp()
		v = boolAnd(v, r)
	}
	return v
}

func boolAnd(a, b value) value {
	if a.kind == kBool && !a.b {
		return boolValue(false)
	}
	if b.kind == kBool && !b.b {
		return boolValue(false)
	}
	if a.kind == kBool && b.kind == kBool {
		return boolValue(true)
	}
	return unknownValue()
}

func boolOr(a, b value) value {
	if a.kind == kBool && a.b {
		return boolValue(true)
	}
	if b.kind == kBool && b.b {
		return boolValue(true)
	}
	if a.kind == kBool && b.kind == kBool {
		return boolValue(false)
	}
	return unknownValue()
}

func (p *exprParser) cmp() value {
	v := p.add()
	for {
		var op string
		switch {
		case p.at("=="), p.at("!="), p.at("<"), p.at(">"), p.at("<="), p.at(">="):
			op = p.toks[p.pos].text
			p.pos++
		default:
			return v
		}
		r := p.add()
		v = compare(op, v, r)
	}
}

func compare(op string, a, b value) value {
	switch op {
	case "==", "!=":
		t := equal(a, b)
		if t == triUnknown {
			return unknownValue()
		}
		return boolValue(t.bool() == (op == "=="))
	}
	if a.kind == kNumber && b.kind == kNumber {
		switch op {
		case "<":
			return boolValue(a.num < b.num)
		case ">":
			return boolValue(a.num > b.num)
		case "<=":
			return boolValue(a.num <= b.num)
		case ">=":
			return boolValue(a.num >= b.num)
		}
	}
	if a.kind == kString && b.kind == kString {
		switch op {
		case "<":
			return boolValue(a.str < b.str)
		case ">":
			return boolValue(a.str > b.str)
		case "<=":
			return boolValue(a.str <= b.str)
		case ">=":
			return boolValue(a.str >= b.str)
		}
	}
	return unknownValue()
}

func (p *exprParser) add() value {
	v := p.mul()
	for {
		var op string
		switch {
		case p.at("+"), p.at("-"):
			op = p.toks[p.pos].text
			p.pos++
		default:
			return v
		}
		r := p.mul()
		if v.kind == kNumber && r.kind == kNumber {
			if op == "+" {
				v = numberValue(v.num + r.num)
			} else {
				v = numberValue(v.num - r.num)
			}
			continue
		}
		v = unknownValue()
	}
}

func (p *exprParser) mul() value {
	v := p.unary()
	for {
		var op string
		switch {
		case p.at("*"), p.at("/"), p.at("%"):
			op = p.toks[p.pos].text
			p.pos++
		default:
			return v
		}
		r := p.unary()
		if v.kind == kNumber && r.kind == kNumber {
			switch op {
			case "*":
				v = numberValue(v.num * r.num)
			case "/":
				if r.num == 0 {
					v = unknownValue()
				} else {
					v = numberValue(v.num / r.num)
				}
			case "%":
				if r.num == 0 {
					v = unknownValue()
				} else {
					v = numberValue(float64(int64(v.num) % int64(r.num)))
				}
			}
			continue
		}
		v = unknownValue()
	}
}

func (p *exprParser) unary() value {
	switch {
	case p.at("!"):
		p.pos++
		v := p.unary()
		if v.kind == kBool {
			return boolValue(!v.b)
		}
		return unknownValue()
	case p.at("-"):
		p.pos++
		v := p.unary()
		if v.kind == kNumber {
			return numberValue(-v.num)
		}
		return unknownValue()
	}
	return p.postfix(p.primary())
}

// postfix applies attribute access and indexing to a value.
func (p *exprParser) postfix(v value) value {
	for p.pos < len(p.toks) {
		t := p.toks[p.pos]
		if isPunct(t, ".") && p.pos+1 < len(p.toks) && p.toks[p.pos+1].kind == tokIdent {
			key := p.toks[p.pos+1].text
			p.pos += 2
			v = attrAccess(v, key)
			continue
		}
		if isPunct(t, "[") {
			p.pos++
			idx := p.ternary()
			p.eat("]")
			v = indexAccess(v, idx)
			continue
		}
		break
	}
	return v
}

func attrAccess(v value, key string) value {
	if v.kind == kObject && v.entries != nil {
		if it, ok := v.entries[key]; ok {
			return it
		}
	}
	return unknownValue()
}

func indexAccess(v value, idx value) value {
	if v.kind == kList && v.items != nil && idx.kind == kNumber {
		i := int(idx.num)
		if idx.num == float64(i) && i >= 0 && i < len(v.items) {
			return v.items[i]
		}
	}
	return unknownValue()
}

func (p *exprParser) primary() value {
	if p.pos >= len(p.toks) {
		p.bad = true
		return unknownValue()
	}
	t := p.toks[p.pos]
	switch t.kind {
	case tokNumber:
		p.pos++
		n, err := strconv.ParseFloat(t.text, 64)
		if err != nil {
			p.bad = true
			return unknownValue()
		}
		return numberValue(n)
	case tokString:
		p.pos++
		if t.interp {
			return unknownValue()
		}
		return stringValue(t.text)
	case tokHeredoc:
		p.pos++
		if t.interp {
			return unknownValue()
		}
		return stringValue(t.text)
	case tokIdent:
		if p.pos+1 < len(p.toks) && isPunct(p.toks[p.pos+1], "(") {
			return p.call(t.text)
		}
		return p.ident()
	case tokPunct:
		switch t.text {
		case "(":
			p.pos++
			v := p.ternary()
			if !p.eat(")") {
				p.bad = true
			}
			return v
		case "[":
			return p.list()
		case "{":
			return p.object()
		}
	}
	p.bad = true
	return unknownValue()
}

func (p *exprParser) ident() value {
	name := p.toks[p.pos].text
	p.pos++
	switch name {
	case "true":
		return boolValue(true)
	case "false":
		return boolValue(false)
	case "null":
		return nullValue()
	case "var":
		if p.pos+1 < len(p.toks) && isPunct(p.toks[p.pos], ".") && p.toks[p.pos+1].kind == tokIdent {
			vn := p.toks[p.pos+1].text
			p.pos += 2
			return p.env.lookupVar(vn, &p.notes)
		}
	case "local":
		if p.pos+1 < len(p.toks) && isPunct(p.toks[p.pos], ".") && p.toks[p.pos+1].kind == tokIdent {
			ln := p.toks[p.pos+1].text
			p.pos += 2
			return p.env.lookupLocal(ln, &p.notes)
		}
	}
	return unknownValue()
}

func (p *exprParser) call(name string) value {
	p.pos += 2 // the identifier and the opening parenthesis
	var args []value
	for {
		if p.pos >= len(p.toks) {
			p.bad = true
			return unknownValue()
		}
		if p.eat(")") {
			break
		}
		args = append(args, p.ternary())
		if p.eat(",") {
			continue
		}
		if p.eat(")") {
			break
		}
		p.bad = true
		return unknownValue()
	}
	return applyFunction(name, args)
}

// applyFunction computes the functions a gating expression tends to read. A
// function the evaluator does not model, or an argument it cannot compute,
// leaves the result unknown.
func applyFunction(name string, args []value) value {
	switch name {
	case "length":
		if len(args) != 1 {
			return unknownValue()
		}
		switch v := args[0]; v.kind {
		case kString:
			return numberValue(float64(utf8.RuneCountInString(v.str)))
		case kList, kObject:
			if v.length >= 0 {
				return numberValue(float64(v.length))
			}
		}
		return unknownValue()
	case "tolist", "tomap", "tostring", "tobool", "tonumber", "toset":
		if len(args) != 1 {
			return unknownValue()
		}
		return args[0]
	case "concat":
		empty := true
		length := 0
		known := true
		for _, a := range args {
			switch a.empty() {
			case triTrue:
				continue
			case triFalse:
				empty = false
			default:
				empty = false
				known = false
			}
			if a.length < 0 {
				known = false
			}
			length += a.length
		}
		if empty {
			return listValue(nil)
		}
		if known {
			return value{kind: kList, length: length, nonEmpty: length > 0}
		}
		return value{kind: kList, length: -1, nonEmpty: true}
	case "coalesce":
		for _, a := range args {
			if a.kind == kNull {
				continue
			}
			if a.kind == kUnknown {
				return unknownValue()
			}
			return a
		}
		return unknownValue()
	case "try":
		for _, a := range args {
			if a.kind != kUnknown {
				return a
			}
		}
		return unknownValue()
	case "can":
		if len(args) != 1 {
			return unknownValue()
		}
		if args[0].kind == kUnknown {
			return unknownValue()
		}
		return boolValue(true)
	}
	return unknownValue()
}

func (p *exprParser) list() value {
	p.pos++ // '['
	if p.pos < len(p.toks) && p.toks[p.pos].kind == tokIdent && p.toks[p.pos].text == "for" {
		p.skipTo("]")
		return unknownList()
	}
	var items []value
	for {
		if p.pos >= len(p.toks) {
			p.bad = true
			return unknownValue()
		}
		if p.eat("]") {
			break
		}
		items = append(items, p.ternary())
		if p.eat(",") {
			continue
		}
		if p.eat("]") {
			break
		}
		p.bad = true
		return unknownValue()
	}
	return listValue(items)
}

func (p *exprParser) object() value {
	p.pos++ // '{'
	if p.pos < len(p.toks) && p.toks[p.pos].kind == tokIdent && p.toks[p.pos].text == "for" {
		p.skipTo("}")
		return unknownObject()
	}
	entries := map[string]value{}
	for {
		if p.pos >= len(p.toks) {
			p.bad = true
			return unknownValue()
		}
		if p.eat("}") {
			break
		}
		t := p.toks[p.pos]
		if t.kind != tokIdent && t.kind != tokString {
			p.bad = true
			return unknownValue()
		}
		key := t.text
		p.pos++
		if !p.eat("=") && !p.eat(":") {
			p.bad = true
			return unknownValue()
		}
		entries[key] = p.ternary()
		if p.eat(",") {
			continue
		}
		if p.eat("}") {
			break
		}
	}
	return value{kind: kObject, length: len(entries), entries: entries}
}

// skipTo moves past the closing token of the collection at the cursor,
// counting nesting of the same kind.
func (p *exprParser) skipTo(close string) {
	open := map[string]string{"]": "[", "}": "{"}[close]
	depth := 1
	for p.pos < len(p.toks) && depth > 0 {
		switch {
		case isPunct(p.toks[p.pos], open):
			depth++
		case isPunct(p.toks[p.pos], close):
			depth--
		}
		p.pos++
	}
}
