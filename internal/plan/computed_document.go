package plan

import (
	"encoding/json"
	"strings"
)

// Computed policy documents.
//
// An aws_iam_policy_document whose arguments hold a value terraform computes
// at apply time, such as the ARN of a resource the same plan creates, is read
// during the apply. The plan then lists the read with the action read, its
// known arguments in after, and the values terraform doesn't know yet as null
// in after_unknown. PermCheck evaluates such a document when every unknown
// value in it is the ARN of a managed resource in the plan, replacing each
// unknown ARN with the resource's ARN pattern (see
// plan.PolicySource.ComputedARNs and the soundness rule in the README).
//
// The plan's configuration section records the references of an expression
// and its constant_value, but not the text of an expression that mixes a
// reference with other values. The evaluator therefore takes an unknown
// value whose expression references one managed resource's arn to be that
// ARN. Any other unknown value keeps the whole document unknown: a value
// terraform computes from a variable, a condition value (conditions compare
// strings, where a pattern does not stand for a set), an action, or a
// resource whose ARN pattern PermCheck cannot derive.
//
// The shape of the document and its JSON output follow the provider's
// aws_iam_policy_document data source (v6.0.0): the version defaults to
// 2012-10-17, the effect of a statement defaults to Allow, source documents
// merge before the document's own statements and override documents after,
// and a statement replaces an earlier one with the same Sid.

// policyDocumentType is the data source type of a computed IAM policy
// document.
const policyDocumentType = "aws_iam_policy_document"

// dataDocumentPrefix starts the address of an aws_iam_policy_document data
// source.
const dataDocumentPrefix = "data." + policyDocumentType + "."

// computedDocumentText evaluates the aws_iam_policy_document that the policy
// attribute at path of rc reads, when terraform computes that document at
// apply time. It returns the document's JSON text, the address of the data
// source, and the ARN patterns that replaced unknown ARNs. It reports false
// when the attribute doesn't read one computed document, or when the document
// holds an unknown value that is not the ARN of a managed resource of the
// plan.
func computedDocumentText(rc *ResourceChange, path string, ctx sourceContext) (text, document string, replaced []string, ok bool) {
	expr, found := rc.expressionAt(path)
	if !found || len(expr.References) == 0 {
		return "", "", nil, false
	}
	addr, ok := dataDocumentAddress(expr.References, rc.ModuleAddress)
	if !ok {
		return "", "", nil, false
	}
	ds, ok := findDataSource(ctx.data, addr)
	if !ok || !ds.Deferred || ds.state == nil {
		return "", "", nil, false
	}
	ev := &documentEvaluator{ctx: ctx, stack: map[string]bool{}}
	text, replaced, ok = ev.document(ds)
	if !ok {
		return "", "", nil, false
	}
	return text, addr, replaced, true
}

// dataDocumentAddress returns the data source address that the references of
// an expression name. Every reference must name the same
// aws_iam_policy_document data source, its .json or .minified_json attribute,
// or the data source itself, in the module module. It reports false when a
// reference names anything else, such as a variable, another resource, or a
// second data source.
func dataDocumentAddress(refs []string, module string) (string, bool) {
	addr := ""
	for _, ref := range refs {
		a, ok := dataDocumentRef(ref)
		if !ok {
			return "", false
		}
		if addr == "" {
			addr = a
		} else if addr != a {
			return "", false
		}
	}
	if addr == "" {
		return "", false
	}
	if module != "" {
		addr = module + "." + addr
	}
	return addr, true
}

// dataDocumentRef returns the address of the aws_iam_policy_document data
// source that a reference names, without a module prefix. It accepts a
// reference to the data source itself, to its json or minified_json
// attribute, and an instance key.
func dataDocumentRef(ref string) (string, bool) {
	rest, ok := strings.CutPrefix(ref, dataDocumentPrefix)
	if !ok {
		return "", false
	}
	end := strings.IndexAny(rest, ".[")
	if end < 0 {
		end = len(rest)
	}
	name := rest[:end]
	if name == "" {
		return "", false
	}
	pos := end
	key := ""
	if pos < len(rest) && rest[pos] == '[' {
		close := closingBracket(rest[pos:])
		if close < 0 {
			return "", false
		}
		key = rest[pos : pos+close+1]
		pos += close + 1
	}
	switch rest[pos:] {
	case "", ".json", ".minified_json":
	default:
		return "", false
	}
	return dataDocumentPrefix + name + key, true
}

// findDataSource returns the data source at addr.
func findDataSource(data []DataSource, addr string) (DataSource, bool) {
	for _, d := range data {
		if d.Address == addr {
			return d, true
		}
	}
	return DataSource{}, false
}

// documentEvaluator evaluates computed aws_iam_policy_document data sources.
type documentEvaluator struct {
	ctx sourceContext
	// stack holds the addresses of the documents being evaluated, so a
	// document that reads itself through source documents stays unknown.
	stack map[string]bool
}

// docOut is the JSON form of a policy document, as the provider's
// aws_iam_policy_document builds it.
type docOut struct {
	Version   string    `json:"Version"`
	ID        string    `json:"Id,omitempty"`
	Statement []stmtOut `json:"Statement,omitempty"`
}

// stmtOut is one statement of docOut.
type stmtOut struct {
	Sid          string `json:"Sid,omitempty"`
	Effect       string `json:"Effect"`
	Action       any    `json:"Action,omitempty"`
	NotAction    any    `json:"NotAction,omitempty"`
	Resource     any    `json:"Resource,omitempty"`
	NotResource  any    `json:"NotResource,omitempty"`
	Principal    any    `json:"Principal,omitempty"`
	NotPrincipal any    `json:"NotPrincipal,omitempty"`
	Condition    any    `json:"Condition,omitempty"`
}

// document returns the JSON text of the document ds, with each unknown ARN
// replaced by the ARN patterns of the resource it names, and the patterns
// that replaced them.
func (ev *documentEvaluator) document(ds DataSource) (string, []string, bool) {
	if ds.Type != policyDocumentType || ds.state == nil || ev.stack[ds.Address] {
		return "", nil, false
	}
	ev.stack[ds.Address] = true
	defer delete(ev.stack, ds.Address)

	state, ok := ds.state.(map[string]any)
	if !ok {
		return "", nil, false
	}
	unknown, _ := ds.unknown.(map[string]any)
	if unknown == nil {
		unknown = map[string]any{}
	}
	for k, u := range unknown {
		switch k {
		case "statement", "source_policy_documents", "override_policy_documents", "version", "policy_id":
		case "id", "json", "minified_json":
			// Values the provider computes; they need no reading.
		default:
			if hasTrue(u) {
				return "", nil, false
			}
		}
	}

	version, ok := ev.knownString(state["version"], unknown["version"])
	if !ok {
		return "", nil, false
	}
	if version == "" {
		version = "2012-10-17"
	}
	id, ok := ev.knownString(state["policy_id"], unknown["policy_id"])
	if !ok {
		return "", nil, false
	}

	var replaced []string
	var merged docOut
	sources, ok := ev.documents("source_policy_documents", ds, state["source_policy_documents"], unknown["source_policy_documents"], &replaced)
	if !ok {
		return "", nil, false
	}
	for _, d := range sources {
		mergeDoc(&merged, d)
	}
	own, ok := ev.ownDoc(ds, state, unknown, version, id, &replaced)
	if !ok {
		return "", nil, false
	}
	mergeDoc(&merged, own)
	overrides, ok := ev.documents("override_policy_documents", ds, state["override_policy_documents"], unknown["override_policy_documents"], &replaced)
	if !ok {
		return "", nil, false
	}
	for _, d := range overrides {
		mergeDoc(&merged, d)
	}
	if merged.Version == "" {
		merged.Version = version
	}

	raw, err := json.Marshal(merged)
	if err != nil {
		return "", nil, false
	}
	return string(raw), uniqueStrings(replaced), true
}

// uniqueStrings returns the strings of list without duplicates, in order.
func uniqueStrings(list []string) []string {
	seen := make(map[string]bool, len(list))
	out := make([]string, 0, len(list))
	for _, s := range list {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// ownDoc builds the document that the data source's own arguments set.
func (ev *documentEvaluator) ownDoc(ds DataSource, state, unknown map[string]any, version, id string, replaced *[]string) (docOut, bool) {
	doc := docOut{Version: version, ID: id}
	val, unk := state["statement"], unknown["statement"]
	if val == nil {
		if hasTrue(unk) {
			return docOut{}, false
		}
		return doc, true
	}
	list, ok := val.([]any)
	if !ok || isTrue(unk) {
		return docOut{}, false
	}
	ulist, _ := unk.([]any)
	var blocks []map[string]tfExpression
	if expr, ok := ds.exprs["statement"]; ok {
		blocks = expr.Blocks
	}
	for i, item := range list {
		st, ok := item.(map[string]any)
		if !ok {
			return docOut{}, false
		}
		var u any
		if i < len(ulist) {
			u = ulist[i]
		}
		var block map[string]tfExpression
		hasBlock := false
		if len(blocks) == len(list) {
			block, hasBlock = blocks[i], true
			if !alignedBlock(block, st, u) {
				return docOut{}, false
			}
		}
		out, ok := ev.statement(st, u, block, hasBlock, ds, replaced)
		if !ok {
			return docOut{}, false
		}
		doc.Statement = append(doc.Statement, out)
	}
	return doc, true
}

// alignedBlock reports whether the configuration block block lines up with the
// statement st that the plan holds: every constant_value the block gives
// agrees with the known value in st. It guards against a set block being
// listed in another order than the configuration, which would pair an unknown
// value with the references of another block.
func alignedBlock(block map[string]tfExpression, st map[string]any, unk any) bool {
	if isTrue(unk) {
		return false
	}
	um, _ := unk.(map[string]any)
	for key, expr := range block {
		if len(expr.Constant) == 0 {
			continue
		}
		if isTrue(um[key]) {
			continue
		}
		var want any
		if err := json.Unmarshal(expr.Constant, &want); err != nil {
			return false
		}
		if !sameJSON(want, st[key]) {
			return false
		}
	}
	return true
}

// sameJSON reports whether two decoded JSON values are equal.
func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// statement builds one statement of the document. st is the statement in the
// planned state, u its after_unknown, and block the configuration block it
// came from, when the plan has it.
func (ev *documentEvaluator) statement(st map[string]any, u any, block map[string]tfExpression, hasBlock bool, ds DataSource, replaced *[]string) (stmtOut, bool) {
	if isTrue(u) {
		return stmtOut{}, false
	}
	um, _ := u.(map[string]any)
	if um == nil {
		um = map[string]any{}
	}
	for k, v := range um {
		if !hasTrue(v) {
			continue
		}
		switch k {
		case "sid", "effect", "actions", "not_actions", "resources", "not_resources", "principals", "not_principals", "condition":
		default:
			return stmtOut{}, false
		}
	}
	expr := func(name string) *tfExpression {
		if !hasBlock {
			return nil
		}
		e, ok := block[name]
		if !ok {
			return nil
		}
		return &e
	}
	var out stmtOut
	sid, ok := ev.knownString(st["sid"], um["sid"])
	if !ok {
		return stmtOut{}, false
	}
	out.Sid = sid
	effect, ok := ev.knownString(st["effect"], um["effect"])
	if !ok {
		return stmtOut{}, false
	}
	if effect == "" {
		effect = "Allow"
	}
	if effect != "Allow" && effect != "Deny" {
		return stmtOut{}, false
	}
	out.Effect = effect

	actions, ok := ev.strings(st["actions"], um["actions"])
	if !ok {
		return stmtOut{}, false
	}
	out.Action = stringOrList(actions)
	notActions, ok := ev.strings(st["not_actions"], um["not_actions"])
	if !ok {
		return stmtOut{}, false
	}
	out.NotAction = stringOrList(notActions)
	resources, ok := ev.replacedStrings(st["resources"], um["resources"], expr("resources"), ds, replaced)
	if !ok {
		return stmtOut{}, false
	}
	out.Resource = stringOrList(resources)
	notResources, ok := ev.replacedStrings(st["not_resources"], um["not_resources"], expr("not_resources"), ds, replaced)
	if !ok {
		return stmtOut{}, false
	}
	out.NotResource = stringOrList(notResources)

	principals, ok := ev.principals(st["principals"], um["principals"], expr("principals"), ds, replaced)
	if !ok {
		return stmtOut{}, false
	}
	out.Principal = principals
	notPrincipals, ok := ev.principals(st["not_principals"], um["not_principals"], expr("not_principals"), ds, replaced)
	if !ok {
		return stmtOut{}, false
	}
	out.NotPrincipal = notPrincipals

	condition, ok := ev.conditions(st["condition"], um["condition"])
	if !ok {
		return stmtOut{}, false
	}
	out.Condition = condition
	return out, true
}

// knownString reads a scalar string field of the state. A value terraform
// computes at apply time, or any unknown inside the field, reports false.
func (ev *documentEvaluator) knownString(val, unk any) (string, bool) {
	if hasTrue(unk) {
		return "", false
	}
	if val == nil {
		return "", true
	}
	s, ok := val.(string)
	return s, ok
}

// strings reads a list of strings of the state. Any unknown value reports
// false: an action cannot stand for an ARN pattern.
func (ev *documentEvaluator) strings(val, unk any) ([]string, bool) {
	if val == nil {
		if hasTrue(unk) {
			return nil, false
		}
		return nil, true
	}
	return ev.replacedStrings(val, unk, nil, DataSource{}, nil)
}

// replacedStrings reads a list of strings, replacing each unknown value with
// the ARN patterns of the resource its expression names. expr is the
// configuration expression of the field, and nil when a replacement is not
// allowed. The first unknown value without a replacement reports false.
func (ev *documentEvaluator) replacedStrings(val, unk any, expr *tfExpression, ds DataSource, replaced *[]string) ([]string, bool) {
	if val == nil {
		if hasTrue(unk) {
			return nil, false
		}
		return nil, true
	}
	list, ok := val.([]any)
	if !ok || isTrue(unk) {
		return nil, false
	}
	ulist, _ := unk.([]any)
	if unk != nil && ulist == nil {
		return nil, false
	}
	var out []string
	for i, item := range list {
		var u any
		if i < len(ulist) {
			u = ulist[i]
		}
		if hasTrue(u) {
			if !isTrue(u) || expr == nil {
				return nil, false
			}
			patterns, ok := ev.patterns(expr, ds)
			if !ok {
				return nil, false
			}
			out = append(out, patterns...)
			if replaced != nil {
				*replaced = append(*replaced, patterns...)
			}
			continue
		}
		if u != nil && hasTrue(u) {
			return nil, false
		}
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// patterns returns the ARN patterns of the managed resource that the
// references of expr name. Every reference must name the same managed
// resource of the plan, by its arn attribute or by the resource itself. It
// reports false when the expression names anything else, or when the plan
// knows no ARN pattern for the resource.
func (ev *documentEvaluator) patterns(expr *tfExpression, ds DataSource) ([]string, bool) {
	if expr == nil || len(expr.References) == 0 {
		return nil, false
	}
	var typ, name, key string
	for i, ref := range expr.References {
		t, n, k, ok := parseResourceRef(ref)
		if !ok {
			return nil, false
		}
		if i == 0 {
			typ, name, key = t, n, k
			continue
		}
		if t != typ || n != name || k != key {
			return nil, false
		}
	}
	var match *ResourceChange
	for _, c := range ev.ctx.changes {
		if c.Type != typ || c.Name != name || c.ModuleAddress != ds.ModuleAddress || c.Change == "delete" {
			continue
		}
		if key != "" && c.InstanceName() != name+key {
			continue
		}
		if match != nil {
			// A reference without an instance key names every instance of
			// a resource with count or for_each; the plan can't tell which
			// one the document names.
			return nil, false
		}
		match = c
	}
	if match == nil || ev.ctx.arnPatterns == nil {
		return nil, false
	}
	patterns := ev.ctx.arnPatterns(match)
	if len(patterns) == 0 {
		return nil, false
	}
	return patterns, true
}

// principals reads a principals or not_principals block list. An unknown
// identifier is replaced by the ARN patterns of the resource its expression
// names; the other fields must be known.
func (ev *documentEvaluator) principals(val, unk any, expr *tfExpression, ds DataSource, replaced *[]string) (any, bool) {
	if val == nil {
		if hasTrue(unk) {
			return nil, false
		}
		return nil, true
	}
	list, ok := val.([]any)
	if !ok || isTrue(unk) {
		return nil, false
	}
	ulist, _ := unk.([]any)
	if unk != nil && ulist == nil {
		return nil, false
	}
	var blocks []map[string]tfExpression
	if expr != nil {
		blocks = expr.Blocks
	}
	raw := map[string]any{}
	var out []any
	for i, item := range list {
		pm, ok := item.(map[string]any)
		if !ok {
			return nil, false
		}
		var u any
		if i < len(ulist) {
			u = ulist[i]
		}
		if isTrue(u) {
			return nil, false
		}
		pum, _ := u.(map[string]any)
		for k, v := range pum {
			if hasTrue(v) && k != "type" && k != "identifiers" {
				return nil, false
			}
		}
		typ, ok := ev.knownString(pm["type"], pum["type"])
		if !ok || typ == "" {
			return nil, false
		}
		var block map[string]tfExpression
		hasBlock := false
		if len(blocks) == len(list) {
			block, hasBlock = blocks[i], true
			if c, ok := block["type"]; ok && len(c.Constant) > 0 {
				var want string
				if json.Unmarshal(c.Constant, &want) != nil || want != typ {
					return nil, false
				}
			}
		}
		var idExpr *tfExpression
		if hasBlock {
			if e, ok := block["identifiers"]; ok {
				idExpr = &e
			}
		}
		ids, ok := ev.replacedStrings(pm["identifiers"], pum["identifiers"], idExpr, ds, replaced)
		if !ok {
			return nil, false
		}
		raw[typ] = appendPrincipal(raw[typ], ids)
		out = append(out, typ)
	}
	if len(raw) == 0 {
		return nil, true
	}
	if len(out) == 1 && out[0] == "*" {
		if v, ok := raw["*"].(string); ok && v == "*" {
			return "*", true
		}
		if v, ok := raw["*"].([]string); ok && len(v) == 1 && v[0] == "*" {
			return "*", true
		}
	}
	return raw, true
}

// appendPrincipal adds the identifiers of one principal block to the value of
// its type in the JSON Principal element.
func appendPrincipal(existing any, ids []string) any {
	var all []string
	switch v := existing.(type) {
	case nil:
	case string:
		all = []string{v}
	case []string:
		all = v
	}
	all = append(all, ids...)
	if len(all) == 1 {
		return all[0]
	}
	return all
}

// conditions reads a condition block list. Every value must be known: a
// condition compares strings, where an ARN pattern does not stand for a set.
func (ev *documentEvaluator) conditions(val, unk any) (any, bool) {
	if val == nil {
		if hasTrue(unk) {
			return nil, false
		}
		return nil, true
	}
	list, ok := val.([]any)
	if !ok || isTrue(unk) {
		return nil, false
	}
	ulist, _ := unk.([]any)
	if unk != nil && ulist == nil {
		return nil, false
	}
	raw := map[string]map[string]any{}
	for i, item := range list {
		cm, ok := item.(map[string]any)
		if !ok {
			return nil, false
		}
		var u any
		if i < len(ulist) {
			u = ulist[i]
		}
		if isTrue(u) {
			return nil, false
		}
		cum, _ := u.(map[string]any)
		for k, v := range cum {
			if hasTrue(v) && k != "test" && k != "variable" && k != "values" {
				return nil, false
			}
		}
		test, ok := ev.knownString(cm["test"], cum["test"])
		if !ok || test == "" {
			return nil, false
		}
		variable, ok := ev.knownString(cm["variable"], cum["variable"])
		if !ok || variable == "" {
			return nil, false
		}
		values, ok := ev.strings(cm["values"], cum["values"])
		if !ok || len(values) == 0 {
			return nil, false
		}
		if raw[test] == nil {
			raw[test] = map[string]any{}
		}
		raw[test][variable] = stringOrList(values)
	}
	if len(raw) == 0 {
		return nil, true
	}
	return raw, true
}

// documents reads source_policy_documents or override_policy_documents. Each
// element is a known JSON document, or an unknown value whose expression
// names one computed document, which is evaluated in turn.
func (ev *documentEvaluator) documents(field string, ds DataSource, val, unk any, replaced *[]string) ([]docOut, bool) {
	if val == nil {
		if !hasTrue(unk) {
			return nil, true
		}
		// The whole list is unknown. Evaluate it when its expression names
		// one computed document.
		expr, ok := ds.exprs[field]
		if !ok {
			return nil, false
		}
		doc, ok := ev.oneDocument(expr, ds, replaced)
		if !ok {
			return nil, false
		}
		return []docOut{doc}, true
	}
	list, ok := val.([]any)
	if !ok || isTrue(unk) {
		return nil, false
	}
	ulist, _ := unk.([]any)
	if unk != nil && ulist == nil {
		return nil, false
	}
	var expr *tfExpression
	if e, ok := ds.exprs[field]; ok {
		expr = &e
	}
	var out []docOut
	for i, item := range list {
		var u any
		if i < len(ulist) {
			u = ulist[i]
		}
		if hasTrue(u) {
			if !isTrue(u) || expr == nil {
				return nil, false
			}
			doc, ok := ev.oneDocument(*expr, ds, replaced)
			if !ok {
				return nil, false
			}
			out = append(out, doc)
			continue
		}
		if item == nil {
			continue
		}
		s, ok := item.(string)
		if !ok || s == "" {
			return nil, false
		}
		var doc docOut
		if err := json.Unmarshal([]byte(s), &doc); err != nil {
			return nil, false
		}
		out = append(out, doc)
	}
	return out, true
}

// oneDocument evaluates the computed document that the references of expr
// name.
func (ev *documentEvaluator) oneDocument(expr tfExpression, ds DataSource, replaced *[]string) (docOut, bool) {
	addr, ok := dataDocumentAddress(expr.References, ds.ModuleAddress)
	if !ok {
		return docOut{}, false
	}
	src, ok := findDataSource(ev.ctx.data, addr)
	if !ok || !src.Deferred || src.state == nil {
		return docOut{}, false
	}
	text, patterns, ok := ev.document(src)
	if !ok {
		return docOut{}, false
	}
	if replaced != nil {
		*replaced = append(*replaced, patterns...)
	}
	var doc docOut
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return docOut{}, false
	}
	return doc, true
}

// mergeDoc merges src into dst as the provider's IAMPolicyDoc.Merge does: src
// adopts its Id and higher Version, and a statement with a Sid replaces the
// earlier statement with that Sid.
func mergeDoc(dst *docOut, src docOut) {
	if src.ID != "" {
		dst.ID = src.ID
	}
	if src.Version > dst.Version {
		dst.Version = src.Version
	}
	for _, ns := range src.Statement {
		if ns.Sid == "" {
			dst.Statement = append(dst.Statement, ns)
			continue
		}
		seen := false
		for i := range dst.Statement {
			if dst.Statement[i].Sid == ns.Sid {
				dst.Statement[i] = ns
				seen = true
				break
			}
		}
		if !seen {
			dst.Statement = append(dst.Statement, ns)
		}
	}
}

// stringOrList returns the JSON form of a list of strings: the string itself
// when the list has one element, the list when it has more, and nil when it
// is empty.
func stringOrList(items []string) any {
	switch len(items) {
	case 0:
		return nil
	case 1:
		return items[0]
	default:
		return items
	}
}

// hasTrue reports whether a decoded after_unknown value holds true anywhere,
// as anyUnknown does for a raw value.
func hasTrue(v any) bool {
	return holdsTrue(v)
}

// isTrue reports whether after_unknown marks exactly this value unknown.
func isTrue(v any) bool {
	b, ok := v.(bool)
	return ok && b
}
