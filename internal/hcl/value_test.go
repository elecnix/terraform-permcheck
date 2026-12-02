package hcl

import "testing"

// evalOf evaluates one expression in an environment. The expression is
// written as the value of a local, so it goes through the same scanner the
// parser uses.
func evalOf(t *testing.T, expr string, env *evalEnv) value {
	t.Helper()
	if env == nil {
		env = newEnv()
	}
	blocks := scanBlocks("test.tf", tokenize("locals {\n  test = "+expr+"\n}\n"))
	if len(blocks) != 1 {
		t.Fatalf("scanBlocks returned %d blocks for %q", len(blocks), expr)
	}
	a, ok := blocks[0].attr("test")
	if !ok {
		t.Fatalf("no attribute for %q", expr)
	}
	v, _ := evalExpr(env, a)
	return v
}

func TestEvalExpr_LiteralsAndOperators(t *testing.T) {
	tests := []struct {
		expr string
		want value
	}{
		{"0", numberValue(0)},
		{"1", numberValue(1)},
		{"1 + 2 * 3", numberValue(7)},
		{"10 / 4", numberValue(2.5)},
		{"-1", numberValue(-1)},
		{`"prod"`, stringValue("prod")},
		{`"prod" == "prod"`, boolValue(true)},
		{`"prod" != "dev"`, boolValue(true)},
		{"1 < 2", boolValue(true)},
		{"true && false", boolValue(false)},
		{"true || false", boolValue(true)},
		{"!true", boolValue(false)},
		{"null == null", boolValue(true)},
		{`null == "x"`, boolValue(false)},
		{"true ? 1 : 0", numberValue(1)},
		{"false ? 1 : 0", numberValue(0)},
		{"length([])", numberValue(0)},
		{`length(["a"])`, numberValue(1)},
		{`length("hello")`, numberValue(5)},
		{"[]", listValue(nil)},
		{"[1, 2]", listValue([]value{numberValue(1), numberValue(2)})},
		{"{}", value{kind: kObject, length: 0, entries: map[string]value{}}},
		{"{ a = 1, b = 2 }", value{kind: kObject, length: 2, entries: map[string]value{"a": numberValue(1), "b": numberValue(2)}}},
		{"toset([])", listValue(nil)},
	}
	for _, tt := range tests {
		got := evalOf(t, tt.expr, nil)
		if got.fingerprint() != tt.want.fingerprint() {
			t.Errorf("%s = %s, want %s", tt.expr, got.fingerprint(), tt.want.fingerprint())
		}
	}
}

func TestEvalExpr_UnknownWhenTheFilesDoNotSettleIt(t *testing.T) {
	env := newEnv()
	env.vars["maybe"] = varBinding{v: unknownValue()}
	tests := []string{
		"var.missing",
		"var.maybe",
		"data.aws_caller_identity.current.account_id",
		"length(data.aws_caller_identity.current.account_id)",
		"sensitive(var.maybe)",
		"AWS::Region",
		`"${var.maybe}"`,
		"[for x in var.maybe : x]",
		"{ for k, v in var.maybe : k => v }",
		"var.maybe == null",
		"var.missing == null ? 0 : 1",
		"var.maybe[0]",
	}
	for _, expr := range tests {
		if v := evalOf(t, expr, env); !indeterminate(v) {
			t.Errorf("%s = %s, want a value the files do not settle", expr, v.fingerprint())
		}
	}
}

// indeterminate reports whether a value leaves zero-ness undecided: an
// unknown value, or a collection whose length the evaluator does not know.
func indeterminate(v value) bool {
	if v.kind == kUnknown {
		return true
	}
	return (v.kind == kList || v.kind == kObject) && v.length < 0 && !v.nonEmpty && v.empty() == triUnknown
}

func TestEvalExpr_NullFromAVariableBinding(t *testing.T) {
	env := newEnv()
	env.vars["role"] = varBinding{v: nullValue(), note: `module "r" passes no role, so it takes the default null`}
	v := evalOf(t, "var.role == null ? 0 : 1", env)
	if v.kind != kNumber || v.num != 0 {
		t.Fatalf("value = %s, want 0", v.fingerprint())
	}
	// The note travels with the evaluation, so a skipped block can say why.
	blocks := scanBlocks("test.tf", tokenize("locals {\n  test = var.role == null ? 0 : 1\n}\n"))
	a, _ := blocks[0].attr("test")
	_, notes := evalExpr(env, a)
	if len(notes) != 1 || notes[0] != env.vars["role"].note {
		t.Errorf("notes = %v, want the binding's note", notes)
	}
}

func TestEvalExpr_ObjectAndListEmptiness(t *testing.T) {
	env := newEnv()
	env.vars["empty"] = varBinding{v: listValue(nil)}
	env.vars["full"] = varBinding{v: listValue([]value{stringValue("a")})}
	env.vars["obj"] = varBinding{v: value{kind: kObject, length: 1, entries: map[string]value{"a": numberValue(1)}}}

	if v := evalOf(t, "var.empty", env); v.empty() != triTrue {
		t.Errorf("var.empty emptiness = %v, want true", v.empty())
	}
	if v := evalOf(t, "var.full", env); v.empty() != triFalse {
		t.Errorf("var.full emptiness = %v, want false", v.empty())
	}
	if v := evalOf(t, "var.obj != null", env); v.kind != kBool || !v.b {
		t.Errorf("var.obj != null = %s, want true", v.fingerprint())
	}
	if v := evalOf(t, "length(var.empty) == 0", env); v.kind != kBool || !v.b {
		t.Errorf("length(var.empty) == 0 = %s, want true", v.fingerprint())
	}
}

func TestEvalExpr_TryKeepsAnUnsettledFirstArgument(t *testing.T) {
	env := newEnv()
	env.vars["maybe"] = varBinding{v: unknownValue()}
	env.vars["set"] = varBinding{v: stringValue("x")}
	if v := evalOf(t, "try(var.maybe, null) == null", env); !indeterminate(v) {
		t.Errorf("try(var.maybe, null) == null = %s, want a value the files do not settle", v.fingerprint())
	}
	if v := evalOf(t, "try(var.set, null) == null", env); v.kind != kBool || v.b {
		t.Errorf("try(var.set, null) == null = %s, want false", v.fingerprint())
	}
	if v := evalOf(t, "try(null, var.maybe) == null", env); v.kind != kBool || !v.b {
		t.Errorf("try(null, var.maybe) == null = %s, want true", v.fingerprint())
	}
}

func TestEvalExpr_Heredoc(t *testing.T) {
	v := evalOf(t, "<<EOT\n{\"k\": 1}\nEOT", nil)
	if v.kind != kString || v.str != "{\"k\": 1}\n" {
		t.Errorf("heredoc = %s, want the text", v.fingerprint())
	}
}

func TestEvalExpr_LocalCycleIsUnknown(t *testing.T) {
	env := newEnv()
	env.vars["role"] = varBinding{v: nullValue()}
	env.locals["a"] = exprAttr{name: "a", toks: tokenize("local.b")}
	env.locals["b"] = exprAttr{name: "b", toks: tokenize("local.a")}
	if v := evalOf(t, "local.a", env); v.kind != kUnknown {
		t.Errorf("local.a = %s, want unknown", v.fingerprint())
	}
}
