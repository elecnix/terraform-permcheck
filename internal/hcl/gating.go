package hcl

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// variableDecl is a variable block of a module: its default and whether the
// call may set it to null.
type variableDecl struct {
	name     string
	def      *exprAttr
	nullable bool
}

// moduleCall is a module block: what it passes to the module it calls and
// the directory it calls, when the source is a local path.
type moduleCall struct {
	name    string
	source  string
	dir     string // the called directory, empty when the source is not a local path
	file    string
	line    int
	args    map[string]exprAttr
	count   *exprAttr
	forEach *exprAttr
}

// dirConfig is the terraform module that the .tf files of one directory
// declare.
type dirConfig struct {
	dir       string
	vars      map[string]*variableDecl
	varOrder  []string
	locals    map[string]exprAttr
	resources []*bodyBlock
	calls     []*moduleCall
}

func newDirConfig(dir string) *dirConfig {
	return &dirConfig{dir: dir, vars: map[string]*variableDecl{}, locals: map[string]exprAttr{}}
}

// absorb adds the blocks of one file to the module of its directory.
func (c *dirConfig) absorb(blocks []*bodyBlock) {
	for _, b := range blocks {
		switch b.kind {
		case "resource", "data", "ephemeral", "action", "list":
			c.resources = append(c.resources, b)
		case "variable":
			decl := &variableDecl{name: b.name, nullable: true}
			if a, ok := b.attr("default"); ok {
				decl.def = &a
			}
			if a, ok := b.attr("nullable"); ok {
				if v, _ := evalExpr(newEnv(), a); v.kind == kBool {
					decl.nullable = v.b
				}
			}
			if _, seen := c.vars[b.name]; !seen {
				c.varOrder = append(c.varOrder, b.name)
			}
			c.vars[b.name] = decl
		case "locals":
			for _, a := range b.attrs {
				c.locals[a.name] = a
			}
		case "module":
			call := &moduleCall{name: b.name, file: b.file, line: b.line, args: map[string]exprAttr{}}
			if a, ok := b.attr("source"); ok {
				call.source, _ = literalString(a)
			}
			for _, a := range b.attrs {
				switch a.name {
				case "source", "version", "providers", "depends_on":
				case "count":
					a := a
					call.count = &a
				case "for_each":
					a := a
					call.forEach = &a
				default:
					call.args[a.name] = a
				}
			}
			call.dir = localSourceDir(b.file, call.source)
			c.calls = append(c.calls, call)
		}
	}
}

// localSourceDir resolves a module source that names a local directory. A
// registry or git source names no directory the tree shows, so it returns
// the empty string.
func localSourceDir(file, source string) string {
	if !strings.HasPrefix(source, "./") && !strings.HasPrefix(source, "../") && source != "." && source != ".." {
		return ""
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), source))
}

// callSite is a module call that targets a directory.
type callSite struct {
	from string
	call *moduleCall
}

// gateContext is one way a module directory is used: by the root module, by
// one call, or by no call at all.
type gateContext struct {
	// origin names the call that creates this instance, such as
	// `module "reader" (envs/app/main.tf:2)`. It is empty for the root
	// module and for a module directory no call reaches.
	origin string
	env    *evalEnv
	fp     string
}

// gate works out which resource blocks create no instance, and why. A block
// creates no instance when its count or for_each is zero for every call
// that reaches its module. The returned map is keyed by "file:line".
func gate(configs map[string]*dirConfig, root string) map[string]string {
	dirs := make([]string, 0, len(configs))
	for d := range configs {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	calledBy := map[string][]callSite{}
	for _, d := range dirs {
		for _, call := range configs[d].calls {
			if call.dir == "" {
				continue
			}
			if _, ok := configs[call.dir]; !ok {
				continue
			}
			calledBy[call.dir] = append(calledBy[call.dir], callSite{from: d, call: call})
		}
	}
	for d := range calledBy {
		sort.SliceStable(calledBy[d], func(i, j int) bool {
			a, b := calledBy[d][i].call, calledBy[d][j].call
			if a.file != b.file {
				return a.file < b.file
			}
			return a.line < b.line
		})
	}

	ctxs := map[string][]*gateContext{}
	zeroCalls := map[*moduleCall]string{}

	var expand func(dir string, ctx *gateContext, stack map[string]bool)
	expand = func(dir string, ctx *gateContext, stack map[string]bool) {
		cfg := configs[dir]
		if cfg == nil {
			return
		}
		for _, call := range cfg.calls {
			if call.dir == "" {
				continue
			}
			if _, ok := configs[call.dir]; !ok {
				continue
			}
			if reason, zero := callCreatesNoInstance(ctx.env, call, root); zero {
				zeroCalls[call] = reason
				continue
			}
			if stack[call.dir] {
				continue
			}
			child := childContext(configs[call.dir], call, ctx.env, root)
			if hasContext(ctxs[call.dir], child.fp) {
				continue
			}
			ctxs[call.dir] = append(ctxs[call.dir], child)
			inStack := make(map[string]bool, len(stack)+1)
			for d := range stack {
				inStack[d] = true
			}
			inStack[call.dir] = true
			expand(call.dir, child, inStack)
		}
	}

	// A directory no call reaches is a root of its own: the terraform root
	// module, an environment directory beside it, or a module directory
	// nothing in the tree calls. Its variables are unknown, because nothing
	// in the tree says what a caller would pass, and its own calls are what
	// decide the modules below it.
	for _, d := range dirs {
		if d != root && len(calledBy[d]) > 0 {
			continue
		}
		ctx := &gateContext{env: rootEnv(configs[d])}
		ctx.fp = envFingerprint(ctx.env)
		ctxs[d] = []*gateContext{ctx}
		expand(d, ctx, map[string]bool{d: true})
	}

	out := map[string]string{}
	for _, d := range dirs {
		for _, b := range configs[d].resources {
			if reason, absent := blockAbsent(b, ctxs[d], calledBy[d], zeroCalls, root); absent {
				out[b.file+fmt.Sprintf(":%d", b.line)] = reason
			}
		}
	}
	return out
}

func hasContext(list []*gateContext, fp string) bool {
	for _, c := range list {
		if c.fp == fp {
			return true
		}
	}
	return false
}

// rootEnv binds every variable of the root module to an unknown value: a
// -var, a tfvars file or TF_VAR can set it, and none of them is in the tree.
func rootEnv(cfg *dirConfig) *evalEnv {
	env := newEnv()
	env.locals = cfg.locals
	for _, name := range cfg.varOrder {
		env.vars[name] = varBinding{v: unknownValue()}
	}
	return env
}

// childContext builds the environment of one module instance from the call
// that creates it.
func childContext(cfg *dirConfig, call *moduleCall, parent *evalEnv, root string) *gateContext {
	env := newEnv()
	env.locals = cfg.locals
	loc := fmt.Sprintf("%s:%d", relPath(root, call.file), call.line)
	origin := fmt.Sprintf("module %q (%s)", call.name, loc)
	for _, name := range cfg.varOrder {
		decl := cfg.vars[name]
		var v value
		var notes []string
		note := ""
		arg, passed := call.args[name]
		switch {
		case passed:
			v, notes = evalExpr(parent, arg)
			if v.kind == kNull {
				note = origin + " passes " + name + " = " + arg.text
				if len(notes) > 0 {
					note += ", where " + strings.Join(notes, "; ")
				}
			}
		case decl.def != nil:
			v, _ = evalExpr(newEnv(), *decl.def)
			if v.kind == kNull {
				note = origin + " passes no " + name + ", so it takes the default null"
			}
		default:
			v = unknownValue()
			note = origin + " passes no " + name + ", and the variable has no default"
		}
		if !decl.nullable && v.kind == kNull {
			if decl.def != nil {
				v, _ = evalExpr(newEnv(), *decl.def)
				note = origin + " passes " + name + " = null, which the variable refuses, so it takes the default"
			} else {
				v = unknownValue()
			}
		}
		env.vars[name] = varBinding{v: v, note: note}
	}
	return &gateContext{origin: origin, env: env, fp: envFingerprint(env)}
}

// envFingerprint identifies the values a module instance is bound to.
func envFingerprint(env *evalEnv) string {
	names := make([]string, 0, len(env.vars))
	for n := range env.vars {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n)
		b.WriteByte('=')
		b.WriteString(env.vars[n].v.fingerprint())
		b.WriteByte(';')
	}
	return b.String()
}

// callCreatesNoInstance reports whether a module call is gated to zero, and
// says why.
func callCreatesNoInstance(env *evalEnv, call *moduleCall, root string) (string, bool) {
	loc := fmt.Sprintf("%s:%d", relPath(root, call.file), call.line)
	if call.count != nil {
		v, notes := evalExpr(env, *call.count)
		if v.kind == kNumber && v.num == 0 {
			reason := fmt.Sprintf("module %q (%s) has count = %s, which is 0", call.name, loc, call.count.text)
			if len(notes) > 0 {
				reason += ": " + strings.Join(notes, "; ")
			}
			return reason, true
		}
	}
	if call.forEach != nil {
		v, notes := evalExpr(env, *call.forEach)
		if v.empty() == triTrue {
			reason := fmt.Sprintf("module %q (%s) has for_each = %s, which is empty", call.name, loc, call.forEach.text)
			if len(notes) > 0 {
				reason += ": " + strings.Join(notes, "; ")
			}
			return reason, true
		}
	}
	return "", false
}

// blockAbsent reports whether a resource, data, ephemeral or action block
// creates no instance, and says why. It returns false when any call or context
// may create one, including when the evaluator cannot tell.
func blockAbsent(b *bodyBlock, ctxs []*gateContext, callers []callSite, zeroCalls map[*moduleCall]string, root string) (string, bool) {
	// A module that no call creates makes every block in it absent, gated
	// or not: the call that would create the module is itself gated to zero.
	if len(ctxs) == 0 {
		var why []string
		for _, site := range callers {
			if r, ok := zeroCalls[site.call]; ok {
				why = append(why, r)
				continue
			}
			loc := fmt.Sprintf("%s:%d", relPath(root, site.call.file), site.call.line)
			why = append(why, fmt.Sprintf("module %q (%s) is in a module that no call creates", site.call.name, loc))
		}
		reason := "no call creates a module instance"
		if len(why) > 0 {
			reason += ": " + strings.Join(why, "; ")
		}
		return reason, true
	}

	attrName := ""
	if _, ok := b.attr("count"); ok {
		attrName = "count"
	} else if _, ok := b.attr("for_each"); ok {
		attrName = "for_each"
	} else {
		return "", false
	}
	attr, _ := b.attr(attrName)

	var reasons []string
	for _, ctx := range ctxs {
		v, notes := evalExpr(ctx.env, attr)
		var why string
		if attrName == "count" {
			if v.kind != kNumber || v.num != 0 {
				return "", false
			}
			why = "is 0"
		} else {
			if v.empty() != triTrue {
				return "", false
			}
			why = "is empty"
		}
		reasons = append(reasons, gateReason(attrName+" = "+attr.text+" "+why, ctx.origin, notes))
	}
	return strings.Join(reasons, "; "), true
}

// gateReason joins a gating fact with the call that makes it true and the
// bindings that explain it.
func gateReason(fact, origin string, notes []string) string {
	if origin == "" {
		if len(notes) == 0 {
			return fact
		}
		return fact + "; " + strings.Join(notes, "; ")
	}
	fact += " for " + origin
	if len(notes) == 0 {
		return fact
	}
	ns := append([]string(nil), notes...)
	if strings.HasPrefix(ns[0], origin+" ") {
		ns[0] = "which " + strings.TrimPrefix(ns[0], origin+" ")
		return fact + ", " + strings.Join(ns, "; ")
	}
	return fact + "; " + strings.Join(ns, "; ")
}
