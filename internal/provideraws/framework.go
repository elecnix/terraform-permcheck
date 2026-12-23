package provideraws

import (
	"go/ast"
	"go/token"
	"reflect"
	"regexp"
	"strconv"
	"strings"
)

// frameworkAnnotationRE matches the @FrameworkResource or @FrameworkDataSource
// annotation of a Terraform Plugin Framework type. The provider spells each
// three ways:
//
//	// @FrameworkResource("aws_api_gateway_account", name="Account")
//	// @FrameworkResource( "aws_datazone_domain", name="Domain")
//	// @FrameworkResource(aws_verifiedpermissions_policy, name="Policy")
//	// @FrameworkDataSource("aws_synthetics_runtime_versions", name="Runtime Versions")
var frameworkAnnotationRE = regexp.MustCompile(`@Framework(Resource|DataSource)\(\s*"?(aws_[A-Za-z0-9_]+)"?\s*[,)]`)

// ephemeralAnnotationRE matches the @EphemeralResource annotation of a
// Terraform Plugin Framework ephemeral resource. The provider spells the type
// quoted or unquoted, as in:
//
//	// @EphemeralResource("aws_kms_secrets", name="Secrets")
//	// @EphemeralResource(aws_eks_cluster_auth, name="ClusterAuth")
//	// @EphemeralResource( "aws_demo_thing", name="Thing")
var ephemeralAnnotationRE = regexp.MustCompile(`@EphemeralResource\(\s*"?(aws_[A-Za-z0-9_]+)"?\s*[,)]`)

// listResourceAnnotationRE matches the @SDKListResource and
// @FrameworkListResource annotations of a terraform-provider-aws list
// resource, which serves a terraform query list block. The provider spells the
// type quoted or unquoted, as in:
//
//	// @SDKListResource("aws_flow_log")
//	// @FrameworkListResource("aws_mailmanager_ingress_point")
//	// @FrameworkListResource(aws_demo_thing, name="Thing")
var listResourceAnnotationRE = regexp.MustCompile(`@(?:SDK|Framework)ListResource\(\s*"?(aws_[A-Za-z0-9_]+)"?\s*[,)]`)

// listResourceType returns the resource type an @SDKListResource or
// @FrameworkListResource annotation in src names, or "".
func listResourceType(src string) string {
	if m := listResourceAnnotationRE.FindStringSubmatch(src); m != nil {
		return m[1]
	}
	return ""
}

// actionAnnotationRE matches the @Action annotation of a Terraform Plugin
// Framework action. The provider spells the type quoted or unquoted, as in:
//
//	// @Action("aws_elasticache_apply_service_update", name="Apply Service Update")
//	// @Action(aws_codebuild_start_build, name="CodeBuild Start Build")
var actionAnnotationRE = regexp.MustCompile(`@Action\(\s*"?(aws_[A-Za-z0-9_]+)"?\s*[,)]`)

// frameworkActionType returns the action type an @Action annotation in src
// names, or "".
func frameworkActionType(src string) string {
	if m := actionAnnotationRE.FindStringSubmatch(src); m != nil {
		return m[1]
	}
	return ""
}

// frameworkEphemeralType returns the ephemeral resource type an
// @EphemeralResource annotation in src names, or "".
func frameworkEphemeralType(src string) string {
	if m := ephemeralAnnotationRE.FindStringSubmatch(src); m != nil {
		return m[1]
	}
	return ""
}

// frameworkResourceType returns the resource type a @FrameworkResource
// annotation in src names, or "".
func frameworkResourceType(src string) string {
	return frameworkAnnotationType(src, "Resource")
}

// frameworkDataSourceType returns the data source type a
// @FrameworkDataSource annotation in src names, or "".
func frameworkDataSourceType(src string) string {
	return frameworkAnnotationType(src, "DataSource")
}

// frameworkAnnotationType returns the type the @Framework<kind> annotation in
// src names, or "".
func frameworkAnnotationType(src, kind string) string {
	for _, m := range frameworkAnnotationRE.FindAllStringSubmatch(src, -1) {
		if m[1] == kind {
			return m[2]
		}
	}
	return ""
}

// frameworkOperations maps the methods of a framework resource type to the
// operation each implements.
var frameworkOperations = []struct{ method, op string }{
	{"Create", "create"}, {"Read", "read"}, {"Update", "update"}, {"Delete", "delete"}, {"ImportState", "import"},
}

// frameworkEphemeralOperations maps the lifecycle methods of a framework
// ephemeral resource type to the operation each implements. The framework's
// embedded base types implement Renew and Close as no-ops, so a type that
// defines neither binds nothing for them and its entry carries open only.
var frameworkEphemeralOperations = []struct{ method, op string }{
	{"Open", "open"}, {"Renew", "renew"}, {"Close", "close"},
}

// frameworkActionOperations maps the method of a framework action type to the
// operation it implements. An action invokes, and does so through Invoke only.
var frameworkActionOperations = []struct{ method, op string }{
	{"Invoke", "invoke"},
}

// frameworkListOperations maps the method of a list resource type to the
// operation it implements. A list resource lists, and does so through List
// only; both @SDKListResource and @FrameworkListResource types implement that
// method.
var frameworkListOperations = []struct{ method, op string }{
	{"List", "list"},
}

// frameworkResourceStruct returns the type a framework resource's annotated
// constructor builds, as in
//
//	// @FrameworkResource("aws_s3_bucket_lifecycle_configuration", ...)
//	func newResourceBucketLifecycleConfiguration(context.Context) (resource.ResourceWithConfigure, error) {
//		r := &resourceBucketLifecycleConfiguration{}
//
// The constructor is the function whose doc comment holds the annotation, and
// the type is the first composite literal of a named type in its body, or a
// local variable of a named type the body returns the address of, as in
//
//	var r applyServiceUpdateAction
//	r.SetDefaultInvokeTimeout(1 * time.Hour)
//	return &r, nil
//
// It returns "" when the file has no such constructor.
func frameworkResourceStruct(f *ast.File) string {
	return frameworkStruct(f, frameworkResourceType)
}

// frameworkDataSourceStruct is frameworkResourceStruct for a
// @FrameworkDataSource: the type the annotated constructor builds.
func frameworkDataSourceStruct(f *ast.File) string {
	return frameworkStruct(f, frameworkDataSourceType)
}

// frameworkEphemeralStruct is frameworkResourceStruct for an
// @EphemeralResource: the type the annotated constructor builds.
func frameworkEphemeralStruct(f *ast.File) string {
	return frameworkStruct(f, frameworkEphemeralType)
}

// frameworkActionStruct is frameworkResourceStruct for an @Action: the type
// the annotated constructor builds.
func frameworkActionStruct(f *ast.File) string {
	return frameworkStruct(f, frameworkActionType)
}

// frameworkListStruct is frameworkResourceStruct for a list resource: the type
// the annotated constructor builds.
func frameworkListStruct(f *ast.File) string {
	return frameworkStruct(f, listResourceType)
}

// frameworkStruct returns the type an annotated constructor builds, for the
// annotation kind annotation matches.
func frameworkStruct(f *ast.File, annotation func(string) string) string {
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Recv != nil || fd.Body == nil || fd.Doc == nil || annotation(fd.Doc.Text()) == "" {
			continue
		}
		return returnedStructType(fd.Body)
	}
	return ""
}

// returnedStructType returns the named type a constructor body builds: the
// first composite literal of a named type in it, or, when it builds none, the
// type of the local variable its return statement returns the address of. A
// constructor that declares the type in a local variable and returns its
// address, as some actions do, names its type only that way. Only the
// constructor's own top-level statements declare the returned variable, so a
// local a nested block or function literal redeclares under the same name
// cannot change the type found.
func returnedStructType(body *ast.BlockStmt) string {
	if name := firstCompositeType(body); name != "" {
		return name
	}
	locals := map[string]string{}
	for _, stmt := range body.List {
		switch stmt := stmt.(type) {
		case *ast.DeclStmt:
			if gd, ok := stmt.Decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
				for _, spec := range gd.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok || vs.Type == nil {
						continue
					}
					if id, ok := vs.Type.(*ast.Ident); ok {
						for _, name := range vs.Names {
							locals[name.Name] = id.Name
						}
					}
				}
			}
		case *ast.AssignStmt:
			for i, rhs := range stmt.Rhs {
				lit, ok := rhs.(*ast.UnaryExpr)
				if ok && lit.Op == token.AND {
					rhs = lit.X
				}
				cl, ok := rhs.(*ast.CompositeLit)
				if !ok || i >= len(stmt.Lhs) {
					continue
				}
				if id, ok := cl.Type.(*ast.Ident); ok {
					if lhs, ok := stmt.Lhs[i].(*ast.Ident); ok {
						locals[lhs.Name] = id.Name
					}
				}
			}
		}
	}
	for _, stmt := range body.List {
		ret, ok := stmt.(*ast.ReturnStmt)
		if !ok {
			continue
		}
		for _, r := range ret.Results {
			if id := returnedIdent(r); id != "" {
				if t := locals[id]; t != "" {
					return t
				}
			}
		}
	}
	return ""
}

// firstCompositeType returns the type of the first composite literal of a
// named type in body, or "".
func firstCompositeType(body *ast.BlockStmt) string {
	name := ""
	ast.Inspect(body, func(n ast.Node) bool {
		if name != "" {
			return false
		}
		if lit, ok := n.(*ast.CompositeLit); ok {
			if id, ok := lit.Type.(*ast.Ident); ok {
				name = id.Name
			}
		}
		return true
	})
	return name
}

// returnedIdent returns the identifier a return expression returns, directly
// or through its address, or "".
func returnedIdent(e ast.Expr) string {
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = u.X
	}
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// frameworkFuncs binds each operation of a framework resource to the method
// of its type that implements it. A method the type gets from an embedded
// type of another package, such as framework.WithNoOpDelete, binds nothing.
//
// A method the type gets from an embedded type of the package may call
// methods on its receiver that only the embedding type declares, as the
// security group rules do: securityGroupRuleResource.Create calls
// r.securityGroupRule.create, which securityGroupIngressRuleResource
// implements. Those methods of typeName are bound to the operation too,
// without the guards of their call sites.
func (p *Package) frameworkFuncs(typeName string) map[string][]string {
	return p.frameworkMethods(typeName, frameworkOperations)
}

// frameworkEphemeralFuncs binds each lifecycle operation of a framework
// ephemeral resource to the Open, Renew or Close method of its type. An
// operation the type does not declare itself is absent: the embedded base
// types of the provider framework implement Renew and Close as no-ops.
func (p *Package) frameworkEphemeralFuncs(typeName string) map[string][]string {
	return p.frameworkMethods(typeName, frameworkEphemeralOperations)
}

// frameworkActionFuncs binds the invoke operation of a framework action to
// the Invoke method of its type.
func (p *Package) frameworkActionFuncs(typeName string) map[string][]string {
	return p.frameworkMethods(typeName, frameworkActionOperations)
}

// frameworkListFuncs binds the list operation of a list resource to the List
// method of its type.
func (p *Package) frameworkListFuncs(typeName string) map[string][]string {
	return p.frameworkMethods(typeName, frameworkListOperations)
}

// frameworkMethods binds each operation of a framework type to the method
// that implements it.
func (p *Package) frameworkMethods(typeName string, operations []struct{ method, op string }) map[string][]string {
	funcs := make(map[string][]string)
	for _, m := range operations {
		key := p.idx.method(typeName, m.method)
		if key == "" {
			continue
		}
		funcs[m.op] = []string{key}
		for _, name := range p.idx.virtual[key] {
			if v := p.idx.method(typeName, name); v != "" && v != key {
				funcs[m.op] = append(funcs[m.op], v)
			}
		}
	}
	return funcs
}

// frameworkDataSourceFuncs binds the read operation of a framework data source
// to the Read method of its type. A data source reads only, so no other
// operation is bound.
func (p *Package) frameworkDataSourceFuncs(typeName string) map[string][]string {
	key := p.idx.method(typeName, "Read")
	if key == "" {
		return nil
	}
	funcs := map[string][]string{"read": {key}}
	for _, name := range p.idx.virtual[key] {
		if v := p.idx.method(typeName, name); v != "" && v != key {
			funcs["read"] = append(funcs["read"], v)
		}
	}
	return funcs
}

// method returns the index key of the method typeName declares or gets from
// a struct type of the package it embeds, or "".
func (idx *pkgIndex) method(typeName, name string) string {
	seen := make(map[string]bool)
	queue := []string{typeName}
	for len(queue) > 0 {
		t := queue[0]
		queue = queue[1:]
		if seen[t] {
			continue
		}
		seen[t] = true
		if key := methodKey(t, name); idx.has(key) {
			return key
		}
		queue = append(queue, idx.embeds[t]...)
	}
	return ""
}

// methodKey is the index key of a method: its receiver type and its name,
// as in "resourceBucketLifecycleConfiguration.Create". Framework resources of
// one package all have a Create method, so the name alone is ambiguous.
func methodKey(typeName, method string) string {
	return typeName + "." + method
}

// receiverType returns the name of a method's receiver type, without the
// pointer and the type parameters, or "" for a plain function.
func receiverType(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return ""
	}
	t := fd.Recv.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	if id, ok := unwrapIndex(t).(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// receiverName returns the name a method binds its receiver to, or "".
func receiverName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 || len(fd.Recv.List[0].Names) == 0 {
		return ""
	}
	return fd.Recv.List[0].Names[0].Name
}

// modelTable maps each struct type of a package to the attribute each of its
// fields holds, from the fields' tfsdk tags: Policy types.String
// `tfsdk:"policy"` maps Policy to "policy". Fields of an embedded struct of the
// same package are promoted.
type modelTable map[string]map[string]string

// structTypes returns the struct types the files declare, by name.
func structTypes(files []*ast.File) map[string]*ast.StructType {
	structs := make(map[string]*ast.StructType)
	for _, f := range files {
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				if st, ok := ts.Type.(*ast.StructType); ok {
					structs[ts.Name.Name] = st
				}
			}
		}
	}
	return structs
}

// newEmbedTable maps each struct type of the files to the struct types of
// the same files it embeds.
func newEmbedTable(files []*ast.File) map[string][]string {
	structs := structTypes(files)
	out := make(map[string][]string)
	for name, st := range structs {
		for _, field := range st.Fields.List {
			if len(field.Names) > 0 {
				continue
			}
			t := field.Type
			if star, ok := t.(*ast.StarExpr); ok {
				t = star.X
			}
			if id, ok := t.(*ast.Ident); ok && structs[id.Name] != nil {
				out[name] = append(out[name], id.Name)
			}
		}
	}
	return out
}

// newModelTable reads the tfsdk-tagged struct types of the files.
func newModelTable(files []*ast.File) modelTable {
	structs := structTypes(files)
	table := make(modelTable)
	var fields func(name string, seen map[string]bool) map[string]string
	fields = func(name string, seen map[string]bool) map[string]string {
		st := structs[name]
		if st == nil || seen[name] {
			return nil
		}
		seen[name] = true
		out := make(map[string]string)
		for _, field := range st.Fields.List {
			if len(field.Names) == 0 {
				if id, ok := field.Type.(*ast.Ident); ok {
					for k, v := range fields(id.Name, seen) {
						out[k] = v
					}
				}
				continue
			}
			attr := tfsdkTag(field.Tag)
			if attr == "" {
				continue
			}
			for _, n := range field.Names {
				out[n.Name] = attr
			}
		}
		return out
	}
	for name := range structs {
		if m := fields(name, map[string]bool{}); len(m) > 0 {
			table[name] = m
		}
	}
	return table
}

// tfsdkTag returns the attribute name a struct field's tfsdk tag gives, or "".
func tfsdkTag(tag *ast.BasicLit) string {
	if tag == nil {
		return ""
	}
	s, err := strconv.Unquote(tag.Value)
	if err != nil {
		return ""
	}
	attr, _, _ := strings.Cut(reflect.StructTag(s).Get("tfsdk"), ",")
	if attr == "-" {
		return ""
	}
	return attr
}

// bindModel records that variable name holds a value of the model type
// typeName, when the package declares that type with tfsdk tags.
func (c *walkContext) bindModel(name string, typ ast.Expr) {
	if star, ok := typ.(*ast.StarExpr); ok {
		typ = star.X
	}
	id, ok := typ.(*ast.Ident)
	if !ok || c.structs[id.Name] == nil {
		return
	}
	m := make(map[string]string, len(c.models)+1)
	for k, v := range c.models {
		m[k] = v
	}
	m[name] = id.Name
	c.models = m
}

// bindModelParams binds every parameter typed as a model.
func bindModelParams(ft *ast.FuncType, ctx *walkContext) {
	if ft == nil || ft.Params == nil || ctx.structs == nil {
		return
	}
	for _, param := range ft.Params.List {
		for _, name := range param.Names {
			ctx.bindModel(name.Name, param.Type)
		}
	}
}

// bindModelDecl binds the variables a declaration such as
// `var old, new dataLakeResourceModel` gives a model type.
func bindModelDecl(decl *ast.DeclStmt, ctx *walkContext) {
	gd, ok := decl.Decl.(*ast.GenDecl)
	if !ok || gd.Tok != token.VAR || ctx.structs == nil {
		return
	}
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok || vs.Type == nil {
			continue
		}
		for _, name := range vs.Names {
			ctx.bindModel(name.Name, vs.Type)
		}
	}
}

// modelAttribute returns the attribute a selector such as data.Policy reads,
// when data holds a model, or "".
func (c *walkContext) modelAttribute(expr ast.Expr) string {
	sel, ok := unwrapExpr(expr).(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return ""
	}
	typ, ok := c.models[id.Name]
	if !ok {
		return ""
	}
	return c.structs[typ][sel.Sel.Name]
}

// frameworkGuard returns the guard a framework resource's condition tests,
// read from the model the plan was decoded into, and the outcome under which
// it holds:
//
//	data.Policy.IsNull()                         presence of policy, when false
//	new.Configuration.Equal(old.Configuration)   change of configuration, when false
//
// Any other call tests nothing.
func frameworkGuard(call *ast.CallExpr, ctx *walkContext) ([]condGuard, bool) {
	if ctx == nil || ctx.models == nil {
		return nil, false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil, false
	}
	attr := ctx.modelAttribute(sel.X)
	if attr == "" {
		return nil, false
	}
	switch {
	case sel.Sel.Name == "IsNull" && len(call.Args) == 0:
		return []condGuard{{Attribute: attr}}, false
	case sel.Sel.Name == "Equal" && len(call.Args) == 1 && ctx.modelAttribute(call.Args[0]) == attr:
		return []condGuard{{Attribute: attr, Change: true}}, false
	}
	return nil, false
}
