package check

import (
	"errors"

	"github.com/elecnix/terraform-permcheck/internal/hcl"
	"github.com/elecnix/terraform-permcheck/internal/iam"
	"github.com/elecnix/terraform-permcheck/internal/plan"
)

// staticMutationOps are the operations static mode checks, in report order.
var staticMutationOps = []string{"create", "update", "delete"}

// staticChanges turns the parsed HCL blocks into the resource changes worth
// validating. It resolves each type's schema once, picks the operations that
// add a permission the create check does not already cover, and emits one
// entry per block and operation. Each entry carries its own block's
// attributes, so a permission gated on an attribute that only one block of a
// type sets is checked, and reported on that block.
//
// A data block emits one read change of type "data." + its type, which needs
// the read actions of the data source, or is reported as unresolved when the
// table lacks the type. An ephemeral block emits one open change of type
// "ephemeral." + its type, checked for the actions its open needs, or is
// reported unresolved the same way. An action block emits one invoke change of
// type "action." + its type, checked for the actions its invoke needs, or is
// reported unresolved the same way. Like a resource block of its type, each
// counts once per type.
//
// An import block emits one import change, checked for the type's read and
// import requirements, when those add any permission. Like a resource block
// of its type, it counts once per type.
//
// A block that creates no instance, because its count or for_each is zero for
// every module call, contributes no change and is returned instead as
// Skipped, with the reason the parser worked out. It is not checked and does
// not count.
//
// A list block, which terraform query reads from a .tfquery.hcl file, emits
// one list change of its own resource type, checked for the type's list
// requirements plus its read requirements when the block sets
// include_resource. A type that knows no list operation is reported as
// unresolved, since a list never falls back to create. Like a resource block
// of its type, it counts once per type.
//
// A type the resolver does not know gets one entry per block, an import block
// as an import, a data block as a read, an ephemeral block as an open, an
// action block as an invoke, a list block as a list and a resource block as a
// create, so validation reports every address of it as unresolved. It does not
// count as checked. A failed lookup (iam.ErrLookupFailed) is returned as an
// error.
//
// It returns the changes, the number of distinct resource types checked
// (which is not len(changes)), and the blocks no call creates.
func staticChanges(blocks []hcl.ResourceBlock, resolver iam.Resolver) ([]*plan.ResourceChange, int, []Skipped, error) {
	var changes []*plan.ResourceChange
	var skipped []Skipped
	checked := 0

	opsByType := make(map[string][]string)
	importByType := make(map[string]bool)
	listByType := make(map[string]bool)
	resolved := make(map[string]bool)
	unresolved := make(map[string]bool)
	counted := make(map[string]bool)
	for _, b := range blocks {
		typ := b.Type
		switch b.Mode {
		case "data", "ephemeral", "action":
			typ = b.Mode + "." + b.Type
		}
		if b.Absent != "" {
			skipped = append(skipped, Skipped{Resource: typ + "." + b.Name, File: b.DisplayPath, Line: b.Line, Reason: b.Absent})
			continue
		}
		if !resolved[typ] {
			resolved[typ] = true
			schema, err := resolver.Resolve(typ)
			if errors.Is(err, iam.ErrLookupFailed) {
				return nil, 0, nil, err
			}
			if err != nil {
				unresolved[typ] = true
			} else {
				opsByType[typ] = staticOpsFor(schema)
				importByType[typ] = staticImportWorth(schema)
				_, listByType[typ] = schema.Requirements("list")
			}
		}
		change := "create"
		switch b.Mode {
		case "import":
			change = plan.Import
		case "data":
			change = plan.Read
		case "ephemeral":
			change = plan.Open
		case "action":
			change = plan.Invoke
		case "list":
			change = plan.List
		}

		// A list block describes a query of the remote resources and not the
		// resources themselves, so like an import it carries no attribute
		// presence: a gate on a resource attribute holds. include_resource is
		// the block's own argument and travels in its own field.
		var attrs map[string]bool
		if b.Mode != "list" && len(b.Attributes) > 0 {
			attrs = make(map[string]bool, len(b.Attributes))
			for _, a := range b.Attributes {
				attrs[a] = true
			}
		}
		includeResource := b.Mode == "list" && b.IncludeResource

		if unresolved[typ] || (b.Mode == "list" && !listByType[typ]) {
			changes = append(changes, &plan.ResourceChange{Type: typ, Name: b.Name, Change: change, Attributes: attrs, IncludeResource: includeResource})
			continue
		}
		if b.Mode == "data" || b.Mode == "ephemeral" || b.Mode == "action" || b.Mode == "list" {
			if !counted[typ] {
				counted[typ] = true
				checked++
			}
			changes = append(changes, &plan.ResourceChange{Type: typ, Name: b.Name, Change: change, Attributes: attrs, IncludeResource: includeResource})
			continue
		}
		if b.Mode == "import" {
			if !importByType[typ] {
				continue
			}
			if !counted[typ] {
				counted[typ] = true
				checked++
			}
			changes = append(changes, &plan.ResourceChange{Type: typ, Name: b.Name, Change: plan.Import})
			continue
		}
		ops := opsByType[typ]
		if len(ops) == 0 {
			continue
		}
		if !counted[typ] {
			counted[typ] = true
			checked++
		}

		for _, op := range ops {
			changes = append(changes, &plan.ResourceChange{
				Type:       typ,
				Name:       b.Name,
				Change:     op,
				Attributes: attrs,
			})
		}
	}

	return changes, checked, skipped, nil
}

// staticImportWorth reports whether an import of the type is worth checking:
// its read and import requirements are what the validator checks for an
// import, and a schema that describes neither adds nothing to report.
func staticImportWorth(schema *iam.Schema) bool {
	read, hasRead := schema.Requirements("read")
	imp, hasImport := schema.Requirements("import")
	if !hasRead && !hasImport {
		return false
	}
	return len(read)+len(imp) > 0
}

// staticOpsFor picks the mutation operations a schema makes worth checking.
// "create" is always worth it when the schema defines it. Another operation is
// worth it only when it carries at least one requirement the create set does
// not: the validator falls back to create when an operation is absent, and an
// operation whose requirements the create check already reports would repeat
// that result. A requirement is an action and the gate of its path, so an
// action that create reaches only on a gated or best-effort path does not
// cover the same action on another path. The create of an aws_iam_role
// reaches iam:DeleteRole only in a best-effort cleanup, while its delete
// always calls it. Read and list are not mutation operations and are never
// checked.
func staticOpsFor(schema *iam.Schema) []string {
	createReqs, _ := schema.Requirements("create")
	create := make(map[iam.Requirement]bool, len(createReqs))
	for _, r := range createReqs {
		create[r] = true
	}

	var ops []string
	for _, op := range staticMutationOps {
		reqs, _ := schema.Requirements(op)
		if len(reqs) == 0 {
			continue
		}
		if op != "create" {
			distinct := false
			for _, r := range reqs {
				if !create[r] {
					distinct = true
					break
				}
			}
			if !distinct {
				continue
			}
		}
		ops = append(ops, op)
	}
	return ops
}
