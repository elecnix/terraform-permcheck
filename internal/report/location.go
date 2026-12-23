package report

import (
	"strings"

	"github.com/elecnix/terraform-permcheck/internal/hcl"
	"github.com/elecnix/terraform-permcheck/internal/iam"
)

// Locations maps each resource block, by its type and name, to the place
// that declares it. hcl.MapResources builds it.
type Locations map[string]hcl.Location

// Of returns where m's resource is declared. A list block is looked up by its
// terraform address list.<label>. A finding from a declared need has no
// resource block, so it has no location. Neither has a finding in a
// module: the map keys root-module blocks by type and name, and the same
// type and name in a module is another block. A plan address may carry a
// count or for_each index, which a block label never does, so the index is
// dropped before the lookup.
func (l Locations) Of(m iam.MissingAction) (hcl.Location, bool) {
	if m.Need != "" || m.ModuleAddress != "" {
		return hcl.Location{}, false
	}
	// A terraform query list block is addressed as list.<label>, and its label
	// alone scopes it, so a resource of the same type and name is another
	// block.
	if m.Change == "list" {
		loc, ok := l["list."+withoutIndex(m.ResourceName)]
		return loc, ok
	}
	loc, ok := l[m.ResourceType+"."+withoutIndex(m.ResourceName)]
	return loc, ok
}

// withoutIndex removes a count or for_each index from a resource name:
// cloudtrail[0] and cloudtrail["us-east-1"] become cloudtrail. A terraform
// name cannot hold a bracket, so the first one starts the index.
func withoutIndex(name string) string {
	if i := strings.IndexByte(name, '['); i >= 0 && strings.HasSuffix(name, "]") {
		return name[:i]
	}
	return name
}
