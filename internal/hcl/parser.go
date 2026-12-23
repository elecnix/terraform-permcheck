// Package hcl provides a static HCL parser that extracts resource and data
// block types from terraform configuration files without running terraform
// plan. This enables permission validation in environments without AWS
// credentials (fork PRs, cold-check, etc.).
//
// The parser over-approximates: a resource type referenced in the code is
// included even when the plan would not create an instance, so the deploy
// role's policy covers everything it *could* manage. The one exception is a
// block that the files themselves gate to zero: a count or for_each that
// evaluates to zero for every module call in the tree cannot create an
// instance under this configuration, and gating.go marks it absent with the
// reason. A variable of the root module, a resource attribute and a computed
// value are unknown, so a block that depends on one stays checked.
package hcl

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// ResourceBlock is a single resource, data, ephemeral, action, list or import
// block extracted from a terraform file.
type ResourceBlock struct {
	Type string // terraform resource type, e.g. "aws_backup_vault"
	// Name is the terraform resource name, e.g. "this". An import block has no
	// label of its own, so its name comes from the address in its to
	// attribute, with any count or for_each index kept as terraform writes it
	// (this[0], this["k"]). A list block's label is its own.
	Name       string
	Mode       string   // "resource", "data", "ephemeral", "action", "list" or "import"
	Filename   string   // path to the file (populated by ParseDir)
	Line       int      // 1-based line number of the block declaration
	Attributes []string // top-level attribute names set in the block body
	// IncludeResource is set on a list block that asks for the full resource
	// of each result: include_resource = true, or an expression whose value
	// the files do not settle, since it may be true.
	IncludeResource bool
	// DisplayPath is Filename relative to the directory ParseDir walked,
	// for messages such as the reason a block is skipped. It is populated by
	// ParseDir.
	DisplayPath string
	// Absent is the reason the block creates no instance, such as a count
	// that is zero for every module call. It is empty when the block may
	// create one, and when the files do not settle the question. An action
	// block no live resource's action_trigger invokes creates no invocation,
	// and carries the reason it is skipped.
	Absent string
	// ActionRefs lists, on a resource block, the actions its lifecycle
	// action_trigger blocks name, as "type.name". It is nil for every other
	// kind of block.
	ActionRefs []string
}

// readFile is the single place ParseDir reads a .tf file from disk. It is a
// variable so tests can observe the read: every view derived from a parse
// must come from this one read, never from a second walk over the same tree.
//
// The swap is guarded because a test that replaces this function would
// otherwise write it while another test's ParseDir reads it. No test in this
// package runs in parallel today, so the race is latent rather than active,
// but it is one t.Parallel() away from being real. Production reads go
// through readFileAt, which takes the read lock.
var (
	readFileMu sync.RWMutex
	readFile   = os.ReadFile
)

// baseReadFile is what every swap restores. It is deliberately the package
// default rather than the reader that happened to be installed at swap time:
// unwinding into another swap's fake reader would leave a test running against
// a seam it did not install, which is never what a caller wants.
var baseReadFile = os.ReadFile

// swapReadFile installs fn as the reader and returns a function that restores
// the original. Intended for tests.
//
// Precondition: a swap must not be installed while another swap is still in
// force. Overlapping swaps are a caller error, not something this seam papers
// over — the second swap replaces the first reader, and the first restore then
// returns the package default out from under it. Every caller swaps once and
// restores once, and no test in this package runs in parallel, so the
// precondition holds. Callers that need nesting should coordinate at their own
// level rather than rely on this seam.
//
// The restore is unconditional. An earlier version tracked a generation
// counter so that an out-of-order restore would leave a newer swap installed.
// Since every restore targets the same package default, that counter guarded
// nothing: it could only ever be defeated by another restore, which would leave
// the package default installed anyway. Restoring straight to the default is
// the same end state with none of the bookkeeping, and it means no sequence of
// restores can leave a reader installed that the caller did not ask for.
func swapReadFile(fn func(string) ([]byte, error)) func() {
	readFileMu.Lock()
	readFile = fn
	readFileMu.Unlock()

	return func() {
		readFileMu.Lock()
		defer readFileMu.Unlock()
		readFile = baseReadFile
	}
}

// readFileAt reads path through the current seam. The reader is copied out
// under the lock and then called, so the swap can never change the function
// midway through a read.
func readFileAt(path string) ([]byte, error) {
	readFileMu.RLock()
	read := readFile
	readFileMu.RUnlock()
	return read(path)
}

// ParseDir walks a directory recursively, parses all .tf files and the
// .tfquery.hcl query files, and extracts every resource, data, ephemeral,
// action and list block of known cloud types (aws_*). Modules that a local
// module "source" names are parsed too, whether they sit inside the walked
// tree or beside it, because a call is the only thing that decides whether
// their resources are created.
//
// A variable of the root module is unknown: a -var, a tfvars file or TF_VAR
// can set it. A block whose count or for_each is zero for every call that
// reaches its module cannot create an instance, and ParseDir marks it absent
// with the reason, so a check can skip it and say why.
//
// An import block is reported with Mode "import", its type and name taken
// from the traversal in its to attribute; an import block whose to names no
// resource type is not reported.
//
// A local module source that does not exist is not followed, rather than
// failing the parse: a static check may run on a partial tree.
func ParseDir(dir string) ([]ResourceBlock, error) {
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve terraform root %q: %w", dir, err)
	}

	configs := map[string]*dirConfig{}
	var blocks []ResourceBlock

	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// Skip hidden directories
			if strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !isTerraformFile(path) {
			return nil
		}

		src, err := readFileAt(path)
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}

		fileBlocks := scanBlocks(path, tokenize(string(src)))
		blocks = append(blocks, resourcesOf(fileBlocks)...)
		configAt(configs, filepath.Dir(path)).absorb(fileBlocks)
		return nil
	})
	if err != nil {
		return nil, err
	}

	extra, err := followModules(configs)
	if err != nil {
		return nil, err
	}
	blocks = append(blocks, extra...)

	reasons := gate(configs, root)
	for i := range blocks {
		if reason, ok := reasons[keyOf(blocks[i].Filename, blocks[i].Line)]; ok {
			blocks[i].Absent = reason
		}
		blocks[i].DisplayPath = relPath(root, blocks[i].Filename)
	}
	markUntriggeredActions(blocks, configs, reasons)

	return blocks, nil
}

// parseFile extracts resource and data block types from a single .tf file's
// content. The filename parameter is stored on every ResourceBlock so clients
// can correlate resources to sources.
func parseFile(filename, src string) ([]ResourceBlock, error) {
	return resourcesOf(scanBlocks(filename, tokenize(src))), nil
}

// configAt returns the module of a directory, creating it when the walk
// reaches the directory for the first time.
func configAt(configs map[string]*dirConfig, dir string) *dirConfig {
	if cfg, ok := configs[dir]; ok {
		return cfg
	}
	cfg := newDirConfig(dir)
	configs[dir] = cfg
	return cfg
}

// resourcesOf projects the blocks of a file to the view a check reads,
// keeping the aws_ types in the order they appear. An import block is
// projected to the resource its to attribute names, and is dropped when the
// expression names no resource type.
func resourcesOf(blocks []*bodyBlock) []ResourceBlock {
	var out []ResourceBlock
	for _, b := range blocks {
		if b.kind == "import" {
			typ, name, ok := importTarget(b)
			if !ok || !strings.HasPrefix(typ, "aws_") {
				continue
			}
			out = append(out, ResourceBlock{
				Mode:     "import",
				Type:     typ,
				Name:     name,
				Filename: b.file,
				Line:     b.line,
			})
			continue
		}
		if b.kind != "resource" && b.kind != "data" && b.kind != "ephemeral" && b.kind != "action" && b.kind != "list" {
			continue
		}
		if !strings.HasPrefix(b.typ, "aws_") {
			continue
		}
		attrs := make([]string, 0, len(b.attrs))
		for _, a := range b.attrs {
			attrs = append(attrs, a.name)
		}
		out = append(out, ResourceBlock{
			Mode:            b.kind,
			Type:            b.typ,
			Name:            b.name,
			Filename:        b.file,
			Line:            b.line,
			Attributes:      attrs,
			IncludeResource: b.kind == "list" && listIncludesResource(b),
			ActionRefs:      b.actionRefs,
		})
	}
	return out
}

// markUntriggeredActions marks an action block that no live resource's
// lifecycle action_trigger in the same module invokes, so a check skips it and
// says why. Terraform can still run such an action with terraform plan -invoke
// or terraform apply -invoke, which the configuration does not show, so the
// reason names both. An action triggered only by a resource block that is
// itself absent (count = 0, or a module nothing creates) is untriggered too:
// applying this configuration runs neither. Every resource block counts as a
// possible trigger, whatever provider it belongs to: a terraform_data or
// random_pet resource can run an AWS action from its action_trigger, although
// its own block is not projected to a ResourceBlock. configs holds every
// block of every module directory and absent holds the reasons gate worked
// out for the blocks that create no instance.
func markUntriggeredActions(blocks []ResourceBlock, configs map[string]*dirConfig, absent map[string]string) {
	triggered := map[string]map[string]bool{}
	for dir, cfg := range configs {
		for _, b := range cfg.resources {
			if b.kind != "resource" {
				continue
			}
			if _, gone := absent[keyOf(b.file, b.line)]; gone {
				continue
			}
			for _, ref := range b.actionRefs {
				if triggered[dir] == nil {
					triggered[dir] = map[string]bool{}
				}
				triggered[dir][ref] = true
			}
		}
	}
	for i := range blocks {
		b := &blocks[i]
		if b.Mode != "action" || b.Absent != "" {
			continue
		}
		if triggered[filepath.Dir(b.Filename)][b.Type+"."+b.Name] {
			continue
		}
		b.Absent = "no resource action_trigger in this module invokes it, so applying this configuration runs no action; terraform plan -invoke or terraform apply -invoke can still run it"
	}
}

// isTerraformFile reports whether a file name is one of the files terraform
// reads configuration from: a .tf file, or a .tfquery.hcl file that holds
// terraform query list blocks.
func isTerraformFile(path string) bool {
	return strings.HasSuffix(path, ".tf") || strings.HasSuffix(path, ".tfquery.hcl")
}

// listIncludesResource reports whether a list block asks for the full resource
// of each result. An include_resource whose value the files do not settle may
// be true, so it counts as asking for it.
func listIncludesResource(b *bodyBlock) bool {
	a, ok := b.attr("include_resource")
	if !ok {
		return false
	}
	v, _ := evalExpr(newEnv(), a)
	if v.kind == kBool {
		return v.b
	}
	return true
}

// keyOf keys a block by its position.
func keyOf(file string, line int) string {
	return file + ":" + fmt.Sprint(line)
}

// followModules reads every local module directory that a call in the tree
// names and the walk did not reach, along with the calls of those modules in
// turn. It returns the resource blocks of the directories it read.
//
// A module directory that is not there is not followed, because a static
// check may run on a partial tree. A file that is there and cannot be read
// is an error: dropping it would drop resources from the check.
func followModules(configs map[string]*dirConfig) ([]ResourceBlock, error) {
	visited := map[string]bool{}
	var extra []ResourceBlock
	for {
		var next []string
		for _, cfg := range configs {
			for _, call := range cfg.calls {
				if call.dir == "" || visited[call.dir] {
					continue
				}
				if _, ok := configs[call.dir]; ok {
					continue
				}
				visited[call.dir] = true
				next = append(next, call.dir)
			}
		}
		if len(next) == 0 {
			return extra, nil
		}
		slices.Sort(next)
		for _, dir := range next {
			fileBlocks, err := readModuleDir(dir)
			if err != nil {
				return nil, err
			}
			cfg := configAt(configs, dir)
			cfg.absorb(fileBlocks)
			extra = append(extra, resourcesOf(fileBlocks)...)
		}
	}
}

// readModuleDir reads the .tf files of a module directory, without
// descending into its subdirectories: a module is the files of one
// directory, and a subdirectory joins it only through its own call. A
// directory that is not there yields no block; any other failure is an
// error, because dropping a file would drop its resources from the check.
func readModuleDir(dir string) ([]*bodyBlock, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read module directory %s: %w", dir, err)
	}
	var blocks []*bodyBlock
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") || !isTerraformFile(e.Name()) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		src, err := readFileAt(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("read module file %s: %w", path, err)
		}
		blocks = append(blocks, scanBlocks(path, tokenize(string(src)))...)
	}
	return blocks, nil
}
