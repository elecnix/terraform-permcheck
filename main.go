// terraform-permcheck validates that a terraform deploy role has sufficient IAM
// permissions for every resource in a terraform plan.
//
// Usage:
//
//	terraform show -json plan.tfplan | terraform-permcheck validate --policy-file deploy_policy.json --cloud aws
//
//	terraform-permcheck validate --plan-file plan.json --policy-file deploy_policy.json --cloud aws
//
//	terraform show -json plan.tfplan | terraform-permcheck validate --policy-from-plan-output deploy_policy_json --cloud aws
//
//	terraform-permcheck validate --plan-file plan.json --policy-from-state-output deploy_policy_json --state-file state.json --cloud aws
//	terraform-permcheck validate --terraform-root ./terraform --policy-file deploy_policy.json --cloud aws
//
// Regenerate the embedded permissions table and the IAM service tables after
// changing TableProviderRefs or DefaultProviderRef:
//
//	go run . generate-permissions --out internal/permdata/permissions.json
//	go run internal/provideraws/gen_iam_services.go -provider <checkout>
//
// GitHub Actions annotations (warn, don't fail):
//
//	terraform show -json plan.tfplan | terraform-permcheck validate \
//	  --policy-file deploy_policy.json --cloud aws \
//	  --format github-annotations --exit-zero
//
//	# With file/line annotations (inline in the PR "Files changed" tab).
//	# --terraform-root without --plan-file is static HCL mode, so pass
//	# --plan-file - to read the plan from stdin:
//	terraform show -json plan.tfplan | terraform-permcheck validate \
//	  --plan-file - --policy-file deploy_policy.json --cloud aws \
//	  --format github-annotations --terraform-root . --exit-zero
//
// Print the policy the run needs, then check a deploy role against it:
//
//	terraform show -json plan.tfplan | terraform-permcheck validate \
//	  --cloud aws --format policy > deploy_policy.json
//	terraform-permcheck validate --plan-file plan.json \
//	  --policy-file deploy_policy.json --cloud aws
//
// JSON output (machine-readable, for CI integration):
//
//	terraform show -json plan.tfplan | terraform-permcheck validate \
//	  --plan-file - --policy-from-plan-output deploy_policy_json --cloud aws \
//	  --format json --terraform-root . --exit-zero
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/elecnix/terraform-permcheck/internal/check"
	"github.com/elecnix/terraform-permcheck/internal/config"
	"github.com/elecnix/terraform-permcheck/internal/hcl"
	"github.com/elecnix/terraform-permcheck/internal/iam"
	"github.com/elecnix/terraform-permcheck/internal/permdata"
	"github.com/elecnix/terraform-permcheck/internal/plan"
	"github.com/elecnix/terraform-permcheck/internal/provideraws"
	"github.com/elecnix/terraform-permcheck/internal/providerversion"
	"github.com/elecnix/terraform-permcheck/internal/report"
)

// errGapsFound is returned by validateCmd when permission gaps are detected
// and --exit-zero is not set. run() translates this to exit code 1.
var errGapsFound = errors.New("permission gaps found")

func main() {
	err := run(os.Args[1:])
	if code := exitCode(err); code == 2 {
		fmt.Fprintf(os.Stderr, "terraform-permcheck: %v\n", err)
		os.Exit(code)
	} else if code != 0 {
		os.Exit(code)
	}
}

// exitCode maps the result of run to the process exit code: 0 when the run
// passed, 1 when it found permission gaps, and 2 for any other error, such as
// bad input or a failed schema lookup.
func exitCode(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errGapsFound):
		return 1
	default:
		return 2
	}
}

// version is the single source of truth for the release version. Bump it in
// its own pull request, then tag that pull request's merge commit with the
// same value: the Release workflow refuses a tag that doesn't match. See
// "Releasing" in AGENTS.md. The version test derives its expectation from
// this constant.
const version = "v0.15.0"

// usage is the top-level help text.
const usage = `Usage: terraform-permcheck <command> [flags]

Commands:
  validate               check that an IAM policy grants what a Terraform plan or root needs
  generate-permissions   regenerate the embedded provider permissions table
  version                print the version
  help [command]         print this help, or the flags of a command

Run 'terraform-permcheck <command> -h' to list the flags of a command.
`

func run(args []string) error {
	if len(args) < 1 {
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("a command is required")
	}

	var err error
	switch args[0] {
	case "validate":
		err = validateCmd(args[1:])
	case "generate-permissions":
		err = generatePermissionsCmd(args[1:])
	case "version", "--version", "-version":
		if len(args) > 1 {
			return fmt.Errorf("unexpected argument %q", args[1])
		}
		fmt.Println("terraform-permcheck " + version)
	case "help", "-h", "--help", "-help":
		if len(args) > 1 && args[0] == "help" {
			return run([]string{args[1], "-h"})
		}
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("unknown command: %s", args[0])
	}
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	return err
}

// newFlagSet returns a flag set for a subcommand whose usage line shows
// synopsis after the command name.
func newFlagSet(name, synopsis string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: terraform-permcheck %s %s\n\nFlags:\n", name, synopsis)
		fs.PrintDefaults()
	}
	return fs
}

// parseFlags parses args into fs. Asked for help, it prints the usage to
// stdout and returns flag.ErrHelp, which run treats as success. On a bad flag
// or a positional argument it prints the usage to stderr and returns the
// error. A positional argument is an error because the flag package stops at
// it, so any flag after it would be dropped.
func parseFlags(fs *flag.FlagSet, args []string) error {
	// The flag package prints its own error message too; run's caller prints
	// the returned error instead.
	fs.SetOutput(io.Discard)
	err := fs.Parse(args)
	if err == nil && fs.NArg() > 0 {
		err = fmt.Errorf("unexpected argument %q (flags go before arguments, and %s takes none)", fs.Arg(0), fs.Name())
	}
	switch {
	case errors.Is(err, flag.ErrHelp):
		fs.SetOutput(os.Stdout)
		fs.Usage()
	case err != nil:
		fs.SetOutput(os.Stderr)
		fs.Usage()
	}
	return err
}

func validateCmd(args []string) error {
	fs := newFlagSet("validate", "[flags]")
	planFile := fs.String("plan-file", "", "path to terraform plan JSON, or - for stdin (default: stdin when --terraform-root is not set)")
	var policyFile pathList
	fs.Var(&policyFile, "policy-file", "path to IAM policy JSON; repeat it once per attached policy, and the run grants what any of them grants and denies what any of them denies (default: from config policy_files)")
	boundaryFile := fs.String("boundary-file", "", "path to the JSON of the permissions boundary that limits the policies: an action is granted only when the boundary allows it as well (default: from config boundary_file)")
	policyFromPlanOutput := fs.String("policy-from-plan-output", "", "read IAM policy from named output in plan JSON")
	policyFromStateOutput := fs.String("policy-from-state-output", "", "read IAM policy from named output in state JSON")
	stateFile := fs.String("state-file", "", "path to terraform state JSON, or - for stdin, for use with --policy-from-state-output (default: stdin)")
	cloudName := fs.String("cloud", "", "cloud provider: aws (required)")
	noFilter := fs.Bool("no-filter", false, "disable permission filtering (report all CFN schema permissions)")
	onlyRequired := fs.Bool("only-required", false, "suppress conditional permissions (show only unconditional [required] actions)")
	terraformRoot := fs.String("terraform-root", "", "root directory of terraform configuration for file/line annotations in github-annotations/json output; without --plan-file, also turns on static HCL mode")
	format := fs.String("format", "text", "output format: text, github-annotations, json, policy")
	exitZero := fs.Bool("exit-zero", false, "exit with code 0 even when permission gaps are found")
	configFile := fs.String("config", "", "path to permcheck config JSON (default: ./permcheck.json if present)")
	showExcluded := fs.Bool("show-excluded", false, "list config-excluded permissions in the report (default: suppressed silently)")
	principal := fs.String("principal", "", "also check the needs the config declares for this principal (needs without a principal are always checked; without this flag, the needs of every principal in the config's principals map are checked)")
	strictResources := fs.Bool("strict-resources", false, "report an action as unverified when its target ARN is unknown and the policy grants it only on some resources (default: from config strict_resources)")
	allowUnresolved := fs.Bool("allow-unresolved-types", false, "report resource types no schema source knows but do not fail the run on them (default: from config allow_unresolved_types)")
	awsProviderVersion := fs.String("aws-provider-version", "", "check against the requirements of this AWS provider major version, such as 5 or 5.100.0 (default: from config aws_provider_version, else the version the .terraform.lock.hcl under --terraform-root or in the working directory pins, else the plan's version constraint, else the newest the embedded table holds)")
	providerSource := fs.String("provider-source", os.Getenv(check.ProviderSourceEnv), "where provider-source permissions come from: embedded (the table built into the binary) or live (clone and parse terraform-provider-aws) (default: $"+check.ProviderSourceEnv+", else embedded)")

	if err := parseFlags(fs, args); err != nil {
		return err
	}

	outFormat, err := report.ParseFormat(*format)
	if err != nil {
		return err
	}
	policyFormat := outFormat == report.Policy
	// The policy format prints a policy document instead of checking one, so
	// a flag that names a policy to check contradicts it.
	if policyFormat {
		var conflict string
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "policy-file", "policy-from-plan-output", "policy-from-state-output", "boundary-file":
				if conflict == "" {
					conflict = f.Name
				}
			}
		})
		if conflict != "" {
			return fmt.Errorf("--format policy prints a policy and checks none, so it takes no --%s", conflict)
		}
	}
	source, err := check.ParseProviderSource(*providerSource)
	if err != nil {
		return err
	}

	// Load the config (auto-discover ./permcheck.json unless --config
	// overrides). Missing default config is fine; an explicit --config path
	// that fails to load is fatal.
	cfg, err := loadConfig(*configFile)
	if err != nil {
		return err
	}
	// An explicit --strict-resources or --allow-unresolved-types, true or
	// false, overrides the config. Any --policy-file or --boundary-file
	// flag replaces the config's list or path, so a flag and the config
	// never combine.
	strict := cfg.StrictResources
	allowUnresolvedTypes := cfg.AllowUnresolvedTypes
	policyFiles := cfg.PolicyFiles
	boundary := cfg.BoundaryFile
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "strict-resources":
			strict = *strictResources
		case "allow-unresolved-types":
			allowUnresolvedTypes = *allowUnresolved
		case "policy-file":
			policyFiles = policyFile
		case "boundary-file":
			boundary = *boundaryFile
		}
	})
	if policyFormat {
		// The policy format reads no policy: the config's policy files and
		// boundary have nothing to limit.
		policyFiles, boundary = nil, ""
	}
	opts := check.Options{
		Filter: check.Filter{
			NoFilter:        *noFilter,
			OnlyRequired:    *onlyRequired,
			StrictResources: strict,
		},
		Exclusions: cfg.Exclude,
		OutOfBand:  cfg.OutOfBand,
		Needs:      cfg.Needs,
		Principal:  *principal,
		Principals: cfg.Principals,

		ResourceControlPolicies: cfg.ResourceControlPolicies,
		ResourceAccounts:        cfg.ResourceAccounts,
		ResourcePolicies:        cfg.ResourcePolicies,

		AllowUnresolvedTypes: allowUnresolvedTypes,
		RequirementsOnly:     policyFormat,
	}
	hints := check.VersionHints{Explicit: cfg.AWSProviderVersion, ExplicitFrom: check.ExplicitFromConfig}
	if *awsProviderVersion != "" {
		hints.Explicit, hints.ExplicitFrom = *awsProviderVersion, "--aws-provider-version"
	}
	if hints.Explicit == "" {
		if err := findLockedVersion(&hints, *terraformRoot); err != nil {
			return err
		}
	}
	// resolver picks the provider version the requirements come from. The
	// first lookup prints the line that says which version the run reads and
	// what named it, so a run with nothing to check prints nothing.
	resolver := func(planRaw []byte, static bool) error {
		hints.Static = static
		if hints.Explicit == "" && hints.Locked == "" {
			hints.Constraints = providerversion.Constraints(planRaw)
		}
		choice, err := check.ChooseProviderRef(hints)
		if err != nil {
			return err
		}
		opts.Resolver = &noticeResolver{Resolver: check.ResolverFor(source, choice.Ref), notice: choice.Notice}
		return nil
	}

	sources := check.Sources{
		PlanFile:      *planFile,
		TerraformRoot: *terraformRoot,
		Policy: check.PolicySource{
			Files:        policyFiles,
			BoundaryFile: boundary,
			PlanOutput:   *policyFromPlanOutput,
			StateOutput:  *policyFromStateOutput,
			StateFile:    *stateFile,
			Optional:     policyFormat || check.MappedOnly(opts),
		},
	}
	stdin := processStdin()
	static := sources.Static()

	// Build resource-to-file location map when --terraform-root is set, for
	// the file= and line= parameters of annotations. A plan names resources
	// by address, and the parser knows the address of root-module blocks
	// only, so plan mode maps those. Static mode checks every block it
	// parsed, so it maps every block.
	//
	// The paths are anchored to the directory a consumer resolves them
	// against, which is the repository root rather than the terraform root:
	// the terraform root is often a subdirectory of the repository, and a
	// path relative to it alone names a file the repository does not have.
	var locations report.Locations
	if *terraformRoot != "" {
		mapResources := hcl.MapRootResources
		if static {
			mapResources = hcl.MapResources
		}
		var locErr error
		locations, locErr = mapResources(*terraformRoot, annotationAnchor())
		if locErr != nil {
			// Non-fatal: continue without file locations.
			fmt.Fprintf(os.Stderr, "terraform-permcheck: building file map: %v\n", locErr)
		}
	}

	if err := sources.Validate(stdin); err != nil {
		return err
	}
	prefix, err := check.CloudPrefix(*cloudName)
	if err != nil {
		return err
	}
	if static {
		if sources.StdinIgnored(stdin) {
			fmt.Fprintln(os.Stderr, "terraform-permcheck: --terraform-root without --plan-file runs static HCL mode; stdin is ignored. Pass --plan-file - to check a piped plan.")
		}
		if err := resolver(nil, true); err != nil {
			return err
		}
		return validateStaticHCL(*terraformRoot, sources.Policy, opts, outFormat, *exitZero, locations, *showExcluded)
	}

	planRaw, err := sources.ReadPlan(stdin)
	if err != nil {
		return err
	}
	// A run without a --policy-* source checks the needs of mapped
	// principals only, so it has no policy to load.
	var loadPolicy func() (check.Documents, error)
	if sources.Policy.Given() && !policyFormat {
		docs, err := sources.Policy.Load(planRaw, stdin.Read)
		if err != nil {
			return err
		}
		loadPolicy = func() (check.Documents, error) { return docs, nil }
	}
	changes, err := plan.Parse(planRaw, prefix)
	if err != nil {
		return fmt.Errorf("parse plan: %w", err)
	}
	data, err := plan.ParseDataSources(planRaw)
	if err != nil {
		return fmt.Errorf("parse plan: %w", err)
	}
	if err := resolver(planRaw, false); err != nil {
		return err
	}

	res, err := check.Run(check.FromPlan(changes).WithDataSources(data), loadPolicy, opts)
	if err != nil {
		return err
	}

	return reportResult(res, outFormat, *exitZero, *showExcluded, locations)
}

// findLockedVersion reads the AWS provider version from a .terraform.lock.hcl
// into hints: the one in the terraform root, else the one in the working
// directory, where `terraform show -json` ran when the plan comes from a
// pipe. A plan JSON does not name its root module's directory, so a
// terraform root above several root modules cannot pick one of their lock
// files. The directories searched without a lock file go in hints.Searched.
func findLockedVersion(hints *check.VersionHints, root string) error {
	type place struct{ dir, label string }
	var places []place
	if root != "" {
		places = append(places, place{root, root})
	}
	if root == "" || !sameDir(root, ".") {
		places = append(places, place{".", "the working directory"})
	}
	for _, p := range places {
		locked, ok, err := providerversion.FromLockFile(p.dir)
		if err != nil {
			return fmt.Errorf("read the AWS provider version: %w", err)
		}
		if ok {
			hints.Locked, hints.LockFile = locked, filepath.Join(p.dir, providerversion.LockFile)
			return nil
		}
		hints.Searched = append(hints.Searched, p.label)
	}
	return nil
}

// sameDir reports whether two paths name the same directory.
func sameDir(a, b string) bool {
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(ia, ib)
}

// noticeResolver prints a notice to stderr the first time a check looks up a
// resource type, so a run with nothing to check stays quiet.
type noticeResolver struct {
	iam.Resolver
	notice string
	once   sync.Once
}

func (r *noticeResolver) Resolve(tfType string) (*iam.Schema, error) {
	r.once.Do(func() { fmt.Fprintln(os.Stderr, r.notice) })
	return r.Resolver.Resolve(tfType)
}

// githubWorkspaceEnv is the environment variable the Actions runner sets to
// the repository root. The runner resolves a workflow command's file=
// against that directory, so it is the directory the annotation paths must
// be relative to.
const githubWorkspaceEnv = "GITHUB_WORKSPACE"

// annotationAnchor returns the directory the annotation paths are anchored
// to. In CI it is GITHUB_WORKSPACE, the repository root, because the runner
// resolves a workflow command's file= against it. A local run has no such
// variable, so the working directory stands in for the repository root.
//
// The working directory is a fallback, not the anchor: a CI step's working
// directory is configurable and need not be the repository root, so
// anchoring to it there would reproduce the bug this replaces.
func annotationAnchor() string {
	if ws := os.Getenv(githubWorkspaceEnv); ws != "" {
		return ws
	}
	wd, err := os.Getwd()
	if err != nil {
		return ""
	}
	return wd
}

// processStdin describes os.Stdin to the input rules without reading it.
func processStdin() check.Stdin {
	in := check.Stdin{Read: func() ([]byte, error) { return io.ReadAll(os.Stdin) }}
	stat, err := os.Stdin.Stat()
	if err != nil {
		return in
	}
	switch mode := stat.Mode(); {
	case mode&os.ModeCharDevice != 0:
		// A terminal, or /dev/null. Either way there is no plan to read.
		in.Terminal = true
	case mode.IsRegular():
		in.MayHoldPlan = stat.Size() > 0
	default:
		in.MayHoldPlan = true
	}
	return in
}

// defaultConfigFile is the config file auto-discovered in the working
// directory when --config is not given.
const defaultConfigFile = "permcheck.json"

// loadConfig resolves the permcheck config. When configPath is set it is
// loaded explicitly (a load failure is fatal). Otherwise ./permcheck.json is
// used if present; an absent default config yields an empty config.
func loadConfig(configPath string) (*config.Config, error) {
	path := configPath
	if path == "" {
		if _, err := os.Stat(defaultConfigFile); err != nil {
			return &config.Config{}, nil // no default config present
		}
		path = defaultConfigFile
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, fmt.Errorf("load config %s: %w", path, err)
	}
	return cfg, nil
}

// reportResult prints the check result and returns errGapsFound when
// actionable (non-excluded) gaps remain and --exit-zero was not set. A gap is
// a missing or unverified permission, or a resource type no schema source
// knows unless unresolved types are allowed. Excluded findings never fail
// the run.
func reportResult(res check.Result, format report.Format, exitZero, showExcluded bool, locations report.Locations) error {
	printReport(res, format, locations, showExcluded)
	if res.HasGaps() && !exitZero {
		return errGapsFound
	}
	return nil
}

// printReport writes the report of res in the given format. The report
// package decides the content and which stream each part goes to.
func printReport(res check.Result, format report.Format, locations report.Locations, showExcluded bool) {
	report.New(res, locations, showExcluded).Write(format, os.Stdout, os.Stderr)
}

// validateStaticHCL runs validation against terraform configuration files
// directly, without requiring a terraform plan or AWS credentials. It
// over-approximates: a resource type referenced in .tf files is included
// whether or not the plan would create an instance, except a block whose
// count or for_each is zero for every module call that reaches it, which the
// report lists as skipped with the reason.
func validateStaticHCL(terraformRoot string, policySource check.PolicySource, opts check.Options, format report.Format, exitZero bool, locations report.Locations, showExcluded bool) error {
	blocks, err := hcl.ParseDir(terraformRoot)
	if err != nil {
		return fmt.Errorf("parse terraform configurations: %w", err)
	}

	// The policy files are read only when there is something to check.
	readPolicy := func() (check.Documents, error) { return policySource.Load(nil, nil) }
	res, err := check.Run(check.FromHCL(blocks), readPolicy, opts)
	if err != nil {
		return err
	}

	return reportResult(res, format, exitZero, showExcluded, locations)
}

// generatePermissionsCmd parses the terraform-provider-aws source at each
// ref of provideraws.TableProviderRefs and writes the merged permissions
// table that the binary embeds. It clones each ref into the provider cache,
// unless --provider-dir names a checkout for it.
func generatePermissionsCmd(args []string) error {
	fs := newFlagSet("generate-permissions", "[flags]")
	dirs := providerDirs{}
	fs.Var(dirs, "provider-dir", "use the terraform-provider-aws checkout DIR for provider REF, given as REF=DIR, such as "+provideraws.DefaultProviderRef+"=../terraform-provider-aws; repeat it for each ref (default: clone each ref of "+strings.Join(provideraws.TableProviderRefs, ", ")+" into the provider cache)")
	out := fs.String("out", "-", "write the table to this file (default: stdout); the embedded table is "+permdata.EmbeddedFile)
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	versions := make([]permdata.Version, len(provideraws.TableProviderRefs))
	errs := make([]error, len(versions))
	var wg sync.WaitGroup
	for i, ref := range provideraws.TableProviderRefs {
		src := provideraws.NewSourceProviderAt(ref)
		if dir, ok := dirs[ref]; ok {
			src = provideraws.NewSourceProviderWithPath(dir)
		}
		wg.Add(1)
		go func(i int, ref string, src *provideraws.SourceProvider) {
			defer wg.Done()
			schemas, err := src.Schemas()
			if err != nil {
				errs[i] = fmt.Errorf("provider %s: %w", ref, err)
				return
			}
			versions[i] = permdata.Version{Ref: ref, Schemas: schemas}
		}(i, ref, src)
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("generate permissions: %w", err)
	}
	data, err := permdata.Generate(versions)
	if err != nil {
		return fmt.Errorf("generate permissions: %w", err)
	}
	if *out == "-" {
		_, err := os.Stdout.Write(data)
		return err
	}
	return writeFileAtomic(*out, data)
}

// pathList is a repeatable flag: each occurrence adds one path, in the order
// given.
type pathList []string

func (l pathList) String() string { return strings.Join(l, ",") }

func (l *pathList) Set(v string) error {
	if v == "" {
		return fmt.Errorf("empty path")
	}
	*l = append(*l, v)
	return nil
}

// providerDirs is the --provider-dir flag of generate-permissions: a
// checkout per provider ref.
type providerDirs map[string]string

func (d providerDirs) String() string {
	pairs := make([]string, 0, len(d))
	for ref, dir := range d {
		pairs = append(pairs, ref+"="+dir)
	}
	sort.Strings(pairs)
	return strings.Join(pairs, ",")
}

func (d providerDirs) Set(v string) error {
	ref, dir, ok := strings.Cut(v, "=")
	if !ok || ref == "" || dir == "" {
		return fmt.Errorf("want REF=DIR, such as %s=../terraform-provider-aws", provideraws.DefaultProviderRef)
	}
	if !slices.Contains(provideraws.TableProviderRefs, ref) {
		return fmt.Errorf("ref %s is not one the table is generated from (%s)", ref, strings.Join(provideraws.TableProviderRefs, ", "))
	}
	if _, dup := d[ref]; dup {
		return fmt.Errorf("ref %s given twice", ref)
	}
	d[ref] = dir
	return nil
}

// writeFileAtomic writes data to a temporary file next to path and renames it
// into place, so path never holds a partial table.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op once renamed
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
