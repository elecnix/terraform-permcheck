package hcl

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeTree writes files below a new directory, keyed by their path relative
// to it, and returns the directory.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, body := range files {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// absentReasons parses a tree and returns the reason each absent block
// carries, keyed by type and name.
func absentReasons(t *testing.T, root string) map[string]string {
	t.Helper()
	blocks, err := ParseDir(root)
	if err != nil {
		t.Fatalf("ParseDir: %v", err)
	}
	out := map[string]string{}
	for _, b := range blocks {
		if b.Absent != "" {
			out[b.Type+"."+b.Name] = b.Absent
		}
	}
	return out
}

// wantAbsent fails unless the reason of name holds every fragment.
func wantAbsent(t *testing.T, reasons map[string]string, name string, fragments ...string) {
	t.Helper()
	reason, ok := reasons[name]
	if !ok {
		t.Fatalf("%s is not marked absent: %v", name, reasons)
	}
	for _, f := range fragments {
		if !strings.Contains(reason, f) {
			t.Errorf("%s reason %q does not contain %q", name, reason, f)
		}
	}
}

// wantLive fails when name is marked absent.
func wantLive(t *testing.T, reasons map[string]string, name string) {
	t.Helper()
	if reason, ok := reasons[name]; ok {
		t.Errorf("%s is absent, want live: %s", name, reason)
	}
}

const gatedRole = `
variable "reader_role" {
  type    = object({ name = string })
  default = null
}

resource "aws_iam_role" "reader" {
  count = var.reader_role == null ? 0 : 1
  name  = var.reader_role.name
}

resource "aws_sqs_queue" "events" {
  name = "events"
}
`

func TestParseDir_GatesOnLiteralCountAndForEach(t *testing.T) {
	root := writeTree(t, map[string]string{"main.tf": `
resource "aws_iam_role" "none" {
  count = 0
  name  = "none"
}

resource "aws_iam_role" "one" {
  count = 1
  name  = "one"
}

resource "aws_iam_role" "no_each" {
  for_each = {}
  name     = "no-each"
}

resource "aws_iam_role" "each" {
  for_each = toset(["a"])
  name     = "each"
}
`})

	reasons := absentReasons(t, root)
	wantAbsent(t, reasons, "aws_iam_role.none", "count = 0 is 0")
	wantAbsent(t, reasons, "aws_iam_role.no_each", "for_each = {} is empty")
	wantLive(t, reasons, "aws_iam_role.one")
	wantLive(t, reasons, "aws_iam_role.each")
}

func TestParseDir_SkipsBlockGatedOnAnInputLeftAtItsNullDefault(t *testing.T) {
	root := writeTree(t, map[string]string{
		"envs/app/main.tf": `module "reader" {
  source = "../../modules/reader"
  name   = "app"
}
`,
		"modules/reader/main.tf": gatedRole,
	})

	reasons := absentReasons(t, root)
	wantAbsent(t, reasons, "aws_iam_role.reader",
		"count = var.reader_role == null ? 0 : 1 is 0",
		`module "reader" (envs/app/main.tf:1)`,
		"passes no reader_role, so it takes the default null")
	wantLive(t, reasons, "aws_sqs_queue.events")
}

func TestParseDir_KeepsBlockGatedOnAnInputACallSets(t *testing.T) {
	root := writeTree(t, map[string]string{
		"envs/app/main.tf": `module "reader" {
  source      = "../../modules/reader"
  reader_role = { name = "app-reader" }
}
`,
		"modules/reader/main.tf": gatedRole,
	})

	reasons := absentReasons(t, root)
	wantLive(t, reasons, "aws_iam_role.reader")
}

func TestParseDir_KeepsBlockWhenOneOfTwoCallsSetsTheInput(t *testing.T) {
	root := writeTree(t, map[string]string{
		"envs/app/main.tf": `module "reader" {
  source = "../../modules/reader"
}
`,
		"envs/audit/main.tf": `module "reader" {
  source      = "../../modules/reader"
  reader_role = { name = "audit-reader" }
}
`,
		"modules/reader/main.tf": gatedRole,
	})

	wantLive(t, absentReasons(t, root), "aws_iam_role.reader")
}

func TestParseDir_FollowsAnInputThroughANestedModule(t *testing.T) {
	root := writeTree(t, map[string]string{
		"envs/app/main.tf": `module "outer" {
  source = "../../modules/outer"
}
`,
		"modules/outer/main.tf": `
variable "role" {
  default = null
}

module "inner" {
  source = "../inner"
  role   = var.role
}
`,
		"modules/inner/main.tf": `
variable "role" {
  default = null
}

resource "aws_iam_role" "inner" {
  count = var.role == null ? 0 : 1
  name  = var.role.name
}
`,
	})

	reasons := absentReasons(t, root)
	wantAbsent(t, reasons, "aws_iam_role.inner",
		`module "inner" (modules/outer/main.tf:`,
		"passes role = var.role, where",
		`module "outer" (envs/app/main.tf:1)`,
		"passes no role, so it takes the default null")
}

func TestParseDir_SkipsAModuleWhoseCallIsGated(t *testing.T) {
	root := writeTree(t, map[string]string{
		"envs/app/main.tf": `module "reader" {
  source = "../../modules/reader"
  count  = 0
}
`,
		"modules/reader/main.tf": `resource "aws_sqs_queue" "events" {
  name = "events"
}
`,
	})

	reason, ok := absentReasons(t, root)["aws_sqs_queue.events"]
	if !ok {
		t.Fatal("aws_sqs_queue.events is not marked absent")
	}
	for _, want := range []string{"no call creates a module instance", `module "reader" (envs/app/main.tf:1) has count = 0, which is 0`} {
		if !strings.Contains(reason, want) {
			t.Errorf("reason %q does not contain %q", reason, want)
		}
	}
}

func TestParseDir_KeepsBlocksOnARootVariable(t *testing.T) {
	root := writeTree(t, map[string]string{"main.tf": `
variable "reader_role" {
  default = null
}

resource "aws_iam_role" "reader" {
  count = var.reader_role == null ? 0 : 1
  name  = "reader"
}
`})

	// A root variable can be set by -var or TF_VAR, which the files do not
	// show, so the block may still be created.
	wantLive(t, absentReasons(t, root), "aws_iam_role.reader")
}

func TestParseDir_HonoursNullableFalse(t *testing.T) {
	root := writeTree(t, map[string]string{
		"envs/app/main.tf": `module "reader" {
  source = "../../modules/reader"
  roles  = null
}
`,
		"modules/reader/main.tf": `
variable "roles" {
  default  = []
  nullable = false
}

resource "aws_iam_role" "reader" {
  for_each = toset(var.roles)
  name     = each.key
}
`,
	})

	reasons := absentReasons(t, root)
	wantAbsent(t, reasons, "aws_iam_role.reader", "for_each = toset(var.roles) is empty")
}

func TestParseDir_GatesOnALocalAndOnLength(t *testing.T) {
	root := writeTree(t, map[string]string{
		"envs/app/main.tf": `module "reader" {
  source = "../../modules/reader"
  roles  = []
}
`,
		"modules/reader/main.tf": `
variable "roles" {
  type = list(string)
}

locals {
  enabled = length(var.roles) > 0
}

resource "aws_iam_role" "reader" {
  count = local.enabled ? 1 : 0
  name  = "reader"
}
`,
	})

	reasons := absentReasons(t, root)
	wantAbsent(t, reasons, "aws_iam_role.reader", "count = local.enabled ? 1 : 0 is 0")
}

func TestParseDir_KeepsBlockOnAnExpressionItCannotEvaluate(t *testing.T) {
	root := writeTree(t, map[string]string{"main.tf": `
data "aws_caller_identity" "current" {}

resource "aws_iam_role" "reader" {
  count = length(data.aws_caller_identity.current.account_id) == 0 ? 0 : 1
  name  = "reader"
}
`})

	wantLive(t, absentReasons(t, root), "aws_iam_role.reader")
}

func TestParseDir_KeepsABlockGatedOnTryOfAnUnknown(t *testing.T) {
	root := writeTree(t, map[string]string{"main.tf": `
variable "role" {
  default = null
}

resource "aws_iam_role" "reader" {
  count = try(var.role, null) == null ? 0 : 1
  name  = "reader"
}
`})

	// var.role is unknown at the root, so try returns it, not the null
	// default: the block may be created.
	wantLive(t, absentReasons(t, root), "aws_iam_role.reader")
}

func TestParseDir_ReadsAModuleBesideTheWalkedRoot(t *testing.T) {
	root := writeTree(t, map[string]string{
		"env/main.tf": `module "reader" {
  source = "../modules/reader"
}
`,
		"modules/reader/main.tf": gatedRole,
	})

	blocks, err := ParseDir(filepath.Join(root, "env"))
	if err != nil {
		t.Fatalf("ParseDir: %v", err)
	}

	var found bool
	for _, b := range blocks {
		if b.Type == "aws_iam_role" && b.Name == "reader" {
			found = true
			if b.Absent == "" {
				t.Error("aws_iam_role.reader from the module beside the root is not marked absent")
			}
			if want := filepath.Join("..", "modules", "reader", "main.tf"); b.DisplayPath != want {
				t.Errorf("DisplayPath = %q, want %q", b.DisplayPath, want)
			}
		}
	}
	if !found {
		t.Fatalf("the module beside the root was not read: %+v", blocks)
	}
}

func TestParseDir_SkipsACallToAModuleThatIsNotThere(t *testing.T) {
	root := writeTree(t, map[string]string{"main.tf": `
module "gone" {
  source = "./does-not-exist"
}

resource "aws_sqs_queue" "events" {
  name = "events"
}
`})

	blocks, err := ParseDir(root)
	if err != nil {
		t.Fatalf("ParseDir: %v", err)
	}
	if len(blocks) != 1 || blocks[0].Name != "events" {
		t.Fatalf("blocks = %+v, want the queue", blocks)
	}
}

func TestParseDir_ErrorsOnAnUnreadableModuleFile(t *testing.T) {
	root := writeTree(t, map[string]string{
		"env/main.tf": `module "reader" {
  source = "../modules/reader"
}
`,
		"modules/reader/main.tf": gatedRole,
	})

	moduleFile := filepath.Join(root, "modules", "reader", "main.tf")
	restore := swapReadFile(func(path string) ([]byte, error) {
		if path == moduleFile {
			return nil, errors.New("boom")
		}
		return os.ReadFile(path)
	})
	defer restore()

	if _, err := ParseDir(filepath.Join(root, "env")); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("ParseDir error = %v, want the unreadable module file", err)
	}
}

func TestParseDir_DoesNotReadAResourceInsideAHeredoc(t *testing.T) {
	root := writeTree(t, map[string]string{"main.tf": `
resource "aws_iam_role" "reader" {
  name    = "reader"
  assume_role_policy = <<EOT
{"Version": "2012-10-17"}
EOT
}

resource "aws_s3_bucket" "policy" {
  bucket = "policy"
  policy = <<-EOT
    { "resource": "not a block" }
  EOT
}
`})

	blocks, err := ParseDir(root)
	if err != nil {
		t.Fatalf("ParseDir: %v", err)
	}
	if len(blocks) != 2 {
		t.Fatalf("blocks = %+v, want the role and the bucket", blocks)
	}
}
