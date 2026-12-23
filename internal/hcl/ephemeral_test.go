package hcl

import (
	"path/filepath"
	"strings"
	"testing"
)

// An ephemeral block is a resource of its own: its type is the ephemeral
// resource type, its mode is "ephemeral", and the type is checked by the same
// static run that checks resources and data sources.
func TestParseFile_EphemeralBlock(t *testing.T) {
	src := `
ephemeral "aws_secretsmanager_secret_version" "s" {
  secret_id = "app/db"
  version_stage = "AWSCURRENT"
}

resource "aws_sqs_queue" "q" {
  name = "events"
}
`
	blocks, err := parseFile("main.tf", src)
	if err != nil {
		t.Fatalf("parseFile: %v", err)
	}
	if len(blocks) != 2 {
		t.Fatalf("blocks = %+v, want 2", blocks)
	}
	b := blocks[0]
	if b.Mode != "ephemeral" || b.Type != "aws_secretsmanager_secret_version" || b.Name != "s" {
		t.Errorf("block[0] = %+v, want mode=ephemeral type=aws_secretsmanager_secret_version name=s", b)
	}
	if b.Line != 2 {
		t.Errorf("line = %d, want 2", b.Line)
	}
	if got := strings.Join(b.Attributes, ","); got != "secret_id,version_stage" {
		t.Errorf("attributes = %q, want secret_id,version_stage", got)
	}
}

// An ephemeral block gated to zero by count or for_each creates no instance,
// so it is skipped with the reason, like a resource or data block.
func TestParseDir_EphemeralBlockGatedToZero(t *testing.T) {
	root := writeTree(t, map[string]string{
		"main.tf": `
variable "enabled" {
  default = null
}

ephemeral "aws_kms_secrets" "off" {
  count = 0
  secret {
    name    = "app"
    payload = "eA=="
  }
}

ephemeral "aws_kms_secrets" "on" {
  count = var.enabled == null ? 0 : 1
  secret {
    name    = "app"
    payload = "eA=="
  }
}
`,
	})
	blocks, err := ParseDir(root)
	if err != nil {
		t.Fatalf("ParseDir: %v", err)
	}
	reasons := map[string]string{}
	for _, b := range blocks {
		if b.Mode == "ephemeral" && b.Absent != "" {
			reasons[b.Type+"."+b.Name] = b.Absent
		}
	}
	wantAbsent(t, reasons, "aws_kms_secrets.off", "count = 0 is 0")
	if _, ok := reasons["aws_kms_secrets.on"]; ok {
		t.Errorf("aws_kms_secrets.on is gated by a root variable, so it must stay checked: %v", reasons)
	}
}

// Locations map an ephemeral block under its finding's type,
// "ephemeral.<type>.<name>", so annotations and json carry its file and line.
func TestMapResources_EphemeralBlock(t *testing.T) {
	root := writeTree(t, map[string]string{
		"main.tf": "resource \"aws_sqs_queue\" \"q\" {\n  name = \"events\"\n}\n\nephemeral \"aws_secretsmanager_secret_version\" \"s\" {\n  secret_id = \"app/db\"\n}\n",
	})
	locs, err := MapResources(root, root)
	if err != nil {
		t.Fatalf("MapResources: %v", err)
	}
	got, ok := locs["ephemeral.aws_secretsmanager_secret_version.s"]
	if !ok {
		t.Fatalf("no location for the ephemeral block: %v", locs)
	}
	if got.Path != "main.tf" || got.Line != 5 {
		t.Errorf("location = %+v, want main.tf:5", got)
	}
	if _, ok := locs["aws_secretsmanager_secret_version.s"]; ok {
		t.Errorf("the ephemeral block is also mapped without its prefix: %v", locs)
	}

	rootLocs := rootResourceLocations(root, root, []ResourceBlock{
		{Mode: "ephemeral", Type: "aws_kms_secrets", Name: "x", Filename: filepath.Join(root, "main.tf"), Line: 3},
	})
	if got, ok := rootLocs["ephemeral.aws_kms_secrets.x"]; !ok || got.Line != 3 {
		t.Errorf("root locations = %+v, want ephemeral.aws_kms_secrets.x at line 3", rootLocs)
	}
}
