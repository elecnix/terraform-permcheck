package hcl

import (
	"strings"
	"testing"
)

// A list block of a .tfquery.hcl file is a block of its own: its mode is
// "list", its type and label are its two labels, its nested config block is
// not read as a top-level attribute, and include_resource is read from the
// value the block gives it.
func TestParseFile_ListBlock(t *testing.T) {
	src := `
list "aws_flow_log" "logs" {
  provider = aws
  config {
    log_group_name = "flow"
  }
  include_resource = true
  limit            = 10
}

list "aws_flow_log" "off" {
  provider         = aws
  include_resource = false
}

list "aws_flow_log" "unknown" {
  provider         = aws
  include_resource = var.full
}

list "aws_flow_log" "unset" {
  provider = aws
}
`
	blocks, err := parseFile("queries.tfquery.hcl", src)
	if err != nil {
		t.Fatalf("parseFile: %v", err)
	}
	if len(blocks) != 4 {
		t.Fatalf("blocks = %+v, want 4", blocks)
	}
	for i, want := range []struct {
		name       string
		include    bool
		attributes string
	}{
		{"logs", true, "provider,include_resource,limit"},
		{"off", false, "provider,include_resource"},
		{"unknown", true, "provider,include_resource"},
		{"unset", false, "provider"},
	} {
		b := blocks[i]
		if b.Mode != "list" || b.Type != "aws_flow_log" || b.Name != want.name {
			t.Errorf("block[%d] = %+v, want mode=list type=aws_flow_log name=%s", i, b, want.name)
		}
		if got := strings.Join(b.Attributes, ","); got != want.attributes {
			t.Errorf("%s attributes = %q, want %q", want.name, got, want.attributes)
		}
		if b.IncludeResource != want.include {
			t.Errorf("%s IncludeResource = %v, want %v", want.name, b.IncludeResource, want.include)
		}
	}
	if blocks[0].Line != 2 {
		t.Errorf("line = %d, want 2", blocks[0].Line)
	}
}

// ParseDir reads .tfquery.hcl files beside the .tf files of a root and its
// modules, and a list block gated to zero by count is marked absent.
func TestParseDir_QueryFiles(t *testing.T) {
	root := writeTree(t, map[string]string{
		"main.tf": `
resource "aws_sqs_queue" "q" {
  name = "events"
}
`,
		"queries.tfquery.hcl": `
list "aws_flow_log" "logs" {
  provider = aws
}

list "aws_flow_log" "off" {
  provider = aws
  count    = 0
}
`,
	})
	reasons := absentReasons(t, root)
	wantLive(t, reasons, "aws_flow_log.logs")
	wantAbsent(t, reasons, "aws_flow_log.off", "count = 0 is 0")
	wantLive(t, reasons, "aws_sqs_queue.q")

	blocks, err := ParseDir(root)
	if err != nil {
		t.Fatalf("ParseDir: %v", err)
	}
	var found bool
	for _, b := range blocks {
		if b.Mode == "list" && b.Name == "logs" {
			found = true
			if b.DisplayPath != "queries.tfquery.hcl" {
				t.Errorf("display path = %q, want queries.tfquery.hcl", b.DisplayPath)
			}
			if b.Type != "aws_flow_log" {
				t.Errorf("type = %q, want aws_flow_log", b.Type)
			}
		}
	}
	if !found {
		t.Errorf("blocks = %+v, want the list block query", blocks)
	}
}
