package hcl

import (
	"strings"
	"testing"
)

func TestScanBlocks_AttributesInOrderAndNestedBlocksOut(t *testing.T) {
	src := `
resource "aws_s3_bucket" "web" {
  bucket = "www"
  website {
    index_document = "index.html"
  }
  force_destroy = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow" }]
  })
}
`
	blocks := scanBlocks("main.tf", tokenize(src))
	if len(blocks) != 1 {
		t.Fatalf("blocks = %d, want 1", len(blocks))
	}
	var names []string
	for _, a := range blocks[0].attrs {
		names = append(names, a.name)
	}
	want := []string{"bucket", "force_destroy", "policy"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("attributes = %v, want %v", names, want)
	}
}

func TestScanBlocks_ExpressionEndsAtTheNextAttributeOnANewLine(t *testing.T) {
	src := `
resource "aws_iam_role" "reader" {
  count = var.a == null
    ? 0
    : 1
  name = "reader"
}
`
	blocks := scanBlocks("main.tf", tokenize(src))
	if len(blocks) != 1 {
		t.Fatalf("blocks = %d, want 1", len(blocks))
	}
	count, ok := blocks[0].attr("count")
	if !ok {
		t.Fatal("no count attribute")
	}
	if want := "var.a == null ? 0 : 1"; count.text != want {
		t.Errorf("count = %q, want %q", count.text, want)
	}
	if _, ok := blocks[0].attr("name"); !ok {
		t.Error("name was taken for part of the count expression")
	}
}

func TestScanBlocks_HeredocKeepsItsContentWhole(t *testing.T) {
	src := `
resource "aws_iam_role" "reader" {
  assume_role_policy = <<-EOT
    {
      "resource": "aws_iam_role.not_a_block"
    }
  EOT
  name = "reader"
}
`
	blocks := scanBlocks("main.tf", tokenize(src))
	if len(blocks) != 1 {
		t.Fatalf("blocks = %+v, want 1", blocks)
	}
	policy, ok := blocks[0].attr("assume_role_policy")
	if !ok {
		t.Fatal("no assume_role_policy attribute")
	}
	if !strings.Contains(policy.toks[0].text, "aws_iam_role.not_a_block") {
		t.Errorf("heredoc content = %q", policy.toks[0].text)
	}
	if _, ok := blocks[0].attr("name"); !ok {
		t.Error("name after a heredoc was lost")
	}
}

func TestScanBlocks_VariableAndModuleAndLocals(t *testing.T) {
	src := `
variable "role" {
  default = null
}

module "reader" {
  source = "./reader"
  role   = var.role
}

locals {
  enabled = var.role != null
}
`
	blocks := scanBlocks("main.tf", tokenize(src))
	kinds := make([]string, 0, len(blocks))
	for _, b := range blocks {
		kinds = append(kinds, b.kind+":"+b.name)
	}
	want := "variable:role,module:reader,locals:locals"
	if strings.Join(kinds, ",") != want {
		t.Errorf("blocks = %v, want %s", kinds, want)
	}
}

func TestScanBlocks_CommentsHideBlocks(t *testing.T) {
	src := `
# resource "aws_s3_bucket" "line" {}
// resource "aws_s3_bucket" "slash" {}
/*
resource "aws_s3_bucket" "block" {}
*/
resource "aws_s3_bucket" "real" {
  # bucket = "commented"
  bucket = "real"
}
`
	blocks := scanBlocks("main.tf", tokenize(src))
	if len(blocks) != 1 || blocks[0].name != "real" {
		t.Fatalf("blocks = %+v, want only the real bucket", blocks)
	}
	if len(blocks[0].attrs) != 1 || blocks[0].attrs[0].name != "bucket" {
		t.Errorf("attributes = %+v, want bucket only", blocks[0].attrs)
	}
}

func TestScanBlocks_ImportBlock(t *testing.T) {
	src := `
import {
  to = aws_s3_bucket.logs
  id = "my-logs-bucket"
}

resource "aws_s3_bucket" "logs" {
  bucket = "my-logs-bucket"
}
`
	blocks := scanBlocks("main.tf", tokenize(src))
	if len(blocks) != 2 {
		t.Fatalf("blocks = %+v, want an import and a resource", blocks)
	}
	imp := blocks[0]
	if imp.kind != "import" || imp.line != 2 {
		t.Fatalf("block[0] = %+v, want an import at line 2", imp)
	}
	to, ok := imp.attr("to")
	if !ok {
		t.Fatal("import block has no to attribute")
	}
	if got := to.text; got != "aws_s3_bucket.logs" {
		t.Errorf("to = %q, want aws_s3_bucket.logs", got)
	}
	if _, ok := imp.attr("id"); !ok {
		t.Error("import block has no id attribute")
	}
}
