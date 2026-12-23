package hcl

import (
	"strings"
	"testing"
)

// An action block is a declaration of its own: its mode is "action", its type
// is the action type, and its config block is not read as top-level
// attributes.
func TestParseFile_ActionBlock(t *testing.T) {
	src := `
action "aws_lambda_invoke" "x" {
  config {
    function_name = "my_function"
  }
  count = 2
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
	if b.Mode != "action" || b.Type != "aws_lambda_invoke" || b.Name != "x" {
		t.Errorf("block[0] = %+v, want mode=action type=aws_lambda_invoke name=x", b)
	}
	if b.Line != 2 {
		t.Errorf("line = %d, want 2", b.Line)
	}
	if got := strings.Join(b.Attributes, ","); got != "count" {
		t.Errorf("attributes = %q, want count (config is a nested block)", got)
	}
}

// An action block referenced by a resource's lifecycle action_trigger is
// triggered and therefore checked; one no action_trigger references is
// reported absent with a reason.
func TestParseDir_ActionTriggeredAndUntriggered(t *testing.T) {
	root := writeTree(t, map[string]string{
		"main.tf": `
action "aws_lambda_invoke" "triggered" {
  config {
    function_name = "my_function"
  }
}

action "aws_lambda_invoke" "loose" {
  config {
    function_name = "my_function"
  }
}

resource "aws_sqs_queue" "q" {
  name = "events"

  lifecycle {
    action_trigger {
      events  = [after_create]
      actions = [action.aws_lambda_invoke.triggered]
    }
  }
}
`,
	})
	reasons := absentReasons(t, root)
	if reason, ok := reasons["aws_lambda_invoke.triggered"]; ok {
		t.Errorf("triggered action is absent: %s", reason)
	}
	wantAbsent(t, reasons, "aws_lambda_invoke.loose", "action_trigger")
	wantLive(t, reasons, "aws_sqs_queue.q")
}

// An action block gated to zero by count or for_each creates no instance, so
// it is skipped with the count reason.
func TestParseDir_ActionGatedToZero(t *testing.T) {
	root := writeTree(t, map[string]string{
		"main.tf": `
action "aws_lambda_invoke" "off" {
  count = 0
  config {
    function_name = "my_function"
  }
}
`,
	})
	reasons := absentReasons(t, root)
	wantAbsent(t, reasons, "aws_lambda_invoke.off", "count = 0 is 0")
}

// An action block whose only trigger is a resource gated to zero is not
// triggered by applying this configuration, so it is absent as well.
func TestParseDir_ActionTriggeredOnlyByGatedResource(t *testing.T) {
	root := writeTree(t, map[string]string{
		"main.tf": `
action "aws_lambda_invoke" "x" {
  config {
    function_name = "my_function"
  }
}

resource "aws_sqs_queue" "q" {
  count = 0
  name  = "events"

  lifecycle {
    action_trigger {
      events  = [after_create]
      actions = [action.aws_lambda_invoke.x]
    }
  }
}
`,
	})
	reasons := absentReasons(t, root)
	wantAbsent(t, reasons, "aws_lambda_invoke.x", "action_trigger")
}

// MapResources keys an action block "action.<type>.<name>", the type and name
// of its finding, so an annotation lands on the block.
func TestMapResources_ActionBlock(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"main.tf": `
action "aws_lambda_invoke" "x" {
  config {
    function_name = "my_function"
  }
}
`,
	})
	locs, err := MapResources(dir, dir)
	if err != nil {
		t.Fatalf("MapResources: %v", err)
	}
	loc, ok := locs["action.aws_lambda_invoke.x"]
	if !ok {
		t.Fatalf("locations = %v, want action.aws_lambda_invoke.x", locs)
	}
	if loc.Path != "main.tf" || loc.Line != 2 {
		t.Errorf("location = %+v, want main.tf:2", loc)
	}
}

// A resource of another provider, such as terraform_data or random_pet, can
// run an action from its lifecycle action_trigger, so an action it names is
// triggered even though the resource block is not one of aws_ types.
func TestParseDir_ActionTriggeredByNonAWSResource(t *testing.T) {
	root := writeTree(t, map[string]string{
		"main.tf": `
action "aws_lambda_invoke" "x" {
  config {
    function_name = "my_function"
  }
}

resource "terraform_data" "d" {
  input = "hello"

  lifecycle {
    action_trigger {
      events  = [after_create]
      actions = [action.aws_lambda_invoke.x]
    }
  }
}
`,
	})
	reasons := absentReasons(t, root)
	if reason, ok := reasons["aws_lambda_invoke.x"]; ok {
		t.Errorf("action triggered by terraform_data is absent: %s", reason)
	}
}

// A module whose name is "action", or ends in "action", does not confuse the
// trigger match: the map is keyed by module directory, not by address text.
func TestParseDir_ActionTriggeredInNamedModule(t *testing.T) {
	root := writeTree(t, map[string]string{
		"main.tf": `
module "action" {
  source = "./action"
}
`,
		"action/main.tf": `
action "aws_lambda_invoke" "x" {
  config {
    function_name = "my_function"
  }
}

resource "aws_sqs_queue" "q" {
  name = "events"

  lifecycle {
    action_trigger {
      events  = [after_create]
      actions = [action.aws_lambda_invoke.x]
    }
  }
}
`,
	})
	reasons := absentReasons(t, root)
	if reason, ok := reasons["aws_lambda_invoke.x"]; ok {
		t.Errorf("action triggered in module action is absent: %s", reason)
	}
}
