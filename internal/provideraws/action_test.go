package provideraws

import (
	"os"
	"path/filepath"
	"testing"
)

// actionInvokeSrc is a trimmed framework action whose Invoke calls
// lambda:InvokeFunction.
const actionInvokeSrc = `package demo

// @Action("aws_demo_invoke", name="Invoke")
func newInvokeAction(_ context.Context) (action.ActionWithConfigure, error) {
	return &invokeAction{}, nil
}

type invokeAction struct {
	framework.ActionWithModel[invokeActionModel]
}

func (a *invokeAction) Invoke(ctx context.Context, req action.InvokeRequest, resp *action.InvokeResponse) {
	conn := a.Meta().LambdaClient(ctx)
	if _, err := conn.Invoke(ctx, &lambda.InvokeInput{}); err != nil {
		resp.Diagnostics.AddError("invoking", err.Error())
	}
}
`

// actionUnquotedSrc is an action whose annotation is unquoted, as the
// provider spells several of them, and whose Invoke calls sns:Publish.
const actionUnquotedSrc = `package demo

// @Action(aws_demo_publish, name="Publish")
func newPublishAction(_ context.Context) (action.ActionWithConfigure, error) {
	return &publishAction{}, nil
}

type publishAction struct {
	framework.ActionWithModel[publishActionModel]
}

func (a *publishAction) Invoke(ctx context.Context, req action.InvokeRequest, resp *action.InvokeResponse) {
	conn := a.Meta().SNSClient(ctx)
	if _, err := conn.Publish(ctx, &sns.PublishInput{}); err != nil {
		resp.Diagnostics.AddError("publishing", err.Error())
	}
}
`

// actionNoCallSrc is an action whose Invoke obtains an SDK client yet reaches
// no call the parser reads, so the type is left out of the table rather than
// recorded as needing nothing.
const actionNoCallSrc = `package demo

// @Action("aws_demo_nothing", name="Nothing")
func newNothingAction(_ context.Context) (action.ActionWithConfigure, error) {
	return &nothingAction{}, nil
}

type nothingAction struct {
	framework.ActionWithModel[nothingActionModel]
}

func (a *nothingAction) Invoke(ctx context.Context, req action.InvokeRequest, resp *action.InvokeResponse) {
	conn := a.Meta().STSClient(ctx)
	_ = conn
}
`

// actionLocalVarSrc is an action whose constructor declares its type in a
// local variable and returns its address rather than a composite literal.
const actionLocalVarSrc = `package demo

// @Action("aws_demo_local", name="Local")
func newLocalAction(_ context.Context) (action.ActionWithConfigure, error) {
	var r localAction
	return &r, nil
}

type localAction struct {
	framework.ActionWithModel[localActionModel]
}

func (a *localAction) Invoke(ctx context.Context, req action.InvokeRequest, resp *action.InvokeResponse) {
	conn := a.Meta().SNSClient(ctx)
	if _, err := conn.Publish(ctx, &sns.PublishInput{}); err != nil {
		resp.Diagnostics.AddError("publishing", err.Error())
	}
}
`

// actionShadowedLocalSrc is an action whose constructor declares its type in a
// local variable that an inner block redeclares under the same name. The
// returned local of the constructor's own scope is the action's type.
const actionShadowedLocalSrc = `package demo

// @Action("aws_demo_shadow", name="Shadow")
func newShadowAction(_ context.Context) (action.ActionWithConfigure, error) {
	var r shadowAction
	{
		var r otherType
		_ = r
	}
	return &r, nil
}

type shadowAction struct {
	framework.ActionWithModel[shadowActionModel]
}

type otherType struct{}

func (a *shadowAction) Invoke(ctx context.Context, req action.InvokeRequest, resp *action.InvokeResponse) {
	conn := a.Meta().SNSClient(ctx)
	if _, err := conn.Publish(ctx, &sns.PublishInput{}); err != nil {
		resp.Diagnostics.AddError("publishing", err.Error())
	}
}
`

// actionDemoResourceSrc is a resource that shares its type with the
// aws_demo_invoke action, so the test can check that their keys never
// collide.
const actionDemoResourceSrc = `package demo

// @SDKResource("aws_demo_invoke", name="Resource")
func resourceDemoInvoke() *schema.Resource {
	return &schema.Resource{
		CreateWithoutTimeout: func(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
			conn := meta.(*conns.AWSClient).S3Client(ctx)
			if _, err := conn.CreateBucket(ctx, &s3.CreateBucketInput{}); err != nil {
				return diag.FromErr(err)
			}
			return nil
		},
	}
}
`

func actionProvider(t *testing.T) *SourceProvider {
	t.Helper()
	dir := t.TempDir()
	svc := filepath.Join(dir, "internal", "service", "demo")
	if err := os.MkdirAll(svc, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, src := range map[string]string{
		"invoke_action.go":  actionInvokeSrc,
		"local_action.go":   actionLocalVarSrc,
		"shadow_action.go":  actionShadowedLocalSrc,
		"publish_action.go": actionUnquotedSrc,
		"nothing_action.go": actionNoCallSrc,
		"demo_resource.go":  actionDemoResourceSrc,
	} {
		if err := os.WriteFile(filepath.Join(svc, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p := NewSourceProviderWithPath(dir)
	if err := p.Ensure(); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestSourceProvider_Actions verifies that the parser records an @Action
// type under an "action." key with the actions its Invoke method makes, that
// both annotation spellings are read, that an Invoke the parser cannot read
// leaves the type out, and that an action and a resource of the same type
// keep separate keys.
func TestSourceProvider_Actions(t *testing.T) {
	p := actionProvider(t)

	s, err := p.Resolve("action.aws_demo_invoke")
	if err != nil {
		t.Fatalf("Resolve(action.aws_demo_invoke): %v", err)
	}
	if got := s.Actions("invoke"); len(got) != 1 || got[0] != "lambda:InvokeFunction" {
		t.Errorf("invoke actions = %v, want [lambda:InvokeFunction]", got)
	}
	if _, ok := s.Ops["create"]; ok {
		t.Errorf("ops = %v, want invoke only", s.Ops)
	}

	pub, err := p.Resolve("action.aws_demo_publish")
	if err != nil {
		t.Fatalf("Resolve(action.aws_demo_publish): %v", err)
	}
	if got := pub.Actions("invoke"); len(got) != 1 || got[0] != "sns:Publish" {
		t.Errorf("invoke actions = %v, want [sns:Publish]", got)
	}

	shadow, err := p.Resolve("action.aws_demo_shadow")
	if err != nil {
		t.Fatalf("Resolve(action.aws_demo_shadow): %v", err)
	}
	if got := shadow.Actions("invoke"); len(got) != 1 || got[0] != "sns:Publish" {
		t.Errorf("invoke actions = %v, want [sns:Publish]", got)
	}

	local, err := p.Resolve("action.aws_demo_local")
	if err != nil {
		t.Fatalf("Resolve(action.aws_demo_local): %v", err)
	}
	if got := local.Actions("invoke"); len(got) != 1 || got[0] != "sns:Publish" {
		t.Errorf("invoke actions = %v, want [sns:Publish]", got)
	}

	if _, err := p.Resolve("action.aws_demo_nothing"); err == nil {
		t.Error("Resolve(action.aws_demo_nothing) succeeded, want it left out")
	}

	res, err := p.Resolve("aws_demo_invoke")
	if err != nil {
		t.Fatalf("Resolve(aws_demo_invoke): %v", err)
	}
	if _, ok := res.Ops["create"]; !ok {
		t.Errorf("resource aws_demo_invoke has no create: %v", res.Ops)
	}
}
