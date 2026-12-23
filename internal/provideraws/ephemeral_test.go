package provideraws

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ephemeralOpenSrc is a trimmed framework ephemeral resource whose Open calls
// kms:Decrypt.
const ephemeralOpenSrc = `package demo

// @EphemeralResource("aws_demo_secret", name="Secret")
func newSecretEphemeralResource(_ context.Context) (ephemeral.EphemeralResourceWithConfigure, error) {
	return &secretEphemeralResource{}, nil
}

type secretEphemeralResource struct {
	framework.EphemeralResourceWithModel[secretEphemeralResourceModel]
}

func (e *secretEphemeralResource) Open(ctx context.Context, request ephemeral.OpenRequest, response *ephemeral.OpenResponse) {
	conn := e.Meta().KMSClient(ctx)
	if _, err := conn.Decrypt(ctx, &kms.DecryptInput{}); err != nil {
		response.Diagnostics.AddError("opening", err.Error())
	}
}
`

// ephemeralLifecycleSrc is a trimmed framework ephemeral resource whose Open,
// Renew and Close each call an SDK operation.
const ephemeralLifecycleSrc = `package demo

// @EphemeralResource(aws_demo_session, name="Session")
func newSessionEphemeralResource(_ context.Context) (ephemeral.EphemeralResourceWithConfigure, error) {
	return &sessionEphemeralResource{}, nil
}

type sessionEphemeralResource struct {
	framework.EphemeralResourceWithModel[sessionEphemeralResourceModel]
}

func (e *sessionEphemeralResource) Open(ctx context.Context, request ephemeral.OpenRequest, response *ephemeral.OpenResponse) {
	conn := e.Meta().ECRClient(ctx)
	if _, err := conn.GetAuthorizationToken(ctx, &ecr.GetAuthorizationTokenInput{}); err != nil {
		response.Diagnostics.AddError("opening", err.Error())
	}
}

func (e *sessionEphemeralResource) Renew(ctx context.Context, request ephemeral.RenewRequest, response *ephemeral.RenewResponse) {
	conn := e.Meta().STSClient(ctx)
	if _, err := conn.GetSessionToken(ctx, &sts.GetSessionTokenInput{}); err != nil {
		response.Diagnostics.AddError("renewing", err.Error())
	}
}

func (e *sessionEphemeralResource) Close(ctx context.Context, request ephemeral.CloseRequest, response *ephemeral.CloseResponse) {
	conn := e.Meta().STSClient(ctx)
	if _, err := conn.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}); err != nil {
		response.Diagnostics.AddError("closing", err.Error())
	}
}
`

// ephemeralNoCallSrc is an ephemeral resource whose Open obtains an SDK client
// yet reaches no call the parser reads, as a presigned request does.
const ephemeralNoCallSrc = `package demo

// @EphemeralResource("aws_demo_presigned", name="Presigned")
func newPresignedEphemeralResource(_ context.Context) (ephemeral.EphemeralResourceWithConfigure, error) {
	return &presignedEphemeralResource{}, nil
}

type presignedEphemeralResource struct {
	framework.EphemeralResourceWithModel[presignedEphemeralResourceModel]
}

func (e *presignedEphemeralResource) Open(ctx context.Context, request ephemeral.OpenRequest, response *ephemeral.OpenResponse) {
	conn := e.Meta().STSClient(ctx)
	_ = conn
}
`

func ephemeralProvider(t *testing.T) *SourceProvider {
	t.Helper()
	dir := t.TempDir()
	svc := filepath.Join(dir, "internal", "service", "demo")
	if err := os.MkdirAll(svc, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, src := range map[string]string{
		"secret_ephemeral.go":    ephemeralOpenSrc,
		"session_ephemeral.go":   ephemeralLifecycleSrc,
		"presigned_ephemeral.go": ephemeralNoCallSrc,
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

// TestSourceProvider_EphemeralResources verifies that the parser records an
// ephemeral resource under an "ephemeral." key, with the actions its Open,
// Renew and Close methods make, and leaves out a type whose open it could not
// read.
func TestSourceProvider_EphemeralResources(t *testing.T) {
	p := ephemeralProvider(t)

	s, err := p.Resolve("ephemeral.aws_demo_secret")
	if err != nil {
		t.Fatalf("Resolve(ephemeral.aws_demo_secret): %v", err)
	}
	if got := s.Actions("open"); len(got) != 1 || got[0] != "kms:Decrypt" {
		t.Errorf("open actions = %v, want [kms:Decrypt]", got)
	}
	if _, ok := s.Ops["create"]; ok {
		t.Errorf("ops = %v, want no create", s.Ops)
	}

	session, err := p.Resolve("ephemeral.aws_demo_session")
	if err != nil {
		t.Fatalf("Resolve(ephemeral.aws_demo_session): %v", err)
	}
	for op, want := range map[string]string{
		"open":  "ecr:GetAuthorizationToken",
		"renew": "sts:GetSessionToken",
		"close": "sts:GetCallerIdentity",
	} {
		got := session.Actions(op)
		if len(got) != 1 || got[0] != want {
			t.Errorf("%s actions = %v, want [%s]", op, got, want)
		}
	}

	if _, err := p.Resolve("ephemeral.aws_demo_presigned"); err == nil {
		t.Error("an ephemeral resource whose open the parser cannot read must be left out of the table")
	}
	if _, err := p.Resolve("aws_demo_secret"); err == nil {
		t.Error("an ephemeral type must not be recorded under its bare resource type")
	}
}

// TestSourceProvider_EphemeralLifecycleNoCalls verifies that an ephemeral
// resource whose Open makes a call the parser reads, and which has no Renew
// or Close method of its own, carries open only: the framework's embedded
// defaults for Renew and Close call nothing.
func TestSourceProvider_EphemeralLifecycleNoCalls(t *testing.T) {
	p := ephemeralProvider(t)
	s, err := p.Resolve("ephemeral.aws_demo_secret")
	if err != nil {
		t.Fatalf("Resolve(ephemeral.aws_demo_secret): %v", err)
	}
	if len(s.Ops) != 1 {
		t.Errorf("ops = %v, want open only", s.Ops)
	}
}

// TestSourceProvider_EphemeralEKSClusterAuthCorrection verifies that the
// hand-written correction records ephemeral.aws_eks_cluster_auth with an empty
// open list although its Open obtains an STS client and calls only
// generator.GetWithSTS, which presigns a GetCallerIdentity request locally and
// sends nothing to AWS.
func TestSourceProvider_EphemeralEKSClusterAuthCorrection(t *testing.T) {
	dir := t.TempDir()
	svc := filepath.Join(dir, "internal", "service", "eks")
	if err := os.MkdirAll(svc, 0o755); err != nil {
		t.Fatal(err)
	}
	src := `package eks

// @EphemeralResource(aws_eks_cluster_auth, name="ClusterAuth")
func newClusterAuthEphemeralResource(_ context.Context) (ephemeral.EphemeralResourceWithConfigure, error) {
	return &clusterAuthEphemeralResource{}, nil
}

type clusterAuthEphemeralResource struct {
	framework.EphemeralResourceWithModel[clusterAuthEphemeralResourceModel]
}

func (e *clusterAuthEphemeralResource) Open(ctx context.Context, request ephemeral.OpenRequest, response *ephemeral.OpenResponse) {
	conn := e.Meta().STSClient(ctx)
	generator, err := NewGenerator(false, false)
	if err != nil {
		return
	}
	if _, err := generator.GetWithSTS(ctx, "demo", conn); err != nil {
		response.Diagnostics.AddError("opening", err.Error())
	}
}
`
	if err := os.WriteFile(filepath.Join(svc, "cluster_auth_ephemeral.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	p := NewSourceProviderWithPath(dir)
	if err := p.Ensure(); err != nil {
		t.Fatal(err)
	}
	s, err := p.Resolve("ephemeral.aws_eks_cluster_auth")
	if err != nil {
		t.Fatalf("Resolve(ephemeral.aws_eks_cluster_auth): %v", err)
	}
	if reqs, ok := s.Requirements("open"); !ok || len(reqs) != 0 {
		t.Errorf("open = %v, %v; want an empty known open", reqs, ok)
	}
	if len(s.Incomplete) != 0 {
		t.Errorf("incomplete = %v, want none", s.Incomplete)
	}
	if len(s.Ops) != 1 {
		t.Errorf("ops = %v, want open only", s.Ops)
	}
}

// TestEphemeralAnnotations pins every spelling of the @EphemeralResource
// annotation the provider uses: quoted and unquoted.
func TestEphemeralAnnotations(t *testing.T) {
	cases := map[string]struct {
		src  string
		kind string
	}{
		"quoted":   {`// @EphemeralResource("aws_kms_secrets", name="Secrets")`, "aws_kms_secrets"},
		"unquoted": {`// @EphemeralResource(aws_eks_cluster_auth, name="ClusterAuth")`, "aws_eks_cluster_auth"},
		"spaced":   {`// @EphemeralResource( "aws_demo_thing", name="Thing")`, "aws_demo_thing"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := frameworkEphemeralType(tc.src); got != tc.kind {
				t.Errorf("frameworkEphemeralType = %q, want %q", got, tc.kind)
			}
		})
	}
	for _, src := range []string{
		`// @FrameworkResource("aws_demo_thing", name="Thing")`,
		`// @FrameworkDataSource("aws_demo_data", name="Data")`,
		`// @SDKResource("aws_demo_legacy", name="Legacy")`,
	} {
		if got := frameworkEphemeralType(src); got != "" {
			t.Errorf("frameworkEphemeralType(%q) = %q, want empty", strings.TrimSpace(src), got)
		}
	}
}
