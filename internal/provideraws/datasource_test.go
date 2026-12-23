package provideraws

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// sdkDataSourceSrc is a trimmed SDK data source: it reads with the type's own
// read function, which calls s3:GetBucketLocation.
const sdkDataSourceSrc = `package demo

// @SDKDataSource("aws_demo_thing", name="Thing")
func dataSourceThing() *schema.Resource {
	return &schema.Resource{
		ReadWithoutTimeout: dataSourceThingRead,
	}
}

func dataSourceThingRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var diags diag.Diagnostics
	conn := meta.(*conns.AWSClient).S3Client(ctx)
	if _, err := conn.GetBucketLocation(ctx, &s3.GetBucketLocationInput{}); err != nil {
		return sdkdiag.AppendErrorf(diags, "reading: %s", err)
	}
	return diags
}
`

// frameworkDataSourceSrc is a trimmed Framework data source: it reads through
// the Read method of the type its annotated constructor builds.
const frameworkDataSourceSrc = `package demo

// @FrameworkDataSource("aws_demo_fw_thing", name="FW Thing")
func newThingDataSource(context.Context) (datasource.DataSourceWithConfigure, error) {
	return &thingDataSource{}, nil
}

type thingDataSource struct {
	framework.DataSourceWithModel[thingDataSourceModel]
}

func (d *thingDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	conn := d.Meta().S3Client(ctx)
	if _, err := conn.ListBuckets(ctx, &s3.ListBucketsInput{}); err != nil {
		resp.Diagnostics.AddError("reading", err.Error())
	}
}
`

// noCallDataSourceSrc is a data source whose read makes no AWS call, so it
// needs no permission.
const noCallDataSourceSrc = `package demo

// @SDKDataSource("aws_demo_local", name="Local")
func dataSourceLocal() *schema.Resource {
	return &schema.Resource{
		ReadWithoutTimeout: dataSourceLocalRead,
	}
}

func dataSourceLocalRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	return nil
}
`

// incompleteDataSourceSrc is a data source whose read obtains an SDK client
// yet makes no call the parser reads, as a presigned request does.
const incompleteDataSourceSrc = `package demo

// @SDKDataSource("aws_demo_presigned", name="Presigned")
func dataSourcePresigned() *schema.Resource {
	return &schema.Resource{
		ReadWithoutTimeout: dataSourcePresignedRead,
	}
}

func dataSourcePresignedRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	conn := meta.(*conns.AWSClient).S3Client(ctx)
	_ = conn
	return nil
}
`

func dataSourceProvider(t *testing.T) *SourceProvider {
	t.Helper()
	dir := t.TempDir()
	svc := filepath.Join(dir, "internal", "service", "demo")
	if err := os.MkdirAll(svc, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, src := range map[string]string{
		"thing_data_source.go":     sdkDataSourceSrc,
		"fw_thing_data_source.go":  frameworkDataSourceSrc,
		"local_data_source.go":     noCallDataSourceSrc,
		"presigned_data_source.go": incompleteDataSourceSrc,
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

// TestSourceProvider_DataSourceReads verifies that the parser records the read
// actions of an SDK data source and a Framework data source under a "data."
// key, and leaves out a data source whose read it could not read.
func TestSourceProvider_DataSourceReads(t *testing.T) {
	p := dataSourceProvider(t)

	for _, tc := range []struct {
		key    string
		action string
	}{
		{"data.aws_demo_thing", "s3:GetBucketLocation"},
		{"data.aws_demo_fw_thing", "s3:ListAllMyBuckets"},
	} {
		s, err := p.Resolve(tc.key)
		if err != nil {
			t.Fatalf("Resolve(%s): %v", tc.key, err)
		}
		if s.TypeName != tc.key {
			t.Errorf("%s: TypeName = %q, want the data. key", tc.key, s.TypeName)
		}
		if got := s.Actions("read"); len(got) != 1 || got[0] != tc.action {
			t.Errorf("%s: read actions = %v, want [%s]", tc.key, got, tc.action)
		}
		if len(s.Ops) != 1 {
			t.Errorf("%s: ops = %v, want read only", tc.key, s.Ops)
		}
	}

	// A read that makes no call is recorded with an empty read list, so it
	// passes rather than being reported unresolved.
	local, err := p.Resolve("data.aws_demo_local")
	if err != nil {
		t.Fatalf("Resolve(data.aws_demo_local): %v", err)
	}
	if reqs, ok := local.Requirements("read"); !ok || len(reqs) != 0 {
		t.Errorf("data.aws_demo_local read = %v, %v; want an empty known read", reqs, ok)
	}
	if len(local.Incomplete) != 0 {
		t.Errorf("data.aws_demo_local incomplete = %v, want none", local.Incomplete)
	}

	// A read the parser could not see is left out of the table, so a run
	// reports its type as unresolved instead of passing in silence.
	if _, err := p.Resolve("data.aws_demo_presigned"); err == nil {
		t.Error("Resolve(data.aws_demo_presigned) succeeded, want the type left out")
	}
	// A data source shares its name with a resource key only by its prefix.
	if _, err := p.Resolve("aws_demo_thing"); err == nil {
		t.Error("Resolve(aws_demo_thing) succeeded, want the data source not read as a resource")
	}
}

// TestDataSourceAnnotations verifies the annotation forms the provider uses
// for data sources, and that a resource annotation is not taken for one.
func TestDataSourceAnnotations(t *testing.T) {
	for src, want := range map[string]string{
		`// @SDKDataSource("aws_secretsmanager_secret_version", name="Secret Version")`: "aws_secretsmanager_secret_version",
		`// @SDKDataSource("aws_kms_key", name="KMS Key")`:                              "aws_kms_key",
		`// @SDKResource("aws_kms_key", name="KMS Key")`:                                "",
		// A file may name the resource and the data source of one type; the
		// data source annotation still names the data source type.
		`// @SDKResource("aws_kms_key", name="Key")
// @SDKDataSource("aws_kms_key", name="Key")`: "aws_kms_key",
	} {
		got := dataSourceTypesFromAnnotation([]byte(src))
		if want == "" {
			if len(got) != 0 {
				t.Errorf("dataSourceTypesFromAnnotation(%q) = %v, want none", src, got)
			}
			continue
		}
		if len(got) != 1 || got[0] != want {
			t.Errorf("dataSourceTypesFromAnnotation(%q) = %v, want [%s]", src, got, want)
		}
	}
	for src, want := range map[string]string{
		`// @FrameworkDataSource("aws_synthetics_runtime_versions", name="Runtime Versions")`: "aws_synthetics_runtime_versions",
		`// @FrameworkDataSource( aws_msk_topic, name="Topic")`:                               "aws_msk_topic",
		`// @FrameworkResource("aws_kms_key", name="Key")`:                                    "",
	} {
		if got := frameworkDataSourceType(src); got != want {
			t.Errorf("frameworkDataSourceType(%q) = %q, want %q", src, got, want)
		}
	}
	if got := frameworkResourceType(`// @FrameworkDataSource("aws_msk_topic", name="Topic")`); got != "" {
		t.Errorf("frameworkResourceType took a data source annotation: %q", got)
	}
}

// TestSourceProvider_DataSourceGates verifies that a data source read keeps
// the guard its read function tests, as a resource read does. A read gated on
// a configured attribute is a conditional permission, so the default
// --only-required filter drops it and no-filter keeps it.
func TestSourceProvider_DataSourceGates(t *testing.T) {
	dir := t.TempDir()
	svc := filepath.Join(dir, "internal", "service", "demo")
	if err := os.MkdirAll(svc, 0o755); err != nil {
		t.Fatal(err)
	}
	src := `package demo

// @SDKDataSource("aws_demo_gated", name="Gated")
func dataSourceGated() *schema.Resource {
	return &schema.Resource{
		ReadWithoutTimeout: dataSourceGatedRead,
	}
}

func dataSourceGatedRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	var diags diag.Diagnostics
	conn := meta.(*conns.AWSClient).S3Client(ctx)
	if v, ok := d.GetOk("policy"); ok {
		_, err := conn.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{})
		if err != nil {
			return sdkdiag.AppendErrorf(diags, "reading policy: %s", err)
		}
	}
	return diags
}
`
	if err := os.WriteFile(filepath.Join(svc, "gated_data_source.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	p := NewSourceProviderWithPath(dir)
	if err := p.Ensure(); err != nil {
		t.Fatal(err)
	}
	s, err := p.Resolve("data.aws_demo_gated")
	if err != nil {
		t.Fatal(err)
	}
	gates := s.Gates("read", "s3:GetBucketPolicy")
	if len(gates) != 1 || gates[0].Attribute != "policy" {
		t.Errorf("gates = %+v, want one on policy", gates)
	}
}

// TestDataSourceKeysNeverCollide verifies that a data source and a resource
// of the same terraform type get separate entries.
func TestDataSourceKeysNeverCollide(t *testing.T) {
	dir := t.TempDir()
	svc := filepath.Join(dir, "internal", "service", "demo")
	if err := os.MkdirAll(svc, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"key.go": `package demo

// @SDKResource("aws_demo_key", name="Key")
func resourceKey() *schema.Resource {
	return &schema.Resource{CreateWithoutTimeout: resourceKeyCreate}
}

func resourceKeyCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	conn := meta.(*conns.AWSClient).S3Client(ctx)
	_, _ = conn.CreateBucket(ctx, &s3.CreateBucketInput{})
	return nil
}
`,
		"key_data_source.go": `package demo

// @SDKDataSource("aws_demo_key", name="Key")
func dataSourceKey() *schema.Resource {
	return &schema.Resource{ReadWithoutTimeout: dataSourceKeyRead}
}

func dataSourceKeyRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	conn := meta.(*conns.AWSClient).S3Client(ctx)
	_, _ = conn.GetBucketLocation(ctx, &s3.GetBucketLocationInput{})
	return nil
}
`,
	}
	for name, src := range files {
		if err := os.WriteFile(filepath.Join(svc, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p := NewSourceProviderWithPath(dir)
	if err := p.Ensure(); err != nil {
		t.Fatal(err)
	}
	res, err := p.Resolve("aws_demo_key")
	if err != nil {
		t.Fatalf("Resolve(aws_demo_key): %v", err)
	}
	if got := strings.Join(res.Actions("create"), ","); !strings.Contains(got, "s3:CreateBucket") {
		t.Errorf("resource create actions = %v, want s3:CreateBucket", got)
	}
	data, err := p.Resolve("data.aws_demo_key")
	if err != nil {
		t.Fatalf("Resolve(data.aws_demo_key): %v", err)
	}
	if got := data.Actions("read"); len(got) != 1 || got[0] != "s3:GetBucketLocation" {
		t.Errorf("data source read actions = %v, want [s3:GetBucketLocation]", got)
	}
}

// TestSourceProvider_EKSClusterAuthCorrection verifies that the hand-written
// data source correction records data.aws_eks_cluster_auth with an empty read
// although its read obtains an STS client and calls only a presigner the
// parser cannot read.
func TestSourceProvider_EKSClusterAuthCorrection(t *testing.T) {
	dir := t.TempDir()
	svc := filepath.Join(dir, "internal", "service", "eks")
	if err := os.MkdirAll(svc, 0o755); err != nil {
		t.Fatal(err)
	}
	src := `package eks

// @SDKDataSource("aws_eks_cluster_auth", name="Cluster Authentication Token")
func dataSourceClusterAuth() *schema.Resource {
	return &schema.Resource{
		ReadWithoutTimeout: dataSourceClusterAuthRead,
	}
}

func dataSourceClusterAuthRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	conn := meta.(*conns.AWSClient).STSClient(ctx)
	token, err := generator.GetWithSTS(ctx, name, conn)
	if err != nil {
		return sdkdiag.AppendErrorf(diags, "reading: %s", err)
	}
	d.SetId(name)
	d.Set("token", token.Token)
	return diags
}
`
	if err := os.WriteFile(filepath.Join(svc, "cluster_auth_data_source.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	p := NewSourceProviderWithPath(dir)
	if err := p.Ensure(); err != nil {
		t.Fatal(err)
	}
	s, err := p.Resolve("data.aws_eks_cluster_auth")
	if err != nil {
		t.Fatalf("Resolve(data.aws_eks_cluster_auth): %v", err)
	}
	if reqs, ok := s.Requirements("read"); !ok || len(reqs) != 0 {
		t.Errorf("read = %v, %v; want an empty known read", reqs, ok)
	}
	if len(s.Incomplete) != 0 {
		t.Errorf("incomplete = %v, want none", s.Incomplete)
	}
	if len(s.Ops) != 1 {
		t.Errorf("ops = %v, want read only", s.Ops)
	}
}
