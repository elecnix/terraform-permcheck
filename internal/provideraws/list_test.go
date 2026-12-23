package provideraws

import (
	"os"
	"path/filepath"
	"testing"
)

// listResourceSrc is an SDK resource and its list resource: the list calls
// s3:ListBucket, and the read of each result under include_resource calls
// s3:GetObject.
const listResourceSrc = `package demo

// @SDKResource("aws_demo_thing", name="Thing")
func resourceThing() *schema.Resource {
	return &schema.Resource{
		CreateWithoutTimeout: func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
			conn := meta.(*conns.AWSClient).S3Client(ctx)
			if _, err := conn.CreateBucket(ctx, &s3.CreateBucketInput{}); err != nil {
				return diag.FromErr(err)
			}
			return nil
		},
	}
}
`

const listResourceListSrc = `package demo

// @SDKListResource("aws_demo_thing")
func newThingResourceAsListResource() inttypes.ListResourceForSDK {
	l := thingListResource{}
	l.SetResourceSchema(resourceThing())
	return &l
}

type thingListResource struct {
	framework.ListResourceWithSDKv2Resource
}

func (l *thingListResource) List(ctx context.Context, request list.ListRequest, stream *list.ListResultsStream) {
	conn := l.Meta().S3Client(ctx)

	stream.Results = func(yield func(list.ListResult) bool) {
		if _, err := conn.ListObjectsV2(ctx, &s3.ListObjectsV2Input{}); err != nil {
			return
		}
		if request.IncludeResource {
			if _, err := conn.GetObject(ctx, &s3.GetObjectInput{}); err != nil {
				return
			}
		}
	}
}
`

// listLateResourceSrc declares its resource in zeta_resource.go, which sorts
// after alpha_list.go where its list resource lives, so the parse reaches the
// list resource first and merges into an entry it has not built yet.
const listLateResourceSrc = `package demo

// @SDKResource("aws_demo_late", name="Late")
func resourceLate() *schema.Resource {
	return &schema.Resource{
		CreateWithoutTimeout: func(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
			conn := meta.(*conns.AWSClient).S3Client(ctx)
			if _, err := conn.CreateBucket(ctx, &s3.CreateBucketInput{}); err != nil {
				return diag.FromErr(err)
			}
			return nil
		},
	}
}
`

const listLateListSrc = `package demo

// @SDKListResource("aws_demo_late")
func newLateResourceAsListResource() inttypes.ListResourceForSDK {
	l := lateListResource{}
	return &l
}

type lateListResource struct {
	framework.ListResourceWithSDKv2Resource
}

func (l *lateListResource) List(ctx context.Context, request list.ListRequest, stream *list.ListResultsStream) {
	conn := l.Meta().S3Client(ctx)
	if _, err := conn.ListBuckets(ctx, &s3.ListBucketsInput{}); err != nil {
		return
	}
}
`

// listFrameworkSrc is a framework list resource whose List calls
// s3:ListAllMyBuckets, and whose include_resource branch calls s3:GetObject.
const listFrameworkSrc = `package demo

// @FrameworkListResource("aws_demo_fw_thing")
func newFWThingResourceAsListResource() list.ListResourceWithConfigure {
	return &fwThingListResource{}
}

type fwThingListResource struct {
	framework.WithList
}

func (l *fwThingListResource) List(ctx context.Context, request list.ListRequest, stream *list.ListResultsStream) {
	conn := l.Meta().S3Client(ctx)
	if _, err := conn.ListBuckets(ctx, &s3.ListBucketsInput{}); err != nil {
		return
	}
	if request.IncludeResource {
		if _, err := conn.GetObject(ctx, &s3.GetObjectInput{}); err != nil {
			return
		}
	}
}
`

// listNoCallSrc is a list resource whose List obtains an SDK client yet
// reaches no call the parser reads, so the type keeps no list operation and
// the operation is marked incomplete.
const listNoCallSrc = `package demo

// @SDKListResource("aws_demo_nothing")
func newNothingResourceAsListResource() inttypes.ListResourceForSDK {
	l := nothingListResource{}
	return &l
}

type nothingListResource struct {
	framework.ListResourceWithSDKv2Resource
}

func (l *nothingListResource) List(ctx context.Context, request list.ListRequest, stream *list.ListResultsStream) {
	conn := l.Meta().S3Client(ctx)
	_ = conn
}
`

func listProvider(t *testing.T) *SourceProvider {
	t.Helper()
	dir := t.TempDir()
	svc := filepath.Join(dir, "internal", "service", "demo")
	if err := os.MkdirAll(svc, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, src := range map[string]string{
		"thing.go":         listResourceSrc,
		"thing_list.go":    listResourceListSrc,
		"alpha_list.go":    listLateListSrc,
		"zeta_resource.go": listLateResourceSrc,
		"fw_thing_list.go": listFrameworkSrc,
		"nothing_list.go":  listNoCallSrc,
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

// TestSourceProvider_ListResource verifies that the parser records the calls
// an @SDKListResource's List method makes under a "list" operation on the
// resource type's own entry, that a call under request.IncludeResource is
// gated on include_resource, and that the type keeps its create operation.
func TestSourceProvider_ListResource(t *testing.T) {
	p := listProvider(t)

	s, err := p.Resolve("aws_demo_thing")
	if err != nil {
		t.Fatalf("Resolve(aws_demo_thing): %v", err)
	}
	if got := s.Actions("create"); len(got) != 1 || got[0] != "s3:CreateBucket" {
		t.Errorf("create actions = %v, want [s3:CreateBucket]", got)
	}
	if got := s.Actions("list"); len(got) != 2 || got[0] != "s3:ListBucket" || got[1] != "s3:GetObject" {
		t.Fatalf("list actions = %v, want [s3:ListBucket s3:GetObject]", got)
	}
	gates := s.Gates("list", "s3:GetObject")
	if len(gates) != 1 || gates[0].Attribute != "include_resource" {
		t.Errorf("s3:GetObject gates = %+v, want the include_resource gate", gates)
	}
	if gates := s.Gates("list", "s3:ListBucket"); len(gates) != 1 || gates[0].Attribute != "" {
		t.Errorf("s3:ListBucket gates = %+v, want ungated", gates)
	}
}

// TestSourceProvider_ListResourceMergesIntoAnyOrder verifies that a list
// resource merges into the entry of its resource whatever order the two
// files sort in, and that a framework list resource is read too.
func TestSourceProvider_ListResourceMergesIntoAnyOrder(t *testing.T) {
	p := listProvider(t)

	late, err := p.Resolve("aws_demo_late")
	if err != nil {
		t.Fatalf("Resolve(aws_demo_late): %v", err)
	}
	if got := late.Actions("create"); len(got) != 1 || got[0] != "s3:CreateBucket" {
		t.Errorf("create actions = %v, want [s3:CreateBucket]", got)
	}
	if got := late.Actions("list"); len(got) != 1 || got[0] != "s3:ListAllMyBuckets" {
		t.Errorf("list actions = %v, want [s3:ListAllMyBuckets]", got)
	}

	fw, err := p.Resolve("aws_demo_fw_thing")
	if err != nil {
		t.Fatalf("Resolve(aws_demo_fw_thing): %v", err)
	}
	if got := fw.Actions("list"); len(got) != 2 || got[0] != "s3:ListAllMyBuckets" || got[1] != "s3:GetObject" {
		t.Errorf("list actions = %v, want [s3:ListAllMyBuckets s3:GetObject]", got)
	}
	if gates := fw.Gates("list", "s3:GetObject"); len(gates) != 1 || gates[0].Attribute != "include_resource" {
		t.Errorf("s3:GetObject gates = %+v, want the include_resource gate", gates)
	}
}

// TestSourceProvider_ListResourceUnreadableListHasNoOperation verifies that a
// list resource whose List reaches no call the parser reads leaves the type
// without a list operation and marks it incomplete, so a list block is
// reported as unresolved rather than as needing nothing.
func TestSourceProvider_ListResourceUnreadableListHasNoOperation(t *testing.T) {
	p := listProvider(t)

	s, err := p.Resolve("aws_demo_nothing")
	if err != nil {
		t.Fatalf("Resolve(aws_demo_nothing): %v", err)
	}
	if _, ok := s.Ops["list"]; ok {
		t.Errorf("ops = %v, want no list operation", s.Ops)
	}
	if !s.Incomplete["list"] {
		t.Errorf("incomplete = %v, want list", s.Incomplete)
	}
}
