// Package s3 is the S3 object store client for the CNDS update pipeline's transit bucket: the Syncer writes the
// mirrored catalog + content, the airgapped update server reads them. Backed by a Ceph RGW bucket provisioned
// through an ObjectBucketClaim, whose Secret (keys) + ConfigMap (endpoint/bucket) the pod receives as
// environment (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, BUCKET_HOST, BUCKET_NAME, BUCKET_PORT) — the OBC
// contract.
//
// Uses aws-sdk-go-v2, cherry-picked to the S3 service only (service/s3 + core + credentials + smithy), with
// static credentials and a custom path-style endpoint — no AWS config/credential-chain module, no other
// service clients.
package s3

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// Config locates and authenticates to the bucket.
type Config struct {
	Endpoint  string // host:port
	Bucket    string
	AccessKey string
	SecretKey string
	Region    string
	UseSSL    bool
}

// ConfigFromEnv builds a Config from the OBC-provided environment.
func ConfigFromEnv() (Config, error) {
	host, port := os.Getenv("BUCKET_HOST"), os.Getenv("BUCKET_PORT")
	c := Config{
		Bucket:    os.Getenv("BUCKET_NAME"),
		AccessKey: os.Getenv("AWS_ACCESS_KEY_ID"),
		SecretKey: os.Getenv("AWS_SECRET_ACCESS_KEY"),
		Region:    os.Getenv("BUCKET_REGION"),
		UseSSL:    port == "443",
	}
	if host == "" || c.Bucket == "" || c.AccessKey == "" {
		return c, fmt.Errorf("incomplete S3 env (need BUCKET_HOST, BUCKET_NAME, AWS_ACCESS_KEY_ID)")
	}
	if c.Region == "" {
		c.Region = "us-east-1"
	}
	if port == "" {
		port = "80"
	}
	c.Endpoint = host + ":" + port
	return c, nil
}

// Store is an S3 bucket handle.
type Store struct {
	cl     *s3.Client
	bucket string
}

// Open prepares a bucket client (no network call).
func Open(cfg Config) (*Store, error) {
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	scheme := "http"
	if cfg.UseSSL {
		scheme = "https"
	}
	cl := s3.New(s3.Options{
		Region:       cfg.Region,
		Credentials:  credentials.NewStaticCredentialsProvider(cfg.AccessKey, cfg.SecretKey, ""),
		BaseEndpoint: aws.String(scheme + "://" + cfg.Endpoint),
		UsePathStyle: true, // Ceph RGW / OBC: path-style addressing
	})
	return &Store{cl: cl, bucket: cfg.Bucket}, nil
}

// PutBytes stores a byte slice.
func (s *Store) PutBytes(ctx context.Context, key string, b []byte, contentType string) error {
	return s.Put(ctx, key, &readSeekLen{data: b}, int64(len(b)), contentType)
}

// readSeekLen is a tiny in-memory ReadSeeker so the SDK can set the payload hash without re-reading a stream.
type readSeekLen struct {
	data []byte
	pos  int64
}

func (r *readSeekLen) Read(p []byte) (int, error) {
	if r.pos >= int64(len(r.data)) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.pos:])
	r.pos += int64(n)
	return n, nil
}

func (r *readSeekLen) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
		r.pos = offset
	case io.SeekCurrent:
		r.pos += offset
	case io.SeekEnd:
		r.pos = int64(len(r.data)) + offset
	}
	return r.pos, nil
}

// Put stores a stream of known size.
func (s *Store) Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) error {
	in := &s3.PutObjectInput{Bucket: &s.bucket, Key: &key, Body: r}
	if size >= 0 {
		in.ContentLength = aws.Int64(size)
	}
	if contentType != "" {
		in.ContentType = &contentType
	}
	// A content .cab is streamed straight from the Microsoft CDN — a non-seekable reader. Over an HTTPS endpoint
	// the SDK signs it as UNSIGNED-PAYLOAD on its own, but over a plaintext-HTTP endpoint (an in-cluster Ceph RGW
	// reached on :80) the SigV4 signer falls back to hashing the body, which needs to seek to the start and fails
	// ("request stream is not seekable"). Force UNSIGNED-PAYLOAD for a non-seekable body so the push works on an
	// HTTP endpoint too; integrity still holds (the mirror verifies Microsoft's SHA1 in flight and records sha256,
	// and the OCI path is cosign-signed — plain HTTP S3 is the explicitly-unsigned backend).
	var opts []func(*s3.Options)
	if _, seekable := r.(io.Seeker); !seekable {
		opts = append(opts, func(o *s3.Options) {
			o.APIOptions = append(o.APIOptions, v4.SwapComputePayloadSHA256ForUnsignedPayloadMiddleware)
		})
	}
	if _, err := s.cl.PutObject(ctx, in, opts...); err != nil {
		return fmt.Errorf("PUT %s: %w", key, err)
	}
	return nil
}

// Delete removes an object (used to reclaim superseded payloads during retention GC). Deleting an absent key
// is not an error in S3.
func (s *Store) Delete(ctx context.Context, key string) error {
	if _, err := s.cl.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &s.bucket, Key: &key}); err != nil {
		return fmt.Errorf("DELETE %s: %w", key, err)
	}
	return nil
}

// Get opens an object for reading (caller closes). rangeHdr, when set (e.g. "bytes=0-1023"), requests a range.
func (s *Store) Get(ctx context.Context, key, rangeHdr string) (io.ReadCloser, int64, error) {
	in := &s3.GetObjectInput{Bucket: &s.bucket, Key: &key}
	if rangeHdr != "" {
		in.Range = &rangeHdr
	}
	out, err := s.cl.GetObject(ctx, in)
	if err != nil {
		return nil, 0, fmt.Errorf("GET %s: %w", key, err)
	}
	size := int64(-1)
	if out.ContentLength != nil {
		size = *out.ContentLength
	}
	return out.Body, size, nil
}

// GetRange fetches an object (optionally a byte range), returning the body plus the response's ContentLength
// and ContentRange — enough for the server to relay a 206 Partial Content to a BITS client.
func (s *Store) GetRange(ctx context.Context, key, rangeHdr string) (body io.ReadCloser, contentLength int64, contentRange string, err error) {
	in := &s3.GetObjectInput{Bucket: &s.bucket, Key: &key}
	if rangeHdr != "" {
		in.Range = &rangeHdr
	}
	out, err := s.cl.GetObject(ctx, in)
	if err != nil {
		return nil, 0, "", fmt.Errorf("GET %s: %w", key, err)
	}
	if out.ContentLength != nil {
		contentLength = *out.ContentLength
	}
	if out.ContentRange != nil {
		contentRange = *out.ContentRange
	}
	return out.Body, contentLength, contentRange, nil
}

// GetBytes reads an entire object.
func (s *Store) GetBytes(ctx context.Context, key string) ([]byte, error) {
	rc, _, err := s.Get(ctx, key, "")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(rc)
}

// Stat returns an object's size and whether it exists (HEAD).
func (s *Store) Stat(ctx context.Context, key string) (int64, bool) {
	out, err := s.cl.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &s.bucket, Key: &key})
	if err != nil {
		return 0, false
	}
	if out.ContentLength != nil {
		return *out.ContentLength, true
	}
	return 0, true
}

// List returns the keys under a prefix (ListObjectsV2, paginated).
func (s *Store) List(ctx context.Context, prefix string) ([]string, error) {
	var keys []string
	p := s3.NewListObjectsV2Paginator(s.cl, &s3.ListObjectsV2Input{Bucket: &s.bucket, Prefix: &prefix})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return keys, fmt.Errorf("LIST %s: %w", prefix, err)
		}
		for _, o := range page.Contents {
			if o.Key != nil {
				keys = append(keys, *o.Key)
			}
		}
	}
	return keys, nil
}

var _ = time.Second
