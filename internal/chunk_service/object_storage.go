package chunk_service

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

type ObjectStorageConfig struct {
	Endpoint        string
	Region          string
	Bucket          string
	AccessKeyID     string
	SecretAccessKey string
	ForcePathStyle  bool
}

type objectStore struct {
	endpoint        *url.URL
	region          string
	bucket          string
	accessKeyID     string
	secretAccessKey string
	forcePathStyle  bool
	client          *http.Client
}

var ErrObjectNotFound = errors.New("object not found")

// ConfigureObjectStorage registers S3/R2 backing storage for object_storage projects.
// an empty endpoint or bucket leaves object_storage unavailable without failing startup.
func ConfigureObjectStorage(cfg ObjectStorageConfig) error {
	storageConfigMu.Lock()
	defer storageConfigMu.Unlock()

	objectClient = nil
	endpoint := strings.TrimSpace(cfg.Endpoint)
	bucket := strings.TrimSpace(cfg.Bucket)
	accessKey := strings.TrimSpace(cfg.AccessKeyID)
	secretKey := strings.TrimSpace(cfg.SecretAccessKey)
	if endpoint == "" && bucket == "" {
		return nil
	}
	if endpoint == "" || bucket == "" || accessKey == "" || secretKey == "" {
		return errors.New("object storage requires endpoint, bucket, access key id, and secret access key")
	}
	if !strings.Contains(endpoint, "://") {
		endpoint = "https://" + endpoint
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("invalid object storage endpoint %q", cfg.Endpoint)
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = "auto"
	}

	objectClient = &objectStore{
		endpoint:        parsed,
		region:          region,
		bucket:          bucket,
		accessKeyID:     accessKey,
		secretAccessKey: secretKey,
		forcePathStyle:  cfg.ForcePathStyle,
		client: &http.Client{
			Timeout: 60 * time.Second,
			Transport: &http.Transport{
				MaxIdleConnsPerHost:   32,
				IdleConnTimeout:       90 * time.Second,
				ResponseHeaderTimeout: 30 * time.Second,
			},
		},
	}
	return nil
}

func ObjectStorageAvailable() bool {
	storageConfigMu.RLock()
	defer storageConfigMu.RUnlock()
	return objectClient != nil
}

func currentObjectStore() (*objectStore, error) {
	storageConfigMu.RLock()
	defer storageConfigMu.RUnlock()
	if objectClient == nil {
		return nil, errors.New("object storage is not configured")
	}
	return objectClient, nil
}

func (s *objectStore) objectURL(key string, query url.Values) (string, string) {
	u := *s.endpoint
	cleanKey := strings.TrimLeft(key, "/")
	basePath := strings.TrimRight(s.endpoint.Path, "/")
	if s.forcePathStyle {
		if cleanKey == "" {
			u.Path = basePath + "/" + s.bucket
		} else {
			u.Path = basePath + "/" + s.bucket + "/" + cleanKey
		}
	} else {
		u.Host = s.bucket + "." + u.Host
		if cleanKey == "" {
			u.Path = basePath + "/"
		} else {
			u.Path = basePath + "/" + cleanKey
		}
	}
	canonicalURI := encodeS3Path(u.Path)
	u.RawPath = canonicalURI
	if len(query) > 0 {
		u.RawQuery = canonicalS3Query(query)
	}
	return u.String(), canonicalURI
}

func (s *objectStore) signRequest(req *http.Request, canonicalURI string, payload []byte, now time.Time) {
	sum := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(sum[:])
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")

	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)

	headers := map[string]string{
		"host":                 req.URL.Host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	if ct := req.Header.Get("Content-Type"); ct != "" {
		headers["content-type"] = strings.TrimSpace(ct)
	}

	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonicalHeaders strings.Builder
	for _, k := range keys {
		canonicalHeaders.WriteString(k)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(headers[k])
		canonicalHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(keys, ";")

	canonicalReq := strings.Join([]string{
		req.Method,
		canonicalURI,
		req.URL.RawQuery,
		canonicalHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	reqHash := sha256.Sum256([]byte(canonicalReq))
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, s.region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(reqHash[:]),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+s.secretAccessKey), dateStamp)
	kRegion := hmacSHA256(kDate, s.region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	auth := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s.accessKeyID, scope, signedHeaders, sig,
	)
	req.Header.Set("Authorization", auth)
}

func (s *objectStore) do(ctx context.Context, method, key string, query url.Values, payload []byte, contentType string) (*http.Response, error) {
	rawURL, canonicalURI := s.objectURL(key, query)
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, err
	}
	if payload != nil {
		req.ContentLength = int64(len(payload))
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	s.signRequest(req, canonicalURI, payload, time.Now())
	return s.client.Do(req)
}

func (s *objectStore) putObject(ctx context.Context, key string, data []byte) error {
	resp, err := s.do(ctx, http.MethodPut, key, nil, data, "application/octet-stream")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("s3 put %s failed (%d): %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (s *objectStore) getObject(ctx context.Context, key string) ([]byte, error) {
	resp, err := s.do(ctx, http.MethodGet, key, nil, nil, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, sql.ErrNoRows
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("s3 get %s failed (%d): %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return io.ReadAll(resp.Body)
}

func (s *objectStore) headObject(ctx context.Context, key string) (bool, error) {
	resp, err := s.do(ctx, http.MethodHead, key, nil, nil, "")
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return true, nil
	}
	return false, fmt.Errorf("s3 head %s failed (%d)", key, resp.StatusCode)
}

func (s *objectStore) deleteObject(ctx context.Context, key string) error {
	resp, err := s.do(ctx, http.MethodDelete, key, nil, nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return fmt.Errorf("s3 delete %s failed (%d): %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
}

type listObjectsV2Result struct {
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
	Contents              []struct {
		Key string `xml:"Key"`
	} `xml:"Contents"`
}

func (s *objectStore) deletePrefix(ctx context.Context, prefix string) error {
	token := ""
	for {
		q := url.Values{
			"list-type": []string{"2"},
			"prefix":    []string{prefix},
		}
		if token != "" {
			q.Set("continuation-token", token)
		}
		resp, err := s.do(ctx, http.MethodGet, "", q, nil, "")
		if err != nil {
			return err
		}
		body, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return readErr
		}
		if resp.StatusCode == http.StatusNotFound {
			return nil
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("s3 list prefix %s failed (%d): %s", prefix, resp.StatusCode, strings.TrimSpace(string(body)))
		}
		var parsed listObjectsV2Result
		if err := xml.Unmarshal(body, &parsed); err != nil {
			return fmt.Errorf("decode s3 list response: %w", err)
		}
		for _, item := range parsed.Contents {
			if err := s.deleteObject(ctx, item.Key); err != nil {
				return err
			}
		}
		if !parsed.IsTruncated || parsed.NextContinuationToken == "" {
			return nil
		}
		token = parsed.NextContinuationToken
	}
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func encodeS3Path(p string) string {
	if p == "" {
		return "/"
	}
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		parts[i] = awsEscape(seg)
	}
	return strings.Join(parts, "/")
}

func canonicalS3Query(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var pairs []string
	for _, k := range keys {
		ek := awsEscape(k)
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			pairs = append(pairs, ek+"="+awsEscape(v))
		}
	}
	return strings.Join(pairs, "&")
}

// awsEscape implements RFC 3986 percent-encoding required by SigV4.
func awsEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '~' || c == '.' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
