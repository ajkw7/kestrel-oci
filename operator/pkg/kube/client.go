package kube

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/ajkw7/kestrel-oci/operator/api/v1alpha1"
)

type Config struct {
	BaseURL     string
	BearerToken string
	HTTPClient  *http.Client
}

func NewConfigFromURL(baseURL, bearerToken string) Config {
	return Config{
		BaseURL:     strings.TrimRight(baseURL, "/"),
		BearerToken: bearerToken,
		HTTPClient:  &http.Client{},
	}
}

func NewConfigFromInCluster() (Config, error) {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	if host == "" {
		return Config{}, fmt.Errorf("KUBERNETES_SERVICE_HOST not set")
	}
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if port == "" {
		return Config{}, fmt.Errorf("KUBERNETES_SERVICE_PORT not set")
	}

	var token string
	if b, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token"); err == nil {
		token = strings.TrimSpace(string(b))
	}

	httpClient := &http.Client{}
	if caBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"); err == nil {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(caBytes) {
			httpClient.Transport = &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: pool},
			}
		}
	}

	return Config{
		BaseURL:     fmt.Sprintf("https://%s:%s", host, port),
		BearerToken: token,
		HTTPClient:  httpClient,
	}, nil
}

type WatchResult struct {
	Event v1alpha1.WatchEvent
	Err   error
}

type Client struct {
	cfg  Config
	http *http.Client
}

func NewClient(cfg Config) *Client {
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{}
	}
	return &Client{cfg: cfg, http: hc}
}

func (c *Client) collectionURL(namespace string) string {
	return fmt.Sprintf("%s/apis/%s/%s/namespaces/%s/%s", c.cfg.BaseURL, v1alpha1.Group, v1alpha1.Version, namespace, v1alpha1.Plural)
}

func (c *Client) itemURL(namespace, name string) string {
	return c.collectionURL(namespace) + "/" + name
}

func (c *Client) newRequest(ctx context.Context, method, rawURL string, body any) (*http.Request, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, r)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.BearerToken)
	}
	return req, nil
}

func (c *Client) ListWorkloads(ctx context.Context, namespace string) (*v1alpha1.MicroWorkloadList, error) {
	req, err := c.newRequest(ctx, http.MethodGet, c.collectionURL(namespace), nil)
	if err != nil {
		return nil, err
	}
	var out v1alpha1.MicroWorkloadList
	if err := c.doJSON(req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Get(ctx context.Context, namespace, name string) (*v1alpha1.MicroWorkload, error) {
	req, err := c.newRequest(ctx, http.MethodGet, c.itemURL(namespace, name), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("kubernetes API status %d for %s: %s", resp.StatusCode, req.URL.String(), string(body))
	}
	var wl v1alpha1.MicroWorkload
	if err := json.NewDecoder(resp.Body).Decode(&wl); err != nil {
		return nil, err
	}
	return &wl, nil
}

func (c *Client) CreateWorkload(ctx context.Context, namespace string, wl *v1alpha1.MicroWorkload) (*v1alpha1.MicroWorkload, error) {
	req, err := c.newRequest(ctx, http.MethodPost, c.collectionURL(namespace), wl)
	if err != nil {
		return nil, err
	}
	var out v1alpha1.MicroWorkload
	if err := c.doJSON(req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UpdateWorkload(ctx context.Context, namespace string, wl *v1alpha1.MicroWorkload) (*v1alpha1.MicroWorkload, error) {
	req, err := c.newRequest(ctx, http.MethodPut, c.itemURL(namespace, wl.Name), wl)
	if err != nil {
		return nil, err
	}
	var out v1alpha1.MicroWorkload
	if err := c.doJSON(req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteWorkload(ctx context.Context, namespace, name string) error {
	req, err := c.newRequest(ctx, http.MethodDelete, c.itemURL(namespace, name), nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	body, _ := io.ReadAll(resp.Body)
	return fmt.Errorf("kubernetes API status %d for %s: %s", resp.StatusCode, req.URL.String(), string(body))
}

func (c *Client) PatchStatus(ctx context.Context, namespace, name string, status *v1alpha1.MicroWorkloadStatus) (*v1alpha1.MicroWorkload, error) {
	// A merge patch keeps what it leaves out, so an empty container list must be spelled out.
	payload := map[string]any{"status": struct {
		*v1alpha1.MicroWorkloadStatus
		Containers []v1alpha1.ContainerInstanceStatus `json:"containers"`
	}{status, status.Containers}}
	req, err := c.newRequest(ctx, http.MethodPatch, c.itemURL(namespace, name)+"/status", payload)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/merge-patch+json")
	var out v1alpha1.MicroWorkload
	if err := c.doJSON(req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) PatchFinalizers(ctx context.Context, namespace, name string, finalizers []string) (*v1alpha1.MicroWorkload, error) {
	if finalizers == nil {
		finalizers = []string{}
	}
	payload := map[string]any{
		"metadata": map[string]any{
			"finalizers": finalizers,
		},
	}
	req, err := c.newRequest(ctx, http.MethodPatch, c.itemURL(namespace, name), payload)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/merge-patch+json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("kubernetes API status %d for %s: %s", resp.StatusCode, req.URL.String(), string(body))
	}
	var out v1alpha1.MicroWorkload
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) EmitEvent(ctx context.Context, namespace string, event *v1alpha1.KubeEvent) error {
	rawURL := fmt.Sprintf("%s/api/v1/namespaces/%s/events", c.cfg.BaseURL, namespace)
	req, err := c.newRequest(ctx, http.MethodPost, rawURL, event)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("kubernetes API status %d for %s: %s", resp.StatusCode, rawURL, string(body))
	}
	return nil
}

func (c *Client) WatchWorkloads(ctx context.Context, namespace, resourceVersion string) (<-chan WatchResult, error) {
	u, err := url.Parse(c.collectionURL(namespace))
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("watch", "true")
	if resourceVersion != "" {
		q.Set("resourceVersion", resourceVersion)
	}
	u.RawQuery = q.Encode()

	req, err := c.newRequest(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return nil, fmt.Errorf("kubernetes watch status %d for %s: %s", resp.StatusCode, u.String(), string(body))
	}

	ch := make(chan WatchResult, 64)
	go func() {
		defer close(ch)
		defer resp.Body.Close()

		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			var ev v1alpha1.WatchEvent
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				select {
				case ch <- WatchResult{Err: err}:
				case <-ctx.Done():
				}
				return
			}
			select {
			case ch <- WatchResult{Event: ev}:
			case <-ctx.Done():
				return
			}
		}
		if err := scanner.Err(); err != nil && ctx.Err() == nil {
			select {
			case ch <- WatchResult{Err: err}:
			case <-ctx.Done():
			}
		}
	}()

	return ch, nil
}

func (c *Client) doJSON(req *http.Request, out any) error {
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("kubernetes API status %d for %s: %s", resp.StatusCode, req.URL.String(), string(body))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
