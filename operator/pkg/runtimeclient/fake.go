package runtimeclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/ajkw7/kestrel-oci/operator/pkg/runtimepb"
	"google.golang.org/protobuf/proto"
)

// FakeRuntime is a thread-safe in-memory RuntimeService client for fast Go unit tests.
type FakeRuntime struct {
	mu         sync.Mutex
	nextPID    uint32
	images     map[string]*runtimepb.StoredImageInfo
	pullErrors map[string]error
	deleteErr  error
	containers map[string]*runtimepb.ContainerState
}

func NewFakeRuntime() *FakeRuntime {
	return &FakeRuntime{
		nextPID:    10000,
		images:     make(map[string]*runtimepb.StoredImageInfo),
		pullErrors: make(map[string]error),
		containers: make(map[string]*runtimepb.ContainerState),
	}
}

func (f *FakeRuntime) SetPullError(image string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		delete(f.pullErrors, image)
	} else {
		f.pullErrors[image] = err
	}
}

// SetDeleteError makes DeleteContainer fail with err until it is called with nil.
func (f *FakeRuntime) SetDeleteError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleteErr = err
}

func (f *FakeRuntime) Health(_ context.Context) (*runtimepb.HealthResponse, error) {
	return &runtimepb.HealthResponse{
		Status:      "SERVING",
		RuntimeMode: "fake",
		Version:     "test",
	}, nil
}

func (f *FakeRuntime) PullImage(_ context.Context, req *runtimepb.PullImageRequest) (*runtimepb.StoredImageInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err, bad := f.pullErrors[req.Image]; bad {
		return nil, err
	}
	if img, ok := f.images[req.Image]; ok {
		return proto.Clone(img).(*runtimepb.StoredImageInfo), nil
	}
	sum := sha256.Sum256([]byte(req.Image))
	digest := "sha256:" + hex.EncodeToString(sum[:])
	img := &runtimepb.StoredImageInfo{
		Reference:      req.Image,
		ManifestDigest: digest,
		ConfigDigest:   digest,
		PulledAt:       time.Now().UTC().Format(time.RFC3339),
	}
	f.images[req.Image] = img
	return proto.Clone(img).(*runtimepb.StoredImageInfo), nil
}

func (f *FakeRuntime) RunContainer(ctx context.Context, req *runtimepb.RunContainerRequest) (*runtimepb.ContainerState, error) {
	img, err := f.PullImage(ctx, &runtimepb.PullImageRequest{Image: req.Image, InsecureHttp: req.InsecureHttp})
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.containers[req.Id]; exists {
		return nil, fmt.Errorf("container %q already exists", req.Id)
	}
	pid := f.nextPID
	f.nextPID++
	ann := make(map[string]string, len(req.Annotations))
	for k, v := range req.Annotations {
		ann[k] = v
	}
	st := &runtimepb.ContainerState{
		OciVersion:  "1.0.2",
		Id:          req.Id,
		Status:      "running",
		Pid:         &pid,
		Bundle:      "/fake/" + req.Id,
		Annotations: ann,
		Image:       req.Image,
		ImageDigest: img.ManifestDigest,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	f.containers[req.Id] = st
	return proto.Clone(st).(*runtimepb.ContainerState), nil
}

func (f *FakeRuntime) StopContainer(_ context.Context, id string, _ uint64) (*runtimepb.ContainerState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.containers[id]
	if !ok {
		return nil, fmt.Errorf("container %q not found", id)
	}
	zero := int32(0)
	st.Status = "stopped"
	st.Pid = nil
	st.ExitCode = &zero
	return proto.Clone(st).(*runtimepb.ContainerState), nil
}

func (f *FakeRuntime) DeleteContainer(_ context.Context, id string, force bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deleteErr != nil {
		return f.deleteErr
	}
	st, ok := f.containers[id]
	if !ok {
		return fmt.Errorf("container %q not found", id)
	}
	if st.Status == "running" && !force {
		return fmt.Errorf("container %q is still running", id)
	}
	delete(f.containers, id)
	return nil
}

func (f *FakeRuntime) ListContainers(_ context.Context, includeStopped bool) ([]*runtimepb.ContainerState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*runtimepb.ContainerState, 0, len(f.containers))
	for _, st := range f.containers {
		if !includeStopped && st.Status != "running" {
			continue
		}
		out = append(out, proto.Clone(st).(*runtimepb.ContainerState))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return out, nil
}

func (f *FakeRuntime) InspectContainer(_ context.Context, id string) (*runtimepb.ContainerState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.containers[id]
	if !ok {
		return nil, fmt.Errorf("container %q not found", id)
	}
	return proto.Clone(st).(*runtimepb.ContainerState), nil
}

func (f *FakeRuntime) ContainerLogs(_ context.Context, id string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.containers[id]; !ok {
		return "", fmt.Errorf("container %q not found", id)
	}
	return fmt.Sprintf("[fake] logs for %s\n", id), nil
}

func (f *FakeRuntime) ContainerStats(_ context.Context, id string) (*runtimepb.ContainerStatsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.containers[id]; !ok {
		return nil, fmt.Errorf("container %q not found", id)
	}
	return &runtimepb.ContainerStatsResponse{PidsCurrent: 1}, nil
}

func (f *FakeRuntime) SimulateCrash(_ context.Context, id string, exitCode int32) (*runtimepb.ContainerState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.containers[id]
	if !ok {
		return nil, fmt.Errorf("container %q not found", id)
	}
	code := exitCode
	st.Status = "stopped"
	st.Pid = nil
	st.ExitCode = &code
	return proto.Clone(st).(*runtimepb.ContainerState), nil
}

func (f *FakeRuntime) Close() error { return nil }
