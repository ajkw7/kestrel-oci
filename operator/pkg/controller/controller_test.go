package controller_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ajkw7/kestrel-oci/operator/api/v1alpha1"
	"github.com/ajkw7/kestrel-oci/operator/pkg/controller"
	"github.com/ajkw7/kestrel-oci/operator/pkg/kube"
	"github.com/ajkw7/kestrel-oci/operator/pkg/mockkube"
	"github.com/ajkw7/kestrel-oci/operator/pkg/reconciler"
	"github.com/ajkw7/kestrel-oci/operator/pkg/runtimeclient"
	"github.com/ajkw7/kestrel-oci/operator/pkg/runtimepb"
)

func TestNativeControllerWatchReconcile(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mk, err := mockkube.Start()
	if err != nil {
		t.Fatalf("start mockkube: %v", err)
	}
	defer mk.Close()

	kc := kube.NewClient(kube.NewConfigFromURL(mk.BaseURL(), ""))
	rt := runtimeclient.NewFakeRuntime()
	rec := reconciler.New(kc, rt, reconciler.DefaultConfig(), nil)
	ctrlLoop := controller.New(kc, rec, "default", 500*time.Millisecond, nil)

	done := make(chan error, 1)
	go func() { done <- ctrlLoop.Run(ctx) }()

	// Give watch stream a moment to attach.
	time.Sleep(50 * time.Millisecond)

	wl := v1alpha1.NewMicroWorkload("default", "watched", v1alpha1.MicroWorkloadSpec{
		Image:    "example.com/app:v1",
		Replicas: v1alpha1.Int32Ptr(2),
	})
	if _, err := kc.CreateWorkload(ctx, "default", wl); err != nil {
		t.Fatalf("create workload: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := kc.Get(ctx, "default", "watched")
		if cur != nil && cur.Status.Phase == v1alpha1.PhaseRunning && cur.Status.ReadyReplicas == 2 {
			cancel()
			<-done
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for watch controller to reconcile workload to Running")
}

type trackingRuntime struct {
	*runtimeclient.FakeRuntime
	mu          sync.Mutex
	inFlight    map[string]int
	maxInFlight int
	failCalls   int64
	failImage   string
}

func newTrackingRuntime(failImage string) *trackingRuntime {
	return &trackingRuntime{
		FakeRuntime: runtimeclient.NewFakeRuntime(),
		inFlight:    make(map[string]int),
		failImage:   failImage,
	}
}

func (r *trackingRuntime) RunContainer(ctx context.Context, req *runtimepb.RunContainerRequest) (*runtimepb.ContainerState, error) {
	key := req.Annotations[v1alpha1.AnnotationWorkload]
	r.mu.Lock()
	r.inFlight[key]++
	if r.inFlight[key] > r.maxInFlight {
		r.maxInFlight = r.inFlight[key]
	}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.inFlight[key]--
		r.mu.Unlock()
	}()

	time.Sleep(15 * time.Millisecond)
	if req.Image == r.failImage {
		atomic.AddInt64(&r.failCalls, 1)
		return nil, errors.New("start failed")
	}
	return r.FakeRuntime.RunContainer(ctx, req)
}

func TestControllerSingleFlightAndPerWorkloadBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mk, err := mockkube.Start()
	if err != nil {
		t.Fatalf("start mockkube: %v", err)
	}
	defer mk.Close()

	kc := kube.NewClient(kube.NewConfigFromURL(mk.BaseURL(), ""))
	rt := newTrackingRuntime("example.com/fail:v1")
	rec := reconciler.New(kc, rt, reconciler.DefaultConfig(), nil)
	ctrlLoop := controller.New(kc, rec, "default", 2*time.Second, nil)

	// Pre-create failing workload so it enters error backoff immediately,
	// then healthy workload so we verify backoff does not block healthy.
	failing := v1alpha1.NewMicroWorkload("default", "failing", v1alpha1.MicroWorkloadSpec{
		Image:    "example.com/fail:v1",
		Replicas: v1alpha1.Int32Ptr(1),
	})
	if _, err := kc.CreateWorkload(ctx, "default", failing); err != nil {
		t.Fatalf("create failing workload: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- ctrlLoop.Run(ctx) }()

	// Wait until failing workload has attempted to start and entered backoff.
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt64(&rt.failCalls) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if atomic.LoadInt64(&rt.failCalls) == 0 {
		t.Fatal("expected failing workload to attempt container start")
	}

	// Create healthy workload while failing is backing off (500ms+).
	start := time.Now()
	healthy := v1alpha1.NewMicroWorkload("default", "healthy", v1alpha1.MicroWorkloadSpec{
		Image:    "example.com/healthy:v1",
		Replicas: v1alpha1.Int32Ptr(1),
	})
	if _, err := kc.CreateWorkload(ctx, "default", healthy); err != nil {
		t.Fatalf("create healthy workload: %v", err)
	}

	healthyReady := false
	healthyDeadline := time.Now().Add(350 * time.Millisecond)
	for time.Now().Before(healthyDeadline) {
		cur, _ := kc.Get(ctx, "default", "healthy")
		if cur != nil && cur.Status.Phase == v1alpha1.PhaseRunning && cur.Status.ReadyReplicas == 1 {
			healthyReady = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	<-done

	if !healthyReady {
		t.Fatalf("healthy workload did not reach Running while failing workload was backing off (elapsed %v)", time.Since(start))
	}
	rt.mu.Lock()
	maxConc := rt.maxInFlight
	rt.mu.Unlock()
	if maxConc > 1 {
		t.Fatalf("expected single-flight execution per workload (maxInFlight<=1), got %d", maxConc)
	}
}
