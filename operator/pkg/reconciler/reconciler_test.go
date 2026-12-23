package reconciler_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ajkw7/kestrel-oci/operator/api/v1alpha1"
	"github.com/ajkw7/kestrel-oci/operator/pkg/kube"
	"github.com/ajkw7/kestrel-oci/operator/pkg/mockkube"
	"github.com/ajkw7/kestrel-oci/operator/pkg/reconciler"
	"github.com/ajkw7/kestrel-oci/operator/pkg/runtimeclient"
	"github.com/ajkw7/kestrel-oci/operator/pkg/runtimepb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestReconcilerLifecycleAndPolicies(t *testing.T) {
	ctx := context.Background()
	mk, err := mockkube.Start()
	if err != nil {
		t.Fatalf("start mockkube: %v", err)
	}
	defer mk.Close()

	kc := kube.NewClient(kube.NewConfigFromURL(mk.BaseURL(), ""))
	rt := runtimeclient.NewFakeRuntime()
	rec := reconciler.New(kc, rt, reconciler.Config{ErrorBackoff: 50 * time.Millisecond}, nil)

	cpu := "250m"
	mem := "128Mi"
	wl := v1alpha1.NewMicroWorkload("default", "web", v1alpha1.MicroWorkloadSpec{
		Image:          "example.com/acme/web:v1",
		Replicas:       v1alpha1.Int32Ptr(2),
		Resources:      v1alpha1.ResourceRequirements{CPU: &cpu, Memory: &mem, PidsMax: v1alpha1.Int64Ptr(32)},
		Namespaces:     v1alpha1.DefaultNamespacePolicy(),
		RestartPolicy:  v1alpha1.RestartPolicyAlways,
		HostnamePrefix: "web",
	})
	if _, err := kc.CreateWorkload(ctx, "default", wl); err != nil {
		t.Fatalf("create workload: %v", err)
	}

	// First reconcile attaches finalizer.
	act, err := rec.Reconcile(ctx, "default", "web")
	if err != nil || act.Kind != reconciler.ActionRequeueImmediate {
		t.Fatalf("expected ActionRequeueImmediate, got %+v err=%v", act, err)
	}

	// Image pull failure sets Failed phase & requeues with backoff.
	rt.SetPullError("example.com/acme/web:v1", errors.New("registry down"))
	act, err = rec.Reconcile(ctx, "default", "web")
	if err != nil || act.Kind != reconciler.ActionRequeueAfter {
		t.Fatalf("expected ActionRequeueAfter on pull error, got %+v err=%v", act, err)
	}
	failed, _ := kc.Get(ctx, "default", "web")
	if failed.Status.Phase != v1alpha1.PhaseFailed {
		t.Fatalf("expected Failed phase, got %q", failed.Status.Phase)
	}

	// Clear error -> spawns 2 containers.
	rt.SetPullError("example.com/acme/web:v1", nil)
	if _, err := rec.Reconcile(ctx, "default", "web"); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	running, _ := rt.ListContainers(ctx, false)
	if len(running) != 2 {
		t.Fatalf("expected 2 running containers, got %d", len(running))
	}

	// Scale 2 -> 3 without replacing existing containers.
	cur, _ := kc.Get(ctx, "default", "web")
	cur.Spec.Replicas = v1alpha1.Int32Ptr(3)
	if _, err := kc.UpdateWorkload(ctx, "default", cur); err != nil {
		t.Fatalf("update scale up: %v", err)
	}
	if _, err := rec.Reconcile(ctx, "default", "web"); err != nil {
		t.Fatalf("reconcile scale up: %v", err)
	}
	afterUp, _ := rt.ListContainers(ctx, false)
	if len(afterUp) != 3 {
		t.Fatalf("expected 3 running containers, got %d", len(afterUp))
	}

	// Scale 3 -> 1.
	cur, _ = kc.Get(ctx, "default", "web")
	cur.Spec.Replicas = v1alpha1.Int32Ptr(1)
	_, _ = kc.UpdateWorkload(ctx, "default", cur)
	_, _ = rec.Reconcile(ctx, "default", "web")
	afterDown, _ := rt.ListContainers(ctx, false)
	if len(afterDown) != 1 {
		t.Fatalf("expected 1 running container, got %d", len(afterDown))
	}
	oldID := afterDown[0].Id

	// Rolling update v1 -> v2.
	cur, _ = kc.Get(ctx, "default", "web")
	cur.Spec.Image = "example.com/acme/web:v2"
	_, _ = kc.UpdateWorkload(ctx, "default", cur)
	_, _ = rec.Reconcile(ctx, "default", "web")
	afterRoll, _ := rt.ListContainers(ctx, false)
	if len(afterRoll) != 1 || afterRoll[0].Id == oldID {
		t.Fatalf("expected container replacement on image change")
	}

	// RestartPolicy=OnFailure restarts exit 137, keeps exit 0.
	cur, _ = kc.Get(ctx, "default", "web")
	cur.Spec.RestartPolicy = v1alpha1.RestartPolicyOnFailure
	_, _ = kc.UpdateWorkload(ctx, "default", cur)
	_, _ = rt.SimulateCrash(ctx, afterRoll[0].Id, 137)
	_, _ = rec.Reconcile(ctx, "default", "web")
	healed, _ := rt.ListContainers(ctx, false)
	if len(healed) != 1 || healed[0].Id == afterRoll[0].Id {
		t.Fatalf("expected OnFailure to restart exit code 137")
	}

	_, _ = rt.SimulateCrash(ctx, healed[0].Id, 0)
	_, _ = rec.Reconcile(ctx, "default", "web")
	if runAfter0, _ := rt.ListContainers(ctx, false); len(runAfter0) != 0 {
		t.Fatalf("expected OnFailure to keep exit code 0 stopped")
	}

	// Finalizer delete removes all containers and CR.
	if err := kc.DeleteWorkload(ctx, "default", "web"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := rec.Reconcile(ctx, "default", "web"); err != nil {
		t.Fatalf("reconcile delete: %v", err)
	}
	if gone, _ := kc.Get(ctx, "default", "web"); gone != nil {
		t.Fatalf("expected workload to be removed after finalizer cleanup")
	}
	if rem, _ := rt.ListContainers(ctx, true); len(rem) != 0 {
		t.Fatalf("expected 0 remaining containers, got %d", len(rem))
	}
}

func TestPullFailureKeepsRunningWorkload(t *testing.T) {
	ctx := context.Background()
	mk, err := mockkube.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer mk.Close()
	kc := kube.NewClient(kube.NewConfigFromURL(mk.BaseURL(), ""))
	rt := runtimeclient.NewFakeRuntime()
	rec := reconciler.New(kc, rt, reconciler.Config{ErrorBackoff: 50 * time.Millisecond}, nil)
	wl := v1alpha1.NewMicroWorkload("default", "web", v1alpha1.MicroWorkloadSpec{
		Image:         "example.com/acme/web:v1",
		Replicas:      v1alpha1.Int32Ptr(2),
		Namespaces:    v1alpha1.DefaultNamespacePolicy(),
		RestartPolicy: v1alpha1.RestartPolicyAlways,
	})
	if _, err := kc.CreateWorkload(ctx, "default", wl); err != nil {
		t.Fatal(err)
	}
	reconcile := func() (reconciler.Action, *v1alpha1.MicroWorkload) {
		t.Helper()
		act, err := rec.Reconcile(ctx, "default", "web")
		if err != nil {
			t.Fatal(err)
		}
		cur, err := kc.Get(ctx, "default", "web")
		if err != nil {
			t.Fatal(err)
		}
		return act, cur
	}
	reconcile()
	reconcile()

	rt.SetPullError("example.com/acme/web:v1", errors.New("registry down"))
	act, cur := reconcile()
	st := cur.Status
	// Once pulled for this spec, the reconciler does not hit the registry again.
	if act.Kind != reconciler.ActionDone || st.Phase != v1alpha1.PhaseRunning || st.ReadyReplicas != 2 || len(st.Containers) != 2 {
		t.Fatalf("a registry outage must not fail or re-pull a running workload: %+v %+v", act, st)
	}
	if st.Conditions[0].Type != "ImagePulled" || st.Conditions[0].Status != "True" {
		t.Fatalf("expected cached ImagePulled=True, got %+v", st.Conditions)
	}

	// An update whose image cannot be pulled leaves the old containers serving.
	cur.Spec.Image = "example.com/acme/web:v2"
	if _, err := kc.UpdateWorkload(ctx, "default", cur); err != nil {
		t.Fatal(err)
	}
	rt.SetPullError("example.com/acme/web:v2", errors.New("no such tag"))
	act, cur = reconcile()
	if act.Kind != reconciler.ActionRequeueAfter {
		t.Fatalf("expected ActionRequeueAfter on v2 pull failure, got %+v", act)
	}
	if running, _ := rt.ListContainers(ctx, false); len(running) != 2 || cur.Status.Phase != v1alpha1.PhaseDegraded {
		t.Fatalf("got %d running, status %+v", len(running), cur.Status)
	}
	if cur.Status.Conditions[0].Type != "ImagePulled" || cur.Status.Conditions[0].Status != "False" {
		t.Fatalf("the pull failure must be visible: %+v", cur.Status.Conditions)
	}
}

func TestFinalizerStaysUntilContainersAreDeleted(t *testing.T) {
	ctx := context.Background()
	mk, err := mockkube.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer mk.Close()
	kc := kube.NewClient(kube.NewConfigFromURL(mk.BaseURL(), ""))
	rt := runtimeclient.NewFakeRuntime()
	rec := reconciler.New(kc, rt, reconciler.Config{ErrorBackoff: 50 * time.Millisecond}, nil)
	wl := v1alpha1.NewMicroWorkload("default", "web", v1alpha1.MicroWorkloadSpec{
		Image:      "example.com/acme/web:v1",
		Namespaces: v1alpha1.DefaultNamespacePolicy(),
	})
	if _, err := kc.CreateWorkload(ctx, "default", wl); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := rec.Reconcile(ctx, "default", "web"); err != nil {
			t.Fatal(err)
		}
	}
	if err := kc.DeleteWorkload(ctx, "default", "web"); err != nil {
		t.Fatal(err)
	}

	rt.SetDeleteError(errors.New("device busy"))
	act, err := rec.Reconcile(ctx, "default", "web")
	if err != nil || act.Kind != reconciler.ActionRequeueAfter {
		t.Fatalf("expected a retry, got %+v err=%v", act, err)
	}
	if cur, _ := kc.Get(ctx, "default", "web"); cur == nil || len(cur.Finalizers) == 0 {
		t.Fatal("the finalizer was removed although a container is left")
	}

	// A container that is already gone does not hold up the deletion.
	rt.SetDeleteError(status.Error(codes.NotFound, "no such container"))
	if _, err := rec.Reconcile(ctx, "default", "web"); err != nil {
		t.Fatal(err)
	}
	if cur, _ := kc.Get(ctx, "default", "web"); cur != nil {
		t.Fatalf("workload still exists: %+v", cur)
	}
}

type spyRuntime struct {
	*runtimeclient.FakeRuntime
	mu             sync.Mutex
	pullCalls      int
	runCalls       int
	minRunning     int
	trackMinRun    bool
	runErrOnCall   int
	runErr         error
	hostnames      map[string]string
	deleteCalls    []string
	deleteErrOnce  error
	eventSequence  []string
}

func newSpyRuntime() *spyRuntime {
	return &spyRuntime{
		FakeRuntime: runtimeclient.NewFakeRuntime(),
		hostnames:   make(map[string]string),
	}
}

func (s *spyRuntime) PullImage(ctx context.Context, req *runtimepb.PullImageRequest) (*runtimepb.StoredImageInfo, error) {
	s.mu.Lock()
	s.pullCalls++
	s.mu.Unlock()
	return s.FakeRuntime.PullImage(ctx, req)
}

func (s *spyRuntime) RunContainer(ctx context.Context, req *runtimepb.RunContainerRequest) (*runtimepb.ContainerState, error) {
	s.mu.Lock()
	s.runCalls++
	callNum := s.runCalls
	errToReturn := s.runErr
	errOn := s.runErrOnCall
	s.eventSequence = append(s.eventSequence, "run:"+req.Image)
	if req.Hostname != nil {
		s.hostnames[req.Id] = *req.Hostname
	}
	s.mu.Unlock()
	if errToReturn != nil && (errOn == 0 || callNum == errOn) {
		return nil, errToReturn
	}
	st, err := s.FakeRuntime.RunContainer(ctx, req)
	if err == nil {
		s.recordRunningCount(ctx)
	}
	return st, err
}

func (s *spyRuntime) DeleteContainer(ctx context.Context, id string, force bool) error {
	s.mu.Lock()
	s.deleteCalls = append(s.deleteCalls, id)
	s.eventSequence = append(s.eventSequence, "delete:"+id)
	errOnce := s.deleteErrOnce
	s.deleteErrOnce = nil
	s.mu.Unlock()
	if errOnce != nil {
		return errOnce
	}
	err := s.FakeRuntime.DeleteContainer(ctx, id, force)
	if err == nil {
		s.recordRunningCount(ctx)
	}
	return err
}

func (s *spyRuntime) recordRunningCount(ctx context.Context) {
	running, err := s.FakeRuntime.ListContainers(ctx, false)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.trackMinRun && len(running) < s.minRunning {
		s.minRunning = len(running)
	}
}

type spyStore struct {
	reconciler.WorkloadStore
	mu           sync.Mutex
	statusWrites int
}

func (s *spyStore) PatchStatus(ctx context.Context, namespace, name string, st *v1alpha1.MicroWorkloadStatus) (*v1alpha1.MicroWorkload, error) {
	s.mu.Lock()
	s.statusWrites++
	s.mu.Unlock()
	return s.WorkloadStore.PatchStatus(ctx, namespace, name, st)
}

func TestReplacementReplicaReusesLowestMissingIndex(t *testing.T) {
	ctx := context.Background()
	mk, err := mockkube.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer mk.Close()

	kc := kube.NewClient(kube.NewConfigFromURL(mk.BaseURL(), ""))
	rt := newSpyRuntime()
	rec := reconciler.New(kc, rt, reconciler.DefaultConfig(), nil)

	wl := v1alpha1.NewMicroWorkload("default", "web", v1alpha1.MicroWorkloadSpec{
		Image:          "example.com/acme/web:v1",
		Replicas:       v1alpha1.Int32Ptr(2),
		HostnamePrefix: "web",
		RestartPolicy:  v1alpha1.RestartPolicyAlways,
	})
	if _, err := kc.CreateWorkload(ctx, "default", wl); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := rec.Reconcile(ctx, "default", "web"); err != nil {
			t.Fatal(err)
		}
	}

	running, _ := rt.ListContainers(ctx, false)
	if len(running) != 2 {
		t.Fatalf("expected 2 running containers, got %d", len(running))
	}
	var ctr0, ctr1 *runtimepb.ContainerState
	for _, c := range running {
		switch c.Annotations[v1alpha1.AnnotationReplicaIndex] {
		case "0":
			ctr0 = c
		case "1":
			ctr1 = c
		}
	}
	if ctr0 == nil || ctr1 == nil {
		t.Fatalf("expected indices 0 and 1, got %+v", running)
	}

	// Kill replica 0; replica 1 stays alive.
	if _, err := rt.SimulateCrash(ctx, ctr0.Id, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.Reconcile(ctx, "default", "web"); err != nil {
		t.Fatal(err)
	}

	after, _ := rt.ListContainers(ctx, false)
	if len(after) != 2 {
		t.Fatalf("expected 2 running containers after replacement, got %d", len(after))
	}
	seen := make(map[string]*runtimepb.ContainerState)
	for _, c := range after {
		seen[c.Annotations[v1alpha1.AnnotationReplicaIndex]] = c
	}
	if seen["0"] == nil || seen["1"] == nil {
		t.Fatalf("expected indices 0 and 1 after replacing replica 0, got %+v", seen)
	}
	if seen["1"].Id != ctr1.Id {
		t.Fatalf("expected replica 1 (%s) to be untouched, got %s", ctr1.Id, seen["1"].Id)
	}
	if seen["0"].Id == ctr0.Id {
		t.Fatalf("expected replica 0 to be replaced with a new container")
	}
	rt.mu.Lock()
	host0 := rt.hostnames[seen["0"].Id]
	rt.mu.Unlock()
	if host0 != "web-0" {
		t.Fatalf("expected replacement hostname web-0, got %q", host0)
	}
}

func TestRollingUpdateZeroDowntimeAndDeleteError(t *testing.T) {
	ctx := context.Background()
	mk, err := mockkube.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer mk.Close()

	kc := kube.NewClient(kube.NewConfigFromURL(mk.BaseURL(), ""))
	rt := newSpyRuntime()
	rec := reconciler.New(kc, rt, reconciler.DefaultConfig(), nil)

	wl := v1alpha1.NewMicroWorkload("default", "web", v1alpha1.MicroWorkloadSpec{
		Image:         "example.com/acme/web:v1",
		Replicas:      v1alpha1.Int32Ptr(2),
		Namespaces:    v1alpha1.DefaultNamespacePolicy(),
		RestartPolicy: v1alpha1.RestartPolicyAlways,
	})
	if _, err := kc.CreateWorkload(ctx, "default", wl); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := rec.Reconcile(ctx, "default", "web"); err != nil {
			t.Fatal(err)
		}
	}

	// Start tracking minimum running count during rolling update v1 -> v2.
	rt.mu.Lock()
	rt.eventSequence = nil
	rt.trackMinRun = true
	rt.minRunning = 2
	rt.mu.Unlock()

	cur, _ := kc.Get(ctx, "default", "web")
	cur.Spec.Image = "example.com/acme/web:v2"
	if _, err := kc.UpdateWorkload(ctx, "default", cur); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.Reconcile(ctx, "default", "web"); err != nil {
		t.Fatalf("rolling update reconcile failed: %v", err)
	}

	rt.mu.Lock()
	minRun := rt.minRunning
	seq := append([]string(nil), rt.eventSequence...)
	rt.mu.Unlock()
	if minRun < 2 {
		t.Fatalf("rolling update dropped below desired replicas: minRunning=%d seq=%v", minRun, seq)
	}
	if len(seq) == 0 || !strings.HasPrefix(seq[0], "run:example.com/acme/web:v2") {
		t.Fatalf("expected new container to start before deleting old, got seq=%v", seq)
	}

	// Roll out v3 while DeleteContainer returns an error: error must be surfaced.
	rt.mu.Lock()
	rt.trackMinRun = false
	rt.deleteErrOnce = errors.New("busy deleting old container")
	rt.mu.Unlock()
	cur, _ = kc.Get(ctx, "default", "web")
	cur.Spec.Image = "example.com/acme/web:v3"
	if _, err := kc.UpdateWorkload(ctx, "default", cur); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.Reconcile(ctx, "default", "web"); err == nil {
		t.Fatal("expected delete error during rolling update to be returned")
	}
}

func TestImagePulledOncePerSpec(t *testing.T) {
	ctx := context.Background()
	mk, err := mockkube.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer mk.Close()

	kc := kube.NewClient(kube.NewConfigFromURL(mk.BaseURL(), ""))
	rt := newSpyRuntime()
	rec := reconciler.New(kc, rt, reconciler.DefaultConfig(), nil)

	wl := v1alpha1.NewMicroWorkload("default", "web", v1alpha1.MicroWorkloadSpec{
		Image:         "example.com/acme/web:v1",
		Replicas:      v1alpha1.Int32Ptr(1),
		RestartPolicy: v1alpha1.RestartPolicyAlways,
	})
	if _, err := kc.CreateWorkload(ctx, "default", wl); err != nil {
		t.Fatal(err)
	}
	// Attach finalizer + create container + 3 extra reconciles.
	for i := 0; i < 5; i++ {
		if _, err := rec.Reconcile(ctx, "default", "web"); err != nil {
			t.Fatal(err)
		}
	}
	rt.mu.Lock()
	pulls := rt.pullCalls
	rt.mu.Unlock()
	if pulls != 1 {
		t.Fatalf("expected exactly 1 PullImage call for v1, got %d", pulls)
	}

	// New reconciler instance (cold cache) should reuse the running container's digest.
	recCold := reconciler.New(kc, rt, reconciler.DefaultConfig(), nil)
	if _, err := recCold.Reconcile(ctx, "default", "web"); err != nil {
		t.Fatal(err)
	}
	rt.mu.Lock()
	pulls = rt.pullCalls
	rt.mu.Unlock()
	if pulls != 1 {
		t.Fatalf("expected cold reconciler to reuse existing container digest (1 pull), got %d", pulls)
	}

	// Updating image to v2 triggers one more pull.
	cur, _ := kc.Get(ctx, "default", "web")
	cur.Spec.Image = "example.com/acme/web:v2"
	if _, err := kc.UpdateWorkload(ctx, "default", cur); err != nil {
		t.Fatal(err)
	}
	if _, err := recCold.Reconcile(ctx, "default", "web"); err != nil {
		t.Fatal(err)
	}
	rt.mu.Lock()
	pulls = rt.pullCalls
	rt.mu.Unlock()
	if pulls != 2 {
		t.Fatalf("expected 2 PullImage calls after updating to v2, got %d", pulls)
	}
}

func TestStatusUnchangedSkipsPatchAndPreservesTimestamps(t *testing.T) {
	ctx := context.Background()
	mk, err := mockkube.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer mk.Close()

	kc := kube.NewClient(kube.NewConfigFromURL(mk.BaseURL(), ""))
	store := &spyStore{WorkloadStore: kc}
	rt := newSpyRuntime()
	rec := reconciler.New(store, rt, reconciler.DefaultConfig(), nil)

	wl := v1alpha1.NewMicroWorkload("default", "web", v1alpha1.MicroWorkloadSpec{
		Image:         "example.com/acme/web:v1",
		Replicas:      v1alpha1.Int32Ptr(1),
		RestartPolicy: v1alpha1.RestartPolicyAlways,
	})
	if _, err := kc.CreateWorkload(ctx, "default", wl); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := rec.Reconcile(ctx, "default", "web"); err != nil {
			t.Fatal(err)
		}
	}

	before, _ := kc.Get(ctx, "default", "web")
	if before.Status.LastReconcileTime == nil {
		t.Fatal("expected LastReconcileTime to be set")
	}
	store.mu.Lock()
	store.statusWrites = 0
	store.mu.Unlock()

	for i := 0; i < 3; i++ {
		if _, err := rec.Reconcile(ctx, "default", "web"); err != nil {
			t.Fatal(err)
		}
	}
	store.mu.Lock()
	writes := store.statusWrites
	store.mu.Unlock()
	if writes != 0 {
		t.Fatalf("expected 0 status patches when nothing changed, got %d", writes)
	}
	after, _ := kc.Get(ctx, "default", "web")
	if *after.Status.LastReconcileTime != *before.Status.LastReconcileTime {
		t.Fatalf("LastReconcileTime changed on no-op reconcile: %q -> %q", *before.Status.LastReconcileTime, *after.Status.LastReconcileTime)
	}
}

func TestContainerStartFailureUpdatesStatus(t *testing.T) {
	ctx := context.Background()
	mk, err := mockkube.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer mk.Close()

	kc := kube.NewClient(kube.NewConfigFromURL(mk.BaseURL(), ""))
	rt := newSpyRuntime()
	rt.runErr = errors.New("cgroup create failed")
	rec := reconciler.New(kc, rt, reconciler.DefaultConfig(), nil)

	wl := v1alpha1.NewMicroWorkload("default", "web", v1alpha1.MicroWorkloadSpec{
		Image:         "example.com/acme/web:v1",
		Replicas:      v1alpha1.Int32Ptr(2),
		RestartPolicy: v1alpha1.RestartPolicyAlways,
	})
	if _, err := kc.CreateWorkload(ctx, "default", wl); err != nil {
		t.Fatal(err)
	}
	// Attach finalizer.
	if _, err := rec.Reconcile(ctx, "default", "web"); err != nil {
		t.Fatal(err)
	}
	// First replica fails to start -> PhaseFailed and error returned.
	if _, err := rec.Reconcile(ctx, "default", "web"); err == nil {
		t.Fatal("expected start failure error")
	}
	cur, _ := kc.Get(ctx, "default", "web")
	if cur.Status.Phase != v1alpha1.PhaseFailed {
		t.Fatalf("expected PhaseFailed after start error, got %q", cur.Status.Phase)
	}
	foundReadyFalse := false
	for _, c := range cur.Status.Conditions {
		if c.Type == "Ready" && c.Status == "False" && strings.Contains(c.Message, "cgroup create failed") {
			foundReadyFalse = true
		}
	}
	if !foundReadyFalse {
		t.Fatalf("expected Ready=False condition mentioning start error, got %+v", cur.Status.Conditions)
	}

	// Allow replica 0 to start, fail replica 1 -> PhaseDegraded with 1 ready.
	rt.mu.Lock()
	rt.runCalls = 0
	rt.runErrOnCall = 2
	rt.mu.Unlock()
	if _, err := rec.Reconcile(ctx, "default", "web"); err == nil {
		t.Fatal("expected partial start failure error")
	}
	cur, _ = kc.Get(ctx, "default", "web")
	if cur.Status.Phase != v1alpha1.PhaseDegraded || cur.Status.ReadyReplicas != 1 {
		t.Fatalf("expected PhaseDegraded with 1 ready, got %+v", cur.Status)
	}
}

func TestCompletedContainersPhaseAndScaleDown(t *testing.T) {
	ctx := context.Background()
	mk, err := mockkube.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer mk.Close()

	kc := kube.NewClient(kube.NewConfigFromURL(mk.BaseURL(), ""))
	rt := newSpyRuntime()
	rec := reconciler.New(kc, rt, reconciler.DefaultConfig(), nil)

	for _, policy := range []v1alpha1.RestartPolicy{v1alpha1.RestartPolicyNever, v1alpha1.RestartPolicyOnFailure} {
		name := "job-" + strings.ToLower(string(policy))
		wl := v1alpha1.NewMicroWorkload("default", name, v1alpha1.MicroWorkloadSpec{
			Image:         "example.com/acme/job:v1",
			Replicas:      v1alpha1.Int32Ptr(2),
			RestartPolicy: policy,
		})
		if _, err := kc.CreateWorkload(ctx, "default", wl); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if _, err := rec.Reconcile(ctx, "default", name); err != nil {
				t.Fatal(err)
			}
		}
		all, _ := rt.ListContainers(ctx, true)
		var mine []*runtimepb.ContainerState
		for _, c := range all {
			if c.Annotations[v1alpha1.AnnotationWorkload] == "default/"+name {
				mine = append(mine, c)
				if _, err := rt.SimulateCrash(ctx, c.Id, 0); err != nil {
					t.Fatal(err)
				}
			}
		}
		if len(mine) != 2 {
			t.Fatalf("%s: expected 2 containers, got %d", policy, len(mine))
		}
		if _, err := rec.Reconcile(ctx, "default", name); err != nil {
			t.Fatal(err)
		}
		cur, _ := kc.Get(ctx, "default", name)
		if cur.Status.Phase != v1alpha1.PhaseSucceeded || cur.Status.ReadyReplicas != 0 {
			t.Fatalf("%s: expected PhaseSucceeded with 0 ready, got %+v", policy, cur.Status)
		}

		// Scale down 2 -> 1 must remove the extra finished container.
		cur.Spec.Replicas = v1alpha1.Int32Ptr(1)
		if _, err := kc.UpdateWorkload(ctx, "default", cur); err != nil {
			t.Fatal(err)
		}
		if _, err := rec.Reconcile(ctx, "default", name); err != nil {
			t.Fatal(err)
		}
		all, _ = rt.ListContainers(ctx, true)
		rem := 0
		for _, c := range all {
			if c.Annotations[v1alpha1.AnnotationWorkload] == "default/"+name {
				rem++
			}
		}
		if rem != 1 {
			t.Fatalf("%s: expected 1 container after scaling down completed job, got %d", policy, rem)
		}
	}

	// Never policy with non-zero exit reports PhaseFailed and does not restart.
	wl := v1alpha1.NewMicroWorkload("default", "job-fail", v1alpha1.MicroWorkloadSpec{
		Image:         "example.com/acme/job:v1",
		Replicas:      v1alpha1.Int32Ptr(1),
		RestartPolicy: v1alpha1.RestartPolicyNever,
	})
	if _, err := kc.CreateWorkload(ctx, "default", wl); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := rec.Reconcile(ctx, "default", "job-fail"); err != nil {
			t.Fatal(err)
		}
	}
	all, _ := rt.ListContainers(ctx, true)
	for _, c := range all {
		if c.Annotations[v1alpha1.AnnotationWorkload] == "default/job-fail" {
			if _, err := rt.SimulateCrash(ctx, c.Id, 2); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := rec.Reconcile(ctx, "default", "job-fail"); err != nil {
		t.Fatal(err)
	}
	cur, _ := kc.Get(ctx, "default", "job-fail")
	if cur.Status.Phase != v1alpha1.PhaseFailed || cur.Status.ReadyReplicas != 0 {
		t.Fatalf("expected Never policy with exit 2 to be PhaseFailed, got %+v", cur.Status)
	}
	if running, _ := rt.ListContainers(ctx, false); len(running) != 0 {
		t.Fatalf("expected Never policy not to restart failed container, got %d running", len(running))
	}
}
