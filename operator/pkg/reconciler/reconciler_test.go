package reconciler_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ajkw7/kestrel-oci/operator/api/v1alpha1"
	"github.com/ajkw7/kestrel-oci/operator/pkg/kube"
	"github.com/ajkw7/kestrel-oci/operator/pkg/mockkube"
	"github.com/ajkw7/kestrel-oci/operator/pkg/reconciler"
	"github.com/ajkw7/kestrel-oci/operator/pkg/runtimeclient"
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
