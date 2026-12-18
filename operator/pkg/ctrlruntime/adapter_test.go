package ctrlruntime_test

import (
	"context"
	"strings"
	"testing"

	"github.com/ajkw7/kestrel-oci/operator/api/v1alpha1"
	"github.com/ajkw7/kestrel-oci/operator/pkg/ctrlruntime"
	"github.com/ajkw7/kestrel-oci/operator/pkg/reconciler"
	"github.com/ajkw7/kestrel-oci/operator/pkg/runtimeclient"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestControllerRuntimeAdapterLifecycle(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatalf("add client-go scheme: %v", err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("add v1alpha1 scheme: %v", err)
	}

	wl := v1alpha1.NewMicroWorkload("default", "cr-web", v1alpha1.MicroWorkloadSpec{
		Image:         "example.com/cr/web:v1",
		Replicas:      v1alpha1.Int32Ptr(2),
		Namespaces:    v1alpha1.DefaultNamespacePolicy(),
		RestartPolicy: v1alpha1.RestartPolicyAlways,
	})
	fc := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.MicroWorkload{}).
		WithObjects(wl).
		Build()
	events := record.NewFakeRecorder(32)
	store := ctrlruntime.NewStoreAdapter(fc, events)
	rt := runtimeclient.NewFakeRuntime()
	rec := reconciler.New(store, rt, reconciler.DefaultConfig(), nil)
	adapter := ctrlruntime.NewReconcilerAdapter(rec)
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "default", Name: "cr-web"}}

	// 1. Attach finalizer.
	res, err := adapter.Reconcile(ctx, req)
	if err != nil || res.RequeueAfter == 0 {
		t.Fatalf("expected requeue after finalizer patch, got %+v err=%v", res, err)
	}

	// 2. Spawn 2 replicas.
	if _, err := adapter.Reconcile(ctx, req); err != nil {
		t.Fatalf("reconcile create: %v", err)
	}
	var got v1alpha1.MicroWorkload
	if err := fc.Get(ctx, req.NamespacedName, &got); err != nil {
		t.Fatalf("get workload: %v", err)
	}
	if got.Status.Phase != v1alpha1.PhaseRunning || got.Status.ReadyReplicas != 2 {
		t.Fatalf("expected Running 2/2, got %+v", got.Status)
	}

	// 3. Delete with finalizer cleanup.
	if err := fc.Delete(ctx, &got); err != nil {
		t.Fatalf("delete workload: %v", err)
	}
	if _, err := adapter.Reconcile(ctx, req); err != nil {
		t.Fatalf("reconcile delete: %v", err)
	}
	if gone, _ := store.Get(ctx, "default", "cr-web"); gone != nil {
		t.Fatalf("expected workload deleted after finalizer removal")
	}
	if rem, _ := rt.ListContainers(ctx, true); len(rem) != 0 {
		t.Fatalf("expected 0 remaining containers, got %d", len(rem))
	}

	close(events.Events)
	foundCleanup := false
	for ev := range events.Events {
		if strings.Contains(ev, "CleanupComplete") {
			foundCleanup = true
		}
	}
	if !foundCleanup {
		t.Fatalf("expected CleanupComplete event to be recorded")
	}
}
