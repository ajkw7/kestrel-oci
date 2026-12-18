package controller_test

import (
	"context"
	"testing"
	"time"

	"github.com/ajkw7/kestrel-oci/operator/api/v1alpha1"
	"github.com/ajkw7/kestrel-oci/operator/pkg/controller"
	"github.com/ajkw7/kestrel-oci/operator/pkg/kube"
	"github.com/ajkw7/kestrel-oci/operator/pkg/mockkube"
	"github.com/ajkw7/kestrel-oci/operator/pkg/reconciler"
	"github.com/ajkw7/kestrel-oci/operator/pkg/runtimeclient"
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
