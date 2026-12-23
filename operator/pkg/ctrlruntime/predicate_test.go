package ctrlruntime

import (
	"testing"
	"time"

	"github.com/ajkw7/kestrel-oci/operator/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/event"
)

func TestIgnoreStatusUpdatesPredicate(t *testing.T) {
	pred := ignoreStatusUpdates()
	now := metav1.NewTime(time.Now().UTC())

	base := func() *v1alpha1.MicroWorkload {
		return &v1alpha1.MicroWorkload{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       "default",
				Name:            "web",
				UID:             types.UID("uid-1"),
				ResourceVersion: "10",
				Generation:      1,
				Finalizers:      []string{v1alpha1.FinalizerCleanup},
			},
			Status: v1alpha1.MicroWorkloadStatus{Phase: v1alpha1.PhaseRunning},
		}
	}

	// Status-only update (resourceVersion changed, everything else same) is filtered out.
	oldWL := base()
	newWL := base()
	newWL.ResourceVersion = "11"
	newWL.Status.Phase = v1alpha1.PhaseDegraded
	if pred.Update(event.UpdateEvent{ObjectOld: oldWL, ObjectNew: newWL}) {
		t.Fatal("expected status-only update to be filtered out")
	}

	// Periodic resync (same resourceVersion) passes through.
	resyncWL := base()
	if !pred.Update(event.UpdateEvent{ObjectOld: oldWL, ObjectNew: resyncWL}) {
		t.Fatal("expected periodic resync (same resourceVersion) to pass through")
	}

	// Spec update (generation incremented) passes through.
	specWL := base()
	specWL.ResourceVersion = "11"
	specWL.Generation = 2
	if !pred.Update(event.UpdateEvent{ObjectOld: oldWL, ObjectNew: specWL}) {
		t.Fatal("expected generation change to pass through")
	}

	// Finalizer change passes through.
	finWL := base()
	finWL.ResourceVersion = "11"
	finWL.Finalizers = nil
	if !pred.Update(event.UpdateEvent{ObjectOld: oldWL, ObjectNew: finWL}) {
		t.Fatal("expected finalizer change to pass through")
	}

	// Deletion timestamp change passes through.
	delWL := base()
	delWL.ResourceVersion = "11"
	delWL.DeletionTimestamp = &now
	if !pred.Update(event.UpdateEvent{ObjectOld: oldWL, ObjectNew: delWL}) {
		t.Fatal("expected deletion timestamp change to pass through")
	}

	// UID change (recreated object) passes through.
	uidWL := base()
	uidWL.ResourceVersion = "11"
	uidWL.UID = types.UID("uid-2")
	if !pred.Update(event.UpdateEvent{ObjectOld: oldWL, ObjectNew: uidWL}) {
		t.Fatal("expected UID change to pass through")
	}

	// Nil objects are ignored safely.
	if pred.Update(event.UpdateEvent{ObjectOld: nil, ObjectNew: newWL}) {
		t.Fatal("expected nil old object to return false")
	}
	if pred.Update(event.UpdateEvent{ObjectOld: oldWL, ObjectNew: nil}) {
		t.Fatal("expected nil new object to return false")
	}
}
