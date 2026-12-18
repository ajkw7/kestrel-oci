// Package v1alpha1 contains API Schema definitions for the kestrel.io v1alpha1 API group.
package v1alpha1

import (
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/scheme"
)

const (
	Group      = "kestrel.io"
	Version    = "v1alpha1"
	APIVersion = "kestrel.io/v1alpha1"
	Kind       = "MicroWorkload"
	ListKind   = "MicroWorkloadList"
	Plural     = "microworkloads"

	FinalizerCleanup = "kestrel.io/container-cleanup"

	AnnotationWorkload     = "kestrel.io/workload"
	AnnotationSpecHash     = "kestrel.io/spec-hash"
	AnnotationReplicaIndex = "kestrel.io/replica-index"
)

var (
	// GroupVersion is group version used to register these objects.
	GroupVersion = schema.GroupVersion{Group: Group, Version: Version}

	// SchemeBuilder is used to add go types to the GroupVersionKind scheme.
	SchemeBuilder = &scheme.Builder{GroupVersion: GroupVersion}

	// AddToScheme adds the types in this group-version to the given scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)

func init() {
	SchemeBuilder.Register(&MicroWorkload{}, &MicroWorkloadList{})
}
