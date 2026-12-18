package v1alpha1

import (
	"encoding/json"
	"testing"
)

func TestSpecHashDeterminismAndInvariance(t *testing.T) {
	cpu := "250m"
	mem := "128Mi"
	pids := int64(32)

	base := MicroWorkloadSpec{
		Image:          "127.0.0.1:5000/acme/web:v1",
		Replicas:       Int32Ptr(2),
		Env:            []EnvVar{{Name: "ENV", Value: "dev"}},
		HostnamePrefix: "web",
		Resources:      ResourceRequirements{CPU: &cpu, Memory: &mem, PidsMax: &pids},
		Namespaces:     DefaultNamespacePolicy(),
		RestartPolicy:  RestartPolicyAlways,
	}

	h1 := base.SpecHash()
	if len(h1) != 12 {
		t.Fatalf("expected 12-char hash, got %q", h1)
	}

	// Replicas, restartPolicy, and nil-vs-true default namespaces must not change hash.
	scaled := base
	scaled.Replicas = Int32Ptr(5)
	scaled.RestartPolicy = RestartPolicyOnFailure
	scaled.Namespaces = NamespacePolicy{}
	if got := scaled.SpecHash(); got != h1 {
		t.Fatalf("expected invariant hash %q, got %q", h1, got)
	}

	// Image change must change hash.
	updated := base
	updated.Image = "127.0.0.1:5000/acme/web:v2"
	if got := updated.SpecHash(); got == h1 {
		t.Fatalf("expected hash to change when image changes")
	}
}

func TestMicroWorkloadJSONAndDeepCopy(t *testing.T) {
	wl := NewMicroWorkload("default", "web", MicroWorkloadSpec{
		Image:      "alpine:3.20",
		Replicas:   Int32Ptr(2),
		Command:    []string{"/bin/sh"},
		Env:        []EnvVar{{Name: "A", Value: "1"}},
		Namespaces: DefaultNamespacePolicy(),
	})

	data, err := json.Marshal(wl)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}

	var decoded MicroWorkload
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}

	copied := decoded.DeepCopyObject().(*MicroWorkload)
	copied.Spec.Command[0] = "/bin/bash"
	*copied.Spec.Replicas = 9
	*copied.Spec.Namespaces.PID = false

	if decoded.Spec.Command[0] != "/bin/sh" {
		t.Fatalf("DeepCopy did not isolate Command slice")
	}
	if decoded.Spec.EffectiveReplicas() != 2 {
		t.Fatalf("DeepCopy did not isolate Replicas pointer")
	}
	if !decoded.Spec.Namespaces.PIDEnabled() {
		t.Fatalf("DeepCopy did not isolate Namespaces.PID pointer")
	}
}

func TestCRDManifestShape(t *testing.T) {
	crd := CRDManifest()
	if crd["kind"] != "CustomResourceDefinition" {
		t.Fatalf("unexpected kind: %v", crd["kind"])
	}
	meta := crd["metadata"].(map[string]any)
	if meta["name"] != "microworkloads.kestrel.io" {
		t.Fatalf("unexpected metadata.name: %v", meta["name"])
	}
}
