package v1alpha1

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func BoolPtr(v bool) *bool    { return &v }
func Int32Ptr(v int32) *int32 { return &v }
func Int64Ptr(v int64) *int64 { return &v }

type EnvVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type ResourceRequirements struct {
	CPU     *string `json:"cpu,omitempty"`
	Memory  *string `json:"memory,omitempty"`
	PidsMax *int64  `json:"pidsMax,omitempty"`
}

type NamespacePolicy struct {
	PID      *bool `json:"pid,omitempty"`
	Mount    *bool `json:"mount,omitempty"`
	IPC      *bool `json:"ipc,omitempty"`
	UTS      *bool `json:"uts,omitempty"`
	Network  *bool `json:"network,omitempty"`
	Rootless bool  `json:"rootless,omitempty"`
}

func DefaultNamespacePolicy() NamespacePolicy {
	return NamespacePolicy{
		PID:      BoolPtr(true),
		Mount:    BoolPtr(true),
		IPC:      BoolPtr(true),
		UTS:      BoolPtr(true),
		Network:  BoolPtr(true),
		Rootless: false,
	}
}

func (p NamespacePolicy) PIDEnabled() bool     { return p.PID == nil || *p.PID }
func (p NamespacePolicy) MountEnabled() bool   { return p.Mount == nil || *p.Mount }
func (p NamespacePolicy) IPCEnabled() bool     { return p.IPC == nil || *p.IPC }
func (p NamespacePolicy) UTSEnabled() bool     { return p.UTS == nil || *p.UTS }
func (p NamespacePolicy) NetworkEnabled() bool { return p.Network == nil || *p.Network }

type RestartPolicy string

const (
	RestartPolicyAlways    RestartPolicy = "Always"
	RestartPolicyOnFailure RestartPolicy = "OnFailure"
	RestartPolicyNever     RestartPolicy = "Never"
)

type VolumeMountSpec struct {
	HostPath      string `json:"hostPath"`
	ContainerPath string `json:"containerPath"`
	ReadOnly      bool   `json:"readOnly,omitempty"`
}

type MicroWorkloadSpec struct {
	Image          string               `json:"image"`
	Replicas       *int32               `json:"replicas,omitempty"`
	Command        []string             `json:"command,omitempty"`
	Args           []string             `json:"args,omitempty"`
	Env            []EnvVar             `json:"env,omitempty"`
	HostnamePrefix string               `json:"hostnamePrefix,omitempty"`
	Resources      ResourceRequirements `json:"resources,omitempty"`
	Namespaces     NamespacePolicy      `json:"namespaces,omitempty"`
	RestartPolicy  RestartPolicy        `json:"restartPolicy,omitempty"`
	Volumes        []VolumeMountSpec    `json:"volumes,omitempty"`
}

func (s MicroWorkloadSpec) EffectiveReplicas() int32 {
	if s.Replicas == nil {
		return 1
	}
	if *s.Replicas < 0 {
		return 0
	}
	return *s.Replicas
}

func (s MicroWorkloadSpec) EffectiveRestartPolicy() RestartPolicy {
	if s.RestartPolicy == "" {
		return RestartPolicyAlways
	}
	return s.RestartPolicy
}

// SpecHash computes a deterministic 12-hex-char SHA-256 hash of runtime-relevant
// spec fields (excluding replicas and restartPolicy). Changes trigger rolling updates.
func (s MicroWorkloadSpec) SpecHash() string {
	type concreteNamespaces struct {
		PID      bool `json:"pid"`
		Mount    bool `json:"mount"`
		IPC      bool `json:"ipc"`
		UTS      bool `json:"uts"`
		Network  bool `json:"network"`
		Rootless bool `json:"rootless"`
	}
	type hashInput struct {
		Image          string               `json:"image"`
		Command        []string             `json:"command"`
		Args           []string             `json:"args"`
		Env            []EnvVar             `json:"env"`
		HostnamePrefix string               `json:"hostnamePrefix"`
		Resources      ResourceRequirements `json:"resources"`
		Namespaces     concreteNamespaces   `json:"namespaces"`
		Volumes        []VolumeMountSpec    `json:"volumes"`
	}

	input := hashInput{
		Image:          s.Image,
		Command:        s.Command,
		Args:           s.Args,
		Env:            s.Env,
		HostnamePrefix: s.HostnamePrefix,
		Resources:      s.Resources,
		Namespaces: concreteNamespaces{
			PID:      s.Namespaces.PIDEnabled(),
			Mount:    s.Namespaces.MountEnabled(),
			IPC:      s.Namespaces.IPCEnabled(),
			UTS:      s.Namespaces.UTSEnabled(),
			Network:  s.Namespaces.NetworkEnabled(),
			Rootless: s.Namespaces.Rootless,
		},
		Volumes: s.Volumes,
	}

	b, _ := json.Marshal(input)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:12]
}

type WorkloadPhase string

const (
	PhasePending     WorkloadPhase = "Pending"
	PhaseRunning     WorkloadPhase = "Running"
	PhaseDegraded    WorkloadPhase = "Degraded"
	PhaseSucceeded   WorkloadPhase = "Succeeded" // every replica has finished and is not restarted
	PhaseFailed      WorkloadPhase = "Failed"
	PhaseTerminating WorkloadPhase = "Terminating"
)

type ContainerInstanceStatus struct {
	ContainerID string `json:"containerId"`
	Status      string `json:"status"`
	PID         *int32 `json:"pid,omitempty"`
	ImageDigest string `json:"imageDigest"`
	SpecHash    string `json:"specHash"`
}

type Condition struct {
	Type               string `json:"type"`
	Status             string `json:"status"`
	Reason             string `json:"reason"`
	Message            string `json:"message"`
	LastTransitionTime string `json:"lastTransitionTime"`
}

type MicroWorkloadStatus struct {
	Phase              WorkloadPhase             `json:"phase"`
	ObservedGeneration int64                     `json:"observedGeneration"`
	ReadyReplicas      int32                     `json:"readyReplicas"`
	DesiredReplicas    int32                     `json:"desiredReplicas"`
	ImageDigest        *string                   `json:"imageDigest,omitempty"`
	Containers         []ContainerInstanceStatus `json:"containers,omitempty"`
	Conditions         []Condition               `json:"conditions,omitempty"`
	LastReconcileTime  *string                   `json:"lastReconcileTime,omitempty"`
}

type MicroWorkload struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              MicroWorkloadSpec   `json:"spec"`
	Status            MicroWorkloadStatus `json:"status,omitempty"`
}

func NewMicroWorkload(namespace, name string, spec MicroWorkloadSpec) *MicroWorkload {
	if namespace == "" {
		namespace = "default"
	}
	return &MicroWorkload{
		TypeMeta: metav1.TypeMeta{
			APIVersion: APIVersion,
			Kind:       Kind,
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:       name,
			Namespace:  namespace,
			Generation: 1,
		},
		Spec: spec,
	}
}

type MicroWorkloadList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []MicroWorkload `json:"items"`
}

type WatchEvent struct {
	Type   string        `json:"type"`
	Object MicroWorkload `json:"object"`
}

type KubeEvent struct {
	Type                    string `json:"type"`
	Reason                  string `json:"reason"`
	Message                 string `json:"message"`
	InvolvedObjectName      string `json:"involvedObjectName"`
	InvolvedObjectNamespace string `json:"involvedObjectNamespace"`
	Timestamp               string `json:"timestamp"`
}

// CRDManifest returns the complete apiextensions.k8s.io/v1 CustomResourceDefinition object.
func CRDManifest() map[string]any {
	return map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1",
		"kind":       "CustomResourceDefinition",
		"metadata": map[string]any{
			"name": Plural + "." + Group,
		},
		"spec": map[string]any{
			"group": Group,
			"scope": "Namespaced",
			"names": map[string]any{
				"plural":     Plural,
				"singular":   "microworkload",
				"kind":       Kind,
				"shortNames": []string{"mw"},
			},
			"versions": []map[string]any{
				{
					"name":    Version,
					"served":  true,
					"storage": true,
					"subresources": map[string]any{
						"status": map[string]any{},
					},
					"additionalPrinterColumns": []map[string]any{
						{"name": "Image", "type": "string", "jsonPath": ".spec.image"},
						{"name": "Desired", "type": "integer", "jsonPath": ".spec.replicas"},
						{"name": "Ready", "type": "integer", "jsonPath": ".status.readyReplicas"},
						{"name": "Phase", "type": "string", "jsonPath": ".status.phase"},
					},
					"schema": map[string]any{
						"openAPIV3Schema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"spec": map[string]any{
									"type":     "object",
									"required": []string{"image"},
									"properties": map[string]any{
										"image":          map[string]any{"type": "string"},
										"replicas":       map[string]any{"type": "integer", "minimum": 0, "default": 1},
										"command":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
										"args":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
										"hostnamePrefix": map[string]any{"type": "string"},
										"restartPolicy":  map[string]any{"type": "string", "enum": []string{"Always", "OnFailure", "Never"}},
										"env": map[string]any{
											"type": "array",
											"items": map[string]any{
												"type":     "object",
												"required": []string{"name", "value"},
												"properties": map[string]any{
													"name":  map[string]any{"type": "string"},
													"value": map[string]any{"type": "string"},
												},
											},
										},
										"volumes": map[string]any{
											"type": "array",
											"items": map[string]any{
												"type":     "object",
												"required": []string{"hostPath", "containerPath"},
												"properties": map[string]any{
													"hostPath":      map[string]any{"type": "string"},
													"containerPath": map[string]any{"type": "string"},
													"readOnly":      map[string]any{"type": "boolean"},
												},
											},
										},
										"resources": map[string]any{
											"type": "object",
											"properties": map[string]any{
												"cpu":     map[string]any{"type": "string"},
												"memory":  map[string]any{"type": "string"},
												"pidsMax": map[string]any{"type": "integer", "minimum": 1},
											},
										},
										"namespaces": map[string]any{
											"type": "object",
											"properties": map[string]any{
												"pid":      map[string]any{"type": "boolean"},
												"mount":    map[string]any{"type": "boolean"},
												"ipc":      map[string]any{"type": "boolean"},
												"uts":      map[string]any{"type": "boolean"},
												"network":  map[string]any{"type": "boolean"},
												"rootless": map[string]any{"type": "boolean"},
											},
										},
									},
								},
								"status": map[string]any{
									"type": "object",
									"properties": map[string]any{
										"phase":              map[string]any{"type": "string"},
										"observedGeneration": map[string]any{"type": "integer"},
										"readyReplicas":      map[string]any{"type": "integer"},
										"desiredReplicas":    map[string]any{"type": "integer"},
										"imageDigest":        map[string]any{"type": "string"},
										"lastReconcileTime":  map[string]any{"type": "string"},
										"containers": map[string]any{
											"type": "array",
											"items": map[string]any{
												"type": "object",
												"properties": map[string]any{
													"containerId": map[string]any{"type": "string"},
													"status":      map[string]any{"type": "string"},
													"pid":         map[string]any{"type": "integer"},
													"imageDigest": map[string]any{"type": "string"},
													"specHash":    map[string]any{"type": "string"},
												},
											},
										},
										"conditions": map[string]any{
											"type": "array",
											"items": map[string]any{
												"type": "object",
												"properties": map[string]any{
													"type":               map[string]any{"type": "string"},
													"status":             map[string]any{"type": "string"},
													"reason":             map[string]any{"type": "string"},
													"message":            map[string]any{"type": "string"},
													"lastTransitionTime": map[string]any{"type": "string"},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}
}
