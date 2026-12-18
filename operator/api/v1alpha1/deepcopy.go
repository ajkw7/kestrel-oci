package v1alpha1

import "k8s.io/apimachinery/pkg/runtime"

func (in *EnvVar) DeepCopyInto(out *EnvVar) {
	*out = *in
}

func (in *EnvVar) DeepCopy() *EnvVar {
	if in == nil {
		return nil
	}
	out := new(EnvVar)
	in.DeepCopyInto(out)
	return out
}

func (in *VolumeMountSpec) DeepCopyInto(out *VolumeMountSpec) {
	*out = *in
}

func (in *VolumeMountSpec) DeepCopy() *VolumeMountSpec {
	if in == nil {
		return nil
	}
	out := new(VolumeMountSpec)
	in.DeepCopyInto(out)
	return out
}

func (in *ResourceRequirements) DeepCopyInto(out *ResourceRequirements) {
	*out = *in
	if in.CPU != nil {
		v := *in.CPU
		out.CPU = &v
	}
	if in.Memory != nil {
		v := *in.Memory
		out.Memory = &v
	}
	if in.PidsMax != nil {
		v := *in.PidsMax
		out.PidsMax = &v
	}
}

func (in *ResourceRequirements) DeepCopy() *ResourceRequirements {
	if in == nil {
		return nil
	}
	out := new(ResourceRequirements)
	in.DeepCopyInto(out)
	return out
}

func (in *NamespacePolicy) DeepCopyInto(out *NamespacePolicy) {
	*out = *in
	if in.PID != nil {
		v := *in.PID
		out.PID = &v
	}
	if in.Mount != nil {
		v := *in.Mount
		out.Mount = &v
	}
	if in.IPC != nil {
		v := *in.IPC
		out.IPC = &v
	}
	if in.UTS != nil {
		v := *in.UTS
		out.UTS = &v
	}
	if in.Network != nil {
		v := *in.Network
		out.Network = &v
	}
}

func (in *NamespacePolicy) DeepCopy() *NamespacePolicy {
	if in == nil {
		return nil
	}
	out := new(NamespacePolicy)
	in.DeepCopyInto(out)
	return out
}

func (in *MicroWorkloadSpec) DeepCopyInto(out *MicroWorkloadSpec) {
	*out = *in
	if in.Replicas != nil {
		v := *in.Replicas
		out.Replicas = &v
	}
	if in.Command != nil {
		out.Command = make([]string, len(in.Command))
		copy(out.Command, in.Command)
	}
	if in.Args != nil {
		out.Args = make([]string, len(in.Args))
		copy(out.Args, in.Args)
	}
	if in.Env != nil {
		out.Env = make([]EnvVar, len(in.Env))
		copy(out.Env, in.Env)
	}
	in.Resources.DeepCopyInto(&out.Resources)
	in.Namespaces.DeepCopyInto(&out.Namespaces)
	if in.Volumes != nil {
		out.Volumes = make([]VolumeMountSpec, len(in.Volumes))
		copy(out.Volumes, in.Volumes)
	}
}

func (in *MicroWorkloadSpec) DeepCopy() *MicroWorkloadSpec {
	if in == nil {
		return nil
	}
	out := new(MicroWorkloadSpec)
	in.DeepCopyInto(out)
	return out
}

func (in *ContainerInstanceStatus) DeepCopyInto(out *ContainerInstanceStatus) {
	*out = *in
	if in.PID != nil {
		v := *in.PID
		out.PID = &v
	}
}

func (in *ContainerInstanceStatus) DeepCopy() *ContainerInstanceStatus {
	if in == nil {
		return nil
	}
	out := new(ContainerInstanceStatus)
	in.DeepCopyInto(out)
	return out
}

func (in *Condition) DeepCopyInto(out *Condition) {
	*out = *in
}

func (in *Condition) DeepCopy() *Condition {
	if in == nil {
		return nil
	}
	out := new(Condition)
	in.DeepCopyInto(out)
	return out
}

func (in *MicroWorkloadStatus) DeepCopyInto(out *MicroWorkloadStatus) {
	*out = *in
	if in.ImageDigest != nil {
		v := *in.ImageDigest
		out.ImageDigest = &v
	}
	if in.Containers != nil {
		out.Containers = make([]ContainerInstanceStatus, len(in.Containers))
		for i := range in.Containers {
			in.Containers[i].DeepCopyInto(&out.Containers[i])
		}
	}
	if in.Conditions != nil {
		out.Conditions = make([]Condition, len(in.Conditions))
		copy(out.Conditions, in.Conditions)
	}
	if in.LastReconcileTime != nil {
		v := *in.LastReconcileTime
		out.LastReconcileTime = &v
	}
}

func (in *MicroWorkloadStatus) DeepCopy() *MicroWorkloadStatus {
	if in == nil {
		return nil
	}
	out := new(MicroWorkloadStatus)
	in.DeepCopyInto(out)
	return out
}

func (in *MicroWorkload) DeepCopyInto(out *MicroWorkload) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	in.Spec.DeepCopyInto(&out.Spec)
	in.Status.DeepCopyInto(&out.Status)
}

func (in *MicroWorkload) DeepCopy() *MicroWorkload {
	if in == nil {
		return nil
	}
	out := new(MicroWorkload)
	in.DeepCopyInto(out)
	return out
}

func (in *MicroWorkload) DeepCopyObject() runtime.Object {
	if c := in.DeepCopy(); c != nil {
		return c
	}
	return nil
}

func (in *MicroWorkloadList) DeepCopyInto(out *MicroWorkloadList) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]MicroWorkload, len(in.Items))
		for i := range in.Items {
			in.Items[i].DeepCopyInto(&out.Items[i])
		}
	}
}

func (in *MicroWorkloadList) DeepCopy() *MicroWorkloadList {
	if in == nil {
		return nil
	}
	out := new(MicroWorkloadList)
	in.DeepCopyInto(out)
	return out
}

func (in *MicroWorkloadList) DeepCopyObject() runtime.Object {
	if c := in.DeepCopy(); c != nil {
		return c
	}
	return nil
}
