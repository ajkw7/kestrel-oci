package reconciler

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"time"

	"github.com/ajkw7/kestrel-oci/operator/api/v1alpha1"
	"github.com/ajkw7/kestrel-oci/operator/pkg/runtimeclient"
	"github.com/ajkw7/kestrel-oci/operator/pkg/runtimepb"
)

// WorkloadStore abstracts Kubernetes API operations so the same reconciler
// runs under both controller-runtime and the lightweight native backend.
type WorkloadStore interface {
	Get(ctx context.Context, namespace, name string) (*v1alpha1.MicroWorkload, error)
	PatchFinalizers(ctx context.Context, namespace, name string, finalizers []string) (*v1alpha1.MicroWorkload, error)
	PatchStatus(ctx context.Context, namespace, name string, status *v1alpha1.MicroWorkloadStatus) (*v1alpha1.MicroWorkload, error)
	EmitEvent(ctx context.Context, namespace string, event *v1alpha1.KubeEvent) error
}

type Config struct {
	ResyncInterval time.Duration
	ErrorBackoff   time.Duration
	InsecureHTTP   bool
}

func DefaultConfig() Config {
	return Config{
		ResyncInterval: 10 * time.Second,
		ErrorBackoff:   2 * time.Second,
	}
}

type ActionKind int

const (
	ActionDone ActionKind = iota
	ActionRequeueImmediate
	ActionRequeueAfter
)

type Action struct {
	Kind         ActionKind
	RequeueAfter time.Duration
}

// Reconciler is the core level-triggered reconciliation engine for MicroWorkload CRs.
type Reconciler struct {
	store   WorkloadStore
	runtime runtimeclient.Client
	config  Config
	logger  *slog.Logger
}

func New(store WorkloadStore, rt runtimeclient.Client, cfg Config, logger *slog.Logger) *Reconciler {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.ResyncInterval <= 0 {
		cfg.ResyncInterval = 10 * time.Second
	}
	if cfg.ErrorBackoff <= 0 {
		cfg.ErrorBackoff = 2 * time.Second
	}
	return &Reconciler{
		store:   store,
		runtime: rt,
		config:  cfg,
		logger:  logger,
	}
}

func (r *Reconciler) Reconcile(ctx context.Context, namespace, name string) (Action, error) {
	wl, err := r.store.Get(ctx, namespace, name)
	if err != nil {
		return Action{}, err
	}
	if wl == nil {
		return Action{Kind: ActionDone}, nil
	}

	workloadKey := namespace + "/" + name

	// 1. Deletion / finalizer path.
	if wl.DeletionTimestamp != nil {
		return r.reconcileDelete(ctx, wl, workloadKey)
	}

	// 2. Ensure cleanup finalizer is attached before creating containers.
	if !containsString(wl.Finalizers, v1alpha1.FinalizerCleanup) {
		updated := append(append([]string{}, wl.Finalizers...), v1alpha1.FinalizerCleanup)
		if _, err := r.store.PatchFinalizers(ctx, namespace, name, updated); err != nil {
			return Action{}, err
		}
		return Action{Kind: ActionRequeueImmediate}, nil
	}

	// 3. Pull (or reuse cached) OCI image via kestreld.
	imageInfo, err := r.runtime.PullImage(ctx, &runtimepb.PullImageRequest{
		Image:        wl.Spec.Image,
		InsecureHttp: r.config.InsecureHTTP,
		Os:           "linux",
		Architecture: "amd64",
	})
	if err != nil {
		r.logger.Warn("OCI image pull failed", "workload", workloadKey, "error", err)
		now := time.Now().UTC().Format(time.RFC3339)
		status := &v1alpha1.MicroWorkloadStatus{
			Phase:              v1alpha1.PhaseFailed,
			ObservedGeneration: wl.Generation,
			ReadyReplicas:      0,
			DesiredReplicas:    wl.Spec.EffectiveReplicas(),
			Conditions: []v1alpha1.Condition{
				{
					Type:               "ImagePulled",
					Status:             "False",
					Reason:             "ImagePullFailed",
					Message:            err.Error(),
					LastTransitionTime: now,
				},
			},
			LastReconcileTime: &now,
		}
		_, _ = r.store.PatchStatus(ctx, namespace, name, status)
		r.emitEvent(ctx, namespace, name, "Warning", "ImagePullFailed", err.Error())
		return Action{Kind: ActionRequeueAfter, RequeueAfter: r.config.ErrorBackoff}, nil
	}

	desiredHash := wl.Spec.SpecHash()
	owned, err := r.findOwnedContainers(ctx, workloadKey)
	if err != nil {
		return Action{}, err
	}

	// 4. Separate outdated, stopped, and healthy running containers.
	var healthyRunning []*runtimepb.ContainerState
	var keptStopped []*runtimepb.ContainerState
	policy := wl.Spec.EffectiveRestartPolicy()

	for _, ctr := range owned {
		if ctr.Annotations[v1alpha1.AnnotationSpecHash] != desiredHash {
			r.logger.Info("rolling update: removing outdated container", "workload", workloadKey, "container", ctr.Id)
			_ = r.runtime.DeleteContainer(ctx, ctr.Id, true)
			continue
		}

		if ctr.Status == "running" {
			healthyRunning = append(healthyRunning, ctr)
			continue
		}

		shouldRestart := false
		switch policy {
		case v1alpha1.RestartPolicyAlways:
			shouldRestart = true
		case v1alpha1.RestartPolicyOnFailure:
			shouldRestart = ctr.ExitCode == nil || *ctr.ExitCode != 0
		case v1alpha1.RestartPolicyNever:
			shouldRestart = false
		}

		if shouldRestart {
			r.logger.Info("self-healing: removing crashed container for recreation", "workload", workloadKey, "container", ctr.Id)
			_ = r.runtime.DeleteContainer(ctx, ctr.Id, true)
			r.emitEvent(ctx, namespace, name, "Normal", "ContainerRestarted", fmt.Sprintf("recreating stopped container %s", ctr.Id))
		} else {
			keptStopped = append(keptStopped, ctr)
		}
	}

	// Sort deterministically before scaling down.
	sort.Slice(healthyRunning, func(i, j int) bool { return healthyRunning[i].Id < healthyRunning[j].Id })

	// 5. Scale down excess running containers.
	desiredReplicas := int(wl.Spec.EffectiveReplicas())
	for len(healthyRunning) > desiredReplicas {
		extra := healthyRunning[len(healthyRunning)-1]
		healthyRunning = healthyRunning[:len(healthyRunning)-1]
		r.logger.Info("scaling down: deleting extra container", "workload", workloadKey, "container", extra.Id)
		_ = r.runtime.DeleteContainer(ctx, extra.Id, true)
	}

	// 6. Scale up missing replicas.
	currentTotal := len(healthyRunning) + len(keptStopped)
	if currentTotal < desiredReplicas {
		missing := desiredReplicas - currentTotal
		for idx := 0; idx < missing; idx++ {
			replicaNum := len(healthyRunning)
			containerID := fmt.Sprintf("%s-%s-%d-%s", namespace, name, replicaNum, shortRandomHex(3))
			hostname := fmt.Sprintf("%s-%d", name, replicaNum)
			if wl.Spec.HostnamePrefix != "" {
				hostname = fmt.Sprintf("%s-%d", wl.Spec.HostnamePrefix, replicaNum)
			}

			env := make([]string, 0, len(wl.Spec.Env))
			for _, e := range wl.Spec.Env {
				env = append(env, e.Name+"="+e.Value)
			}

			mounts := make([]*runtimepb.MountSpec, 0, len(wl.Spec.Volumes))
			for _, v := range wl.Spec.Volumes {
				opts := []string{"bind"}
				if v.ReadOnly {
					opts = append(opts, "ro")
				}
				mounts = append(mounts, &runtimepb.MountSpec{
					Source:      v.HostPath,
					Destination: v.ContainerPath,
					FsType:      "none",
					Options:     opts,
				})
			}

			var pidsMax *uint64
			if wl.Spec.Resources.PidsMax != nil && *wl.Spec.Resources.PidsMax > 0 {
				v := uint64(*wl.Spec.Resources.PidsMax)
				pidsMax = &v
			}

			req := &runtimepb.RunContainerRequest{
				Id:         containerID,
				Image:      wl.Spec.Image,
				Command:    wl.Spec.Command,
				HasCommand: wl.Spec.Command != nil,
				Args:       wl.Spec.Args,
				HasArgs:    wl.Spec.Args != nil,
				Env:        env,
				Hostname:   &hostname,
				Resources: &runtimepb.ResourceLimits{
					Cpu:     wl.Spec.Resources.CPU,
					Memory:  wl.Spec.Resources.Memory,
					PidsMax: pidsMax,
				},
				Namespaces: &runtimepb.NamespacePolicy{
					Pid:      wl.Spec.Namespaces.PIDEnabled(),
					Mount:    wl.Spec.Namespaces.MountEnabled(),
					Ipc:      wl.Spec.Namespaces.IPCEnabled(),
					Uts:      wl.Spec.Namespaces.UTSEnabled(),
					Network:  wl.Spec.Namespaces.NetworkEnabled(),
					Rootless: wl.Spec.Namespaces.Rootless,
				},
				Mounts: mounts,
				Annotations: map[string]string{
					v1alpha1.AnnotationWorkload:     workloadKey,
					v1alpha1.AnnotationSpecHash:     desiredHash,
					v1alpha1.AnnotationReplicaIndex: strconv.Itoa(replicaNum),
				},
				InsecureHttp: r.config.InsecureHTTP,
			}

			created, err := r.runtime.RunContainer(ctx, req)
			if err != nil {
				return Action{}, err
			}
			r.logger.Info("started container replica", "workload", workloadKey, "container", created.Id)
			healthyRunning = append(healthyRunning, created)
		}
	}

	// 7. Compute and patch status.
	readyReplicas := int32(len(healthyRunning))
	phase := v1alpha1.PhasePending
	if readyReplicas == wl.Spec.EffectiveReplicas() {
		phase = v1alpha1.PhaseRunning
	} else if readyReplicas > 0 {
		phase = v1alpha1.PhaseDegraded
	}

	all := make([]v1alpha1.ContainerInstanceStatus, 0, len(healthyRunning)+len(keptStopped))
	for _, s := range append(healthyRunning, keptStopped...) {
		var pid *int32
		if s.Pid != nil {
			v := int32(*s.Pid)
			pid = &v
		}
		all = append(all, v1alpha1.ContainerInstanceStatus{
			ContainerID: s.Id,
			Status:      s.Status,
			PID:         pid,
			ImageDigest: s.ImageDigest,
			SpecHash:    s.Annotations[v1alpha1.AnnotationSpecHash],
		})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ContainerID < all[j].ContainerID })

	now := time.Now().UTC().Format(time.RFC3339)
	readyCondStatus := "False"
	if phase == v1alpha1.PhaseRunning {
		readyCondStatus = "True"
	}
	digest := imageInfo.GetManifestDigest()
	status := &v1alpha1.MicroWorkloadStatus{
		Phase:              phase,
		ObservedGeneration: wl.Generation,
		ReadyReplicas:      readyReplicas,
		DesiredReplicas:    wl.Spec.EffectiveReplicas(),
		ImageDigest:        &digest,
		Containers:         all,
		Conditions: []v1alpha1.Condition{
			{
				Type:               "ImagePulled",
				Status:             "True",
				Reason:             "Pulled",
				Message:            fmt.Sprintf("image %s ready", wl.Spec.Image),
				LastTransitionTime: now,
			},
			{
				Type:               "Ready",
				Status:             readyCondStatus,
				Reason:             string(phase),
				Message:            fmt.Sprintf("%d/%d replicas ready", readyReplicas, wl.Spec.EffectiveReplicas()),
				LastTransitionTime: now,
			},
		},
		LastReconcileTime: &now,
	}

	if _, err := r.store.PatchStatus(ctx, namespace, name, status); err != nil {
		return Action{}, err
	}
	return Action{Kind: ActionDone}, nil
}

func (r *Reconciler) reconcileDelete(ctx context.Context, wl *v1alpha1.MicroWorkload, workloadKey string) (Action, error) {
	owned, err := r.findOwnedContainers(ctx, workloadKey)
	if err != nil {
		return Action{}, err
	}
	for _, ctr := range owned {
		r.logger.Info("finalizer cleanup: deleting container", "workload", workloadKey, "container", ctr.Id)
		_ = r.runtime.DeleteContainer(ctx, ctr.Id, true)
	}

	remaining := make([]string, 0, len(wl.Finalizers))
	for _, f := range wl.Finalizers {
		if f != v1alpha1.FinalizerCleanup {
			remaining = append(remaining, f)
		}
	}

	if _, err := r.store.PatchFinalizers(ctx, wl.Namespace, wl.Name, remaining); err != nil {
		return Action{}, err
	}

	r.emitEvent(ctx, wl.Namespace, wl.Name, "Normal", "CleanupComplete", "all owned containers, cgroups, and overlayfs mounts removed")
	return Action{Kind: ActionDone}, nil
}

func (r *Reconciler) findOwnedContainers(ctx context.Context, workloadKey string) ([]*runtimepb.ContainerState, error) {
	all, err := r.runtime.ListContainers(ctx, true)
	if err != nil {
		return nil, err
	}
	var owned []*runtimepb.ContainerState
	for _, s := range all {
		if s.Annotations[v1alpha1.AnnotationWorkload] == workloadKey {
			owned = append(owned, s)
		}
	}
	return owned, nil
}

func (r *Reconciler) emitEvent(ctx context.Context, namespace, name, evType, reason, message string) {
	ev := &v1alpha1.KubeEvent{
		Type:                    evType,
		Reason:                  reason,
		Message:                 message,
		InvolvedObjectName:      name,
		InvolvedObjectNamespace: namespace,
		Timestamp:               time.Now().UTC().Format(time.RFC3339),
	}
	_ = r.store.EmitEvent(ctx, namespace, ev)
}

func containsString(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func shortRandomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
