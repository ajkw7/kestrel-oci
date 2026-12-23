package reconciler

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/ajkw7/kestrel-oci/operator/api/v1alpha1"
	"github.com/ajkw7/kestrel-oci/operator/pkg/runtimeclient"
	"github.com/ajkw7/kestrel-oci/operator/pkg/runtimepb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/apimachinery/pkg/api/equality"
)

// maxPullBackoff limits how long a failed image pull is not tried again.
const maxPullBackoff = 5 * time.Minute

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

	mu     sync.Mutex
	images map[string]imageLookup // by workload key
}

// imageLookup remembers what the registry said about a workload's image, so that it is asked
// once per rollout and not on every reconcile.
type imageLookup struct {
	specHash string
	pulled   bool
	digest   string
	err      error
	failures int
	retryAt  time.Time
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
		images:  make(map[string]imageLookup),
	}
}

func (r *Reconciler) Reconcile(ctx context.Context, namespace, name string) (Action, error) {
	wl, err := r.store.Get(ctx, namespace, name)
	if err != nil {
		return Action{}, err
	}
	workloadKey := namespace + "/" + name
	if wl == nil {
		r.forgetImage(workloadKey)
		return Action{Kind: ActionDone}, nil
	}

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

	desiredHash := wl.Spec.SpecHash()
	owned, err := r.findOwnedContainers(ctx, workloadKey)
	if err != nil {
		return Action{}, err
	}

	// 3. Pull the OCI image via kestreld, unless that was already done for this spec.
	image, asked := r.lookUpImage(ctx, wl, workloadKey, owned)
	if image.err != nil {
		failedStatus, statusErr := r.pullFailedStatus(ctx, wl, workloadKey, image.err)
		if statusErr != nil {
			return Action{}, statusErr
		}
		_ = r.updateStatus(ctx, wl, failedStatus)
		if asked {
			r.logger.Warn("OCI image pull failed", "workload", workloadKey, "error", image.err)
			r.emitEvent(ctx, namespace, name, "Warning", "ImagePullFailed", image.err.Error())
		}
		return Action{Kind: ActionRequeueAfter, RequeueAfter: max(time.Until(image.retryAt), time.Millisecond)}, nil
	}
	if asked {
		// The pull may have taken long.
		if owned, err = r.findOwnedContainers(ctx, workloadKey); err != nil {
			return Action{}, err
		}
	}

	// 4. Remove stopped containers that are outdated, to be restarted, or scaled away.
	replicas := planReplicas(&wl.Spec, desiredHash, owned)
	desiredReplicas := int(wl.Spec.EffectiveReplicas())
	var failures []error
	var leftovers []*runtimepb.ContainerState
	for _, ctr := range replicas.stopped {
		r.logger.Info("removing stopped container", "workload", workloadKey, "container", ctr.Id)
		if err := r.deleteContainer(ctx, ctr.Id); err != nil {
			failures = append(failures, err)
			leftovers = append(leftovers, ctr)
		} else if ctr.Annotations[v1alpha1.AnnotationSpecHash] == desiredHash && needsRestart(wl.Spec.EffectiveRestartPolicy(), ctr) {
			r.emitEvent(ctx, namespace, name, "Normal", "ContainerRestarted", fmt.Sprintf("recreating stopped container %s", ctr.Id))
		}
	}

	// 5. Start missing replicas. Outdated ones make room one by one, so that the others keep serving:
	// each is removed after its replacement has started, or before if the two could get in each other's way.
	replaceFirst := usesHostResources(&wl.Spec)
	maxBeforeStart := desiredReplicas
	if replaceFirst {
		maxBeforeStart--
	}
	var rolloutErr error
	for index := 0; len(replicas.slots) < desiredReplicas && rolloutErr == nil; index++ {
		if replicas.slots[index] != nil {
			continue
		}
		for rolloutErr == nil && len(replicas.surplus) > 0 && len(replicas.slots)+len(replicas.surplus) > maxBeforeStart {
			rolloutErr = r.removeSurplus(ctx, workloadKey, replicas, replicas.nextSurplus(index, replaceFirst))
		}
		if rolloutErr != nil {
			break
		}
		created, err := r.runtime.RunContainer(ctx, r.replicaRequest(wl, workloadKey, desiredHash, index))
		if err != nil {
			rolloutErr = fmt.Errorf("start replica %d: %w", index, err)
			r.emitEvent(ctx, namespace, name, "Warning", "ContainerStartFailed", rolloutErr.Error())
			break
		}
		r.logger.Info("started container replica", "workload", workloadKey, "container", created.Id)
		replicas.slots[index] = created
	}

	// 6. Remove running containers that are no longer needed, highest index first.
	if rolloutErr != nil {
		failures = append(failures, rolloutErr)
	} else {
		for i := len(replicas.surplus) - 1; i >= 0; i-- {
			if err := r.removeSurplus(ctx, workloadKey, replicas, i); err != nil {
				failures = append(failures, err)
			}
		}
	}

	// 7. Compute and patch status.
	newStatus := workloadStatus(wl, image.digest, replicas, leftovers, rolloutErr)
	if err := r.updateStatus(ctx, wl, newStatus); err != nil {
		failures = append(failures, err)
	}
	if err := errors.Join(failures...); err != nil {
		return Action{}, err
	}
	return Action{Kind: ActionDone}, nil
}

// lookUpImage pulls the workload's image, unless it was already pulled for this spec or a container
// of this spec exists. So all replicas of a rollout use what a tag meant when it began. After a
// failed pull it returns the same error until it is time to try again. asked tells whether kestreld
// was asked to pull.
func (r *Reconciler) lookUpImage(ctx context.Context, wl *v1alpha1.MicroWorkload, workloadKey string, owned []*runtimepb.ContainerState) (image imageLookup, asked bool) {
	specHash := wl.Spec.SpecHash()
	r.mu.Lock()
	image = r.images[workloadKey]
	r.mu.Unlock()
	if image.specHash != specHash {
		image = imageLookup{specHash: specHash}
	}
	if image.pulled {
		return image, false
	}

	for _, ctr := range owned {
		if ctr.Annotations[v1alpha1.AnnotationSpecHash] == specHash && ctr.ImageDigest != "" {
			image = imageLookup{specHash: specHash, pulled: true, digest: ctr.ImageDigest}
			break
		}
	}
	// The first retry is not held back, the later ones are.
	if !image.pulled && image.failures > 1 && time.Now().Before(image.retryAt) {
		return image, false
	}
	if !image.pulled {
		asked = true
		info, err := r.runtime.PullImage(ctx, &runtimepb.PullImageRequest{
			Image:        wl.Spec.Image,
			InsecureHttp: r.config.InsecureHTTP,
			Os:           "linux", // kestreld defaults the architecture to its host's
		})
		if err != nil {
			delay := r.config.ErrorBackoff
			for i := 0; i < image.failures && delay < maxPullBackoff; i++ {
				delay *= 2
			}
			image.err = err
			image.failures++
			image.retryAt = time.Now().Add(min(delay, maxPullBackoff))
		} else {
			image = imageLookup{specHash: specHash, pulled: true, digest: info.GetManifestDigest()}
		}
	}
	r.mu.Lock()
	r.images[workloadKey] = image
	r.mu.Unlock()
	return image, asked
}

func (r *Reconciler) forgetImage(workloadKey string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.images, workloadKey)
}

// replicaPlan sorts a workload's containers by what is to become of them.
type replicaPlan struct {
	slots   map[int]*runtimepb.ContainerState // kept, by replica index: running, or finished for good
	surplus []*runtimepb.ContainerState       // running but not to be kept, lowest index first
	stopped []*runtimepb.ContainerState       // stopped and not to be kept
}

func planReplicas(spec *v1alpha1.MicroWorkloadSpec, desiredHash string, owned []*runtimepb.ContainerState) *replicaPlan {
	policy := spec.EffectiveRestartPolicy()
	desired := int(spec.EffectiveReplicas())
	sorted := append([]*runtimepb.ContainerState{}, owned...)
	// Of several containers with one index, the oldest running one keeps it.
	sort.Slice(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if x, y := replicaIndex(a), replicaIndex(b); x != y {
			return x < y
		}
		if x, y := isRunning(a), isRunning(b); x != y {
			return x
		}
		if a.CreatedAt != b.CreatedAt {
			return a.CreatedAt < b.CreatedAt
		}
		return a.Id < b.Id
	})

	plan := &replicaPlan{slots: make(map[int]*runtimepb.ContainerState)}
	drop := func(ctr *runtimepb.ContainerState) {
		if isRunning(ctr) {
			plan.surplus = append(plan.surplus, ctr)
		} else {
			plan.stopped = append(plan.stopped, ctr)
		}
	}
	var unplaced []*runtimepb.ContainerState
	for _, ctr := range sorted {
		index := replicaIndex(ctr)
		switch {
		case ctr.Annotations[v1alpha1.AnnotationSpecHash] != desiredHash || needsRestart(policy, ctr):
			drop(ctr)
		case index >= 0 && index < desired && plan.slots[index] == nil:
			plan.slots[index] = ctr
		case index < desired && (!isRunning(ctr) || policy == v1alpha1.RestartPolicyNever):
			unplaced = append(unplaced, ctr)
		default:
			drop(ctr)
		}
	}
	// Older versions gave out indexes twice. Replacing such a container corrects that, but work that
	// is finished, or may run only once, must not run again: it counts for any free index.
	free := 0
	for _, ctr := range unplaced {
		for free < desired && plan.slots[free] != nil {
			free++
		}
		if free < desired {
			plan.slots[free] = ctr
		} else {
			drop(ctr)
		}
	}
	return plan
}

// nextSurplus chooses the container to remove before the replica with this index is started: the one
// it replaces if replaceFirst is set, else one that has been replaced, else the highest index.
func (p *replicaPlan) nextSurplus(index int, replaceFirst bool) int {
	for i, ctr := range p.surplus {
		old := replicaIndex(ctr)
		if old < 0 || p.slots[old] != nil || (replaceFirst && old == index) {
			return i
		}
	}
	return len(p.surplus) - 1
}

func (r *Reconciler) removeSurplus(ctx context.Context, workloadKey string, plan *replicaPlan, i int) error {
	ctr := plan.surplus[i]
	r.logger.Info("removing outdated or extra container", "workload", workloadKey, "container", ctr.Id)
	if err := r.deleteContainer(ctx, ctr.Id); err != nil {
		return err
	}
	plan.surplus = append(plan.surplus[:i], plan.surplus[i+1:]...)
	return nil
}

func isRunning(ctr *runtimepb.ContainerState) bool { return ctr.Status == "running" }

// succeeded is false if the exit code is unknown.
func succeeded(ctr *runtimepb.ContainerState) bool { return ctr.ExitCode != nil && *ctr.ExitCode == 0 }

func needsRestart(policy v1alpha1.RestartPolicy, ctr *runtimepb.ContainerState) bool {
	if isRunning(ctr) {
		return false
	}
	switch policy {
	case v1alpha1.RestartPolicyAlways:
		return true
	case v1alpha1.RestartPolicyOnFailure:
		return !succeeded(ctr)
	default:
		return false
	}
}

// replicaIndex returns -1 if the container has no valid index.
func replicaIndex(ctr *runtimepb.ContainerState) int {
	index, err := strconv.Atoi(ctr.Annotations[v1alpha1.AnnotationReplicaIndex])
	if err != nil || index < 0 {
		return -1
	}
	return index
}

// usesHostResources tells whether an old and a new replica could be in each other's way, over a port
// of the host or the files in a writable volume.
func usesHostResources(spec *v1alpha1.MicroWorkloadSpec) bool {
	if !spec.Namespaces.NetworkEnabled() {
		return true
	}
	for _, v := range spec.Volumes {
		if !v.ReadOnly {
			return true
		}
	}
	return false
}

func (r *Reconciler) replicaRequest(wl *v1alpha1.MicroWorkload, workloadKey, desiredHash string, replicaNum int) *runtimepb.RunContainerRequest {
	containerID := fmt.Sprintf("%s-%s-%d-%s", wl.Namespace, wl.Name, replicaNum, shortRandomHex(3))
	hostname := fmt.Sprintf("%s-%d", wl.Name, replicaNum)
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

	return &runtimepb.RunContainerRequest{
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
}

func workloadStatus(wl *v1alpha1.MicroWorkload, digest string, plan *replicaPlan, leftovers []*runtimepb.ContainerState, rolloutErr error) *v1alpha1.MicroWorkloadStatus {
	desired := wl.Spec.EffectiveReplicas()
	all := append(append([]*runtimepb.ContainerState{}, plan.surplus...), leftovers...)
	ready, done, failed := int32(0), int32(0), int32(0)
	for _, ctr := range plan.slots {
		all = append(all, ctr)
		switch {
		case isRunning(ctr):
			ready++
		case succeeded(ctr):
			done++
		default:
			failed++
		}
	}
	if rolloutErr != nil {
		// Those that were not replaced yet still serve.
		ready = min(ready+int32(len(plan.surplus)), desired)
	}

	phase := v1alpha1.PhaseRunning
	switch {
	case (rolloutErr != nil || failed > 0) && ready > 0:
		phase = v1alpha1.PhaseDegraded
	case rolloutErr != nil || failed > 0:
		phase = v1alpha1.PhaseFailed
	case desired > 0 && done == desired:
		phase = v1alpha1.PhaseSucceeded
	}
	message := fmt.Sprintf("%d/%d replicas ready", ready, desired)
	if done+failed > 0 {
		message += fmt.Sprintf(", %d succeeded, %d failed", done, failed)
	}
	if rolloutErr != nil {
		message += ": " + rolloutErr.Error()
	}

	now := time.Now().UTC().Format(time.RFC3339)
	readyCondStatus := "False"
	if phase == v1alpha1.PhaseRunning {
		readyCondStatus = "True"
	}
	return &v1alpha1.MicroWorkloadStatus{
		Phase:              phase,
		ObservedGeneration: wl.Generation,
		ReadyReplicas:      ready,
		DesiredReplicas:    desired,
		ImageDigest:        &digest,
		Containers:         instanceStatuses(all),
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
				Message:            message,
				LastTransitionTime: now,
			},
		},
		LastReconcileTime: &now,
	}
}

// updateStatus writes the status if it says anything new. LastReconcileTime alone is not new.
func (r *Reconciler) updateStatus(ctx context.Context, wl *v1alpha1.MicroWorkload, newStatus *v1alpha1.MicroWorkloadStatus) error {
	for i := range newStatus.Conditions {
		cond := &newStatus.Conditions[i]
		for _, old := range wl.Status.Conditions {
			if old.Type == cond.Type && old.Status == cond.Status && old.LastTransitionTime != "" {
				cond.LastTransitionTime = old.LastTransitionTime
			}
		}
	}
	old := wl.Status
	old.LastReconcileTime = newStatus.LastReconcileTime
	if equality.Semantic.DeepEqual(&old, newStatus) {
		return nil
	}
	_, err := r.store.PatchStatus(ctx, wl.Namespace, wl.Name, newStatus)
	return err
}

// pullFailedStatus describes a workload whose image could not be pulled. Containers that are
// already running are left alone and reported as they are; only a workload without any has failed.
func (r *Reconciler) pullFailedStatus(ctx context.Context, wl *v1alpha1.MicroWorkload, workloadKey string, pullErr error) (*v1alpha1.MicroWorkloadStatus, error) {
	owned, err := r.findOwnedContainers(ctx, workloadKey)
	if err != nil {
		return nil, err
	}
	desiredHash := wl.Spec.SpecHash()
	desired := wl.Spec.EffectiveReplicas()
	running, upToDate := int32(0), int32(0)
	for _, ctr := range owned {
		if ctr.Status != "running" {
			continue
		}
		running++
		if ctr.Annotations[v1alpha1.AnnotationSpecHash] == desiredHash {
			upToDate++
		}
	}

	now := time.Now().UTC().Format(time.RFC3339)
	status := &v1alpha1.MicroWorkloadStatus{
		Phase:              v1alpha1.PhaseFailed,
		ObservedGeneration: wl.Generation,
		ReadyReplicas:      running,
		DesiredReplicas:    desired,
		ImageDigest:        wl.Status.ImageDigest,
		Containers:         instanceStatuses(owned),
		Conditions: []v1alpha1.Condition{
			{
				Type:               "ImagePulled",
				Status:             "False",
				Reason:             "ImagePullFailed",
				Message:            pullErr.Error(),
				LastTransitionTime: now,
			},
		},
		LastReconcileTime: &now,
	}
	if running > 0 {
		readyCondStatus := "False"
		status.Phase = v1alpha1.PhaseDegraded
		if running == desired && upToDate == desired {
			readyCondStatus = "True"
			status.Phase = v1alpha1.PhaseRunning
		}
		status.Conditions = append(status.Conditions, v1alpha1.Condition{
			Type:               "Ready",
			Status:             readyCondStatus,
			Reason:             string(status.Phase),
			Message:            fmt.Sprintf("%d/%d replicas running, %d of them up to date", running, desired, upToDate),
			LastTransitionTime: now,
		})
	}
	return status, nil
}

func instanceStatuses(states []*runtimepb.ContainerState) []v1alpha1.ContainerInstanceStatus {
	all := make([]v1alpha1.ContainerInstanceStatus, 0, len(states))
	for _, s := range states {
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
	return all
}

func (r *Reconciler) reconcileDelete(ctx context.Context, wl *v1alpha1.MicroWorkload, workloadKey string) (Action, error) {
	owned, err := r.findOwnedContainers(ctx, workloadKey)
	if err != nil {
		return Action{}, err
	}
	var failures []error
	for _, ctr := range owned {
		r.logger.Info("finalizer cleanup: deleting container", "workload", workloadKey, "container", ctr.Id)
		if err := r.deleteContainer(ctx, ctr.Id); err != nil {
			failures = append(failures, err)
		}
	}
	if err := errors.Join(failures...); err != nil {
		// Without the finalizer the workload would vanish and nothing would clean these up.
		r.logger.Warn("finalizer cleanup failed, will retry", "workload", workloadKey, "error", err)
		r.emitEvent(ctx, wl.Namespace, wl.Name, "Warning", "CleanupFailed", err.Error())
		return Action{Kind: ActionRequeueAfter, RequeueAfter: r.config.ErrorBackoff}, nil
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

// deleteContainer does not mind if the container is already gone.
func (r *Reconciler) deleteContainer(ctx context.Context, id string) error {
	if err := r.runtime.DeleteContainer(ctx, id, true); err != nil && status.Code(err) != codes.NotFound {
		return fmt.Errorf("delete container %s: %w", id, err)
	}
	return nil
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
