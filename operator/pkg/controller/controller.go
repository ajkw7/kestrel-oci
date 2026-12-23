package controller

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/ajkw7/kestrel-oci/operator/api/v1alpha1"
	"github.com/ajkw7/kestrel-oci/operator/pkg/kube"
	"github.com/ajkw7/kestrel-oci/operator/pkg/reconciler"
	"k8s.io/apimachinery/pkg/types"
)

type namespacedName struct {
	namespace string
	name      string
}

// Controller is a lightweight event-driven Kubernetes Watch + periodic resync loop
// with a deduplicated FIFO queue and exponential backoff per workload.
type Controller struct {
	kube           *kube.Client
	reconciler     *reconciler.Reconciler
	namespace      string
	resyncInterval time.Duration
	logger         *slog.Logger
}

func New(kubeClient *kube.Client, rec *reconciler.Reconciler, namespace string, resyncInterval time.Duration, logger *slog.Logger) *Controller {
	if logger == nil {
		logger = slog.Default()
	}
	if resyncInterval <= 0 {
		resyncInterval = 5 * time.Second
	}
	return &Controller{
		kube:           kubeClient,
		reconciler:     rec,
		namespace:      namespace,
		resyncInterval: resyncInterval,
		logger:         logger,
	}
}

// seenVersion is what a change of a workload other than of its status changes.
type seenVersion struct {
	uid        types.UID
	generation int64
	deleting   bool
	finalizers string
}

// Run reconciles one workload at a time. A retry only waits in a map until it is due, so it neither
// runs next to another reconcile nor holds up other workloads.
func (c *Controller) Run(ctx context.Context) error {
	c.logger.Info("starting native kestrel MicroWorkload controller", "namespace", c.namespace)

	var queue []namespacedName
	retries := make(map[namespacedName]time.Time)
	failures := make(map[namespacedName]int)
	seen := make(map[namespacedName]seenVersion)
	lastRV := ""

	enqueue := func(key namespacedName) {
		delete(retries, key)
		for _, existing := range queue {
			if existing == key {
				return
			}
		}
		queue = append(queue, key)
	}
	// changed tells whether more than the status is new, which this controller writes itself.
	changed := func(wl *v1alpha1.MicroWorkload) bool {
		key := namespacedName{namespace: wl.Namespace, name: wl.Name}
		version := seenVersion{wl.UID, wl.Generation, wl.DeletionTimestamp != nil, strings.Join(wl.Finalizers, ",")}
		old, known := seen[key]
		seen[key] = version
		return !known || old != version
	}
	resync := func() {
		list, err := c.kube.ListWorkloads(ctx, c.namespace)
		if err != nil {
			return
		}
		if list.ResourceVersion != "" {
			lastRV = list.ResourceVersion
		}
		listed := make(map[namespacedName]bool, len(list.Items))
		for i := range list.Items {
			key := namespacedName{namespace: list.Items[i].Namespace, name: list.Items[i].Name}
			listed[key] = true
			// A workload that waits for its retry goes on waiting, unless it was changed.
			if _, waiting := retries[key]; changed(&list.Items[i]) || !waiting {
				enqueue(key)
			}
		}
		for key := range seen {
			if !listed[key] {
				delete(seen, key)
				enqueue(key)
			}
		}
	}

	resync()
	watchCh, _ := c.kube.WatchWorkloads(ctx, c.namespace, lastRV)
	ticker := time.NewTicker(c.resyncInterval)
	defer ticker.Stop()

	for {
		for len(queue) > 0 {
			if ctx.Err() != nil {
				c.logger.Info("native kestrel controller shutting down")
				return nil
			}
			item := queue[0]
			queue = queue[1:]

			action, err := c.reconciler.Reconcile(ctx, item.namespace, item.name)
			if err != nil {
				delay := min(500*time.Millisecond<<min(failures[item], 6), 30*time.Second)
				failures[item]++
				c.logger.Warn("reconcile error; backing off", "namespace", item.namespace, "name", item.name, "delay", delay, "error", err)
				retries[item] = time.Now().Add(delay)
				continue
			}

			delete(failures, item)
			switch action.Kind {
			case reconciler.ActionRequeueImmediate:
				enqueue(item)
			case reconciler.ActionRequeueAfter:
				retries[item] = time.Now().Add(action.RequeueAfter)
			}
		}

		var retryCh <-chan time.Time
		if len(retries) > 0 {
			var next time.Time
			for _, due := range retries {
				if next.IsZero() || due.Before(next) {
					next = due
				}
			}
			retryCh = time.After(time.Until(next))
		}

		select {
		case <-ctx.Done():
			c.logger.Info("native kestrel controller shutting down")
			return nil
		case <-retryCh:
			now := time.Now()
			for key, due := range retries {
				if !due.After(now) {
					enqueue(key)
				}
			}
		case <-ticker.C:
			resync()
			if watchCh == nil {
				watchCh, _ = c.kube.WatchWorkloads(ctx, c.namespace, lastRV)
			}
		case res, ok := <-watchCh:
			if !ok {
				watchCh = nil
				continue
			}
			if res.Err != nil {
				c.logger.Warn("watch stream error; will reconnect", "error", res.Err)
				watchCh = nil
				continue
			}
			wl := &res.Event.Object
			if wl.ResourceVersion != "" {
				lastRV = wl.ResourceVersion
			}
			key := namespacedName{namespace: wl.Namespace, name: wl.Name}
			if res.Event.Type == "DELETED" {
				delete(seen, key)
				enqueue(key)
			} else if changed(wl) {
				enqueue(key)
			}
		}
	}
}
