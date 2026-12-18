package controller

import (
	"context"
	"log/slog"
	"time"

	"github.com/ajkw7/kestrel-oci/operator/pkg/kube"
	"github.com/ajkw7/kestrel-oci/operator/pkg/reconciler"
)

type namespacedName struct {
	namespace string
	name      string
}

// Controller is a lightweight event-driven Kubernetes Watch + periodic resync loop
// with a deduplicated FIFO queue and exponential backoff.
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

func (c *Controller) Run(ctx context.Context) error {
	c.logger.Info("starting native kestrel MicroWorkload controller", "namespace", c.namespace)

	var queue []namespacedName
	backoff := 500 * time.Millisecond
	lastRV := ""

	enqueue := func(ns, name string) {
		key := namespacedName{namespace: ns, name: name}
		for _, existing := range queue {
			if existing == key {
				return
			}
		}
		queue = append(queue, key)
	}

	if list, err := c.kube.ListWorkloads(ctx, c.namespace); err == nil {
		if list.ResourceVersion != "" {
			lastRV = list.ResourceVersion
		}
		for _, item := range list.Items {
			enqueue(item.Namespace, item.Name)
		}
	}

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
				c.logger.Warn("reconcile error; backing off", "namespace", item.namespace, "name", item.name, "error", err)
				select {
				case <-time.After(backoff):
				case <-ctx.Done():
					return nil
				}
				backoff *= 2
				if backoff > 30*time.Second {
					backoff = 30 * time.Second
				}
				continue
			}

			backoff = 500 * time.Millisecond
			switch action.Kind {
			case reconciler.ActionRequeueImmediate:
				enqueue(item.namespace, item.name)
			case reconciler.ActionRequeueAfter:
				delay := action.RequeueAfter
				go func(ns, name string) {
					select {
					case <-time.After(delay):
						_, _ = c.reconciler.Reconcile(ctx, ns, name)
					case <-ctx.Done():
					}
				}(item.namespace, item.name)
			}
		}

		select {
		case <-ctx.Done():
			c.logger.Info("native kestrel controller shutting down")
			return nil
		case <-ticker.C:
			if list, err := c.kube.ListWorkloads(ctx, c.namespace); err == nil {
				if list.ResourceVersion != "" {
					lastRV = list.ResourceVersion
				}
				for _, item := range list.Items {
					enqueue(item.Namespace, item.Name)
				}
			}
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
			if res.Event.Object.ResourceVersion != "" {
				lastRV = res.Event.Object.ResourceVersion
			}
			enqueue(res.Event.Object.Namespace, res.Event.Object.Name)
		}
	}
}
