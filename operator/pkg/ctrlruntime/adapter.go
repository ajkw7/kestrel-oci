package ctrlruntime

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/ajkw7/kestrel-oci/operator/api/v1alpha1"
	"github.com/ajkw7/kestrel-oci/operator/pkg/reconciler"
	"github.com/ajkw7/kestrel-oci/operator/pkg/runtimeclient"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// StoreAdapter implements reconciler.WorkloadStore on top of controller-runtime's client.Client.
type StoreAdapter struct {
	client   client.Client
	recorder record.EventRecorder
}

func NewStoreAdapter(c client.Client, recorder record.EventRecorder) *StoreAdapter {
	return &StoreAdapter{client: c, recorder: recorder}
}

func (s *StoreAdapter) Get(ctx context.Context, namespace, name string) (*v1alpha1.MicroWorkload, error) {
	var wl v1alpha1.MicroWorkload
	err := s.client.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &wl)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return &wl, nil
}

func (s *StoreAdapter) PatchFinalizers(ctx context.Context, namespace, name string, finalizers []string) (*v1alpha1.MicroWorkload, error) {
	var wl v1alpha1.MicroWorkload
	if err := s.client.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &wl); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	base := wl.DeepCopy()
	wl.Finalizers = append([]string{}, finalizers...)
	if err := s.client.Patch(ctx, &wl, client.MergeFrom(base)); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return &wl, nil
}

func (s *StoreAdapter) PatchStatus(ctx context.Context, namespace, name string, status *v1alpha1.MicroWorkloadStatus) (*v1alpha1.MicroWorkload, error) {
	var wl v1alpha1.MicroWorkload
	if err := s.client.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &wl); err != nil {
		return nil, err
	}
	base := wl.DeepCopy()
	status.DeepCopyInto(&wl.Status)
	if err := s.client.Status().Patch(ctx, &wl, client.MergeFrom(base)); err != nil {
		return nil, err
	}
	return &wl, nil
}

func (s *StoreAdapter) EmitEvent(ctx context.Context, namespace string, event *v1alpha1.KubeEvent) error {
	if s.recorder == nil || event == nil {
		return nil
	}
	var wl v1alpha1.MicroWorkload
	if err := s.client.Get(ctx, types.NamespacedName{Namespace: namespace, Name: event.InvolvedObjectName}, &wl); err != nil {
		wl = v1alpha1.MicroWorkload{
			TypeMeta:   metav1.TypeMeta{APIVersion: v1alpha1.APIVersion, Kind: v1alpha1.Kind},
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: event.InvolvedObjectName},
		}
	}
	s.recorder.Event(&wl, event.Type, event.Reason, event.Message)
	return nil
}

// ReconcilerAdapter adapts reconciler.Reconciler to controller-runtime's reconcile.Reconciler.
type ReconcilerAdapter struct {
	reconciler *reconciler.Reconciler
}

func NewReconcilerAdapter(rec *reconciler.Reconciler) *ReconcilerAdapter {
	return &ReconcilerAdapter{reconciler: rec}
}

func (a *ReconcilerAdapter) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	action, err := a.reconciler.Reconcile(ctx, req.Namespace, req.Name)
	if err != nil {
		return ctrl.Result{}, err
	}
	switch action.Kind {
	case reconciler.ActionRequeueImmediate:
		return ctrl.Result{RequeueAfter: 1 * time.Millisecond}, nil
	case reconciler.ActionRequeueAfter:
		return ctrl.Result{RequeueAfter: action.RequeueAfter}, nil
	default:
		return ctrl.Result{}, nil
	}
}

var _ reconcile.Reconciler = (*ReconcilerAdapter)(nil)

type ManagerOptions struct {
	Kubeconfig      string
	KubeAPI         string
	KubeToken       string
	Namespace       string
	ResyncInterval  time.Duration
	MetricsAddr     string
	HealthProbeAddr string
	LeaderElect     bool
	InsecureHTTP    bool
}

func buildRestConfig(opts ManagerOptions) (*rest.Config, error) {
	if opts.KubeAPI != "" {
		return &rest.Config{
			Host:        opts.KubeAPI,
			BearerToken: opts.KubeToken,
		}, nil
	}
	if opts.Kubeconfig != "" {
		return clientcmd.BuildConfigFromFlags("", opts.Kubeconfig)
	}
	return ctrl.GetConfig()
}

// ignoreStatusUpdates drops the events that the operator causes by writing a status. Periodic resyncs
// must pass, as only they reveal stopped containers: they repeat the same resource version.
func ignoreStatusUpdates() predicate.Predicate {
	return predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
		if e.ObjectOld == nil || e.ObjectNew == nil {
			return false
		}
		return e.ObjectOld.GetResourceVersion() == e.ObjectNew.GetResourceVersion() ||
			e.ObjectOld.GetUID() != e.ObjectNew.GetUID() ||
			e.ObjectOld.GetGeneration() != e.ObjectNew.GetGeneration() ||
			!e.ObjectOld.GetDeletionTimestamp().Equal(e.ObjectNew.GetDeletionTimestamp()) ||
			!slices.Equal(e.ObjectOld.GetFinalizers(), e.ObjectNew.GetFinalizers())
	}}
}

func RunManager(ctx context.Context, opts ManagerOptions, rt runtimeclient.Client, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}
	restCfg, err := buildRestConfig(opts)
	if err != nil {
		return fmt.Errorf("build kubernetes rest config: %w", err)
	}

	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		return err
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		return err
	}

	cacheOpts := cache.Options{}
	if opts.ResyncInterval > 0 {
		syncPeriod := opts.ResyncInterval
		cacheOpts.SyncPeriod = &syncPeriod
	}
	if opts.Namespace != "" {
		cacheOpts.DefaultNamespaces = map[string]cache.Config{
			opts.Namespace: {},
		}
	}

	metricsAddr := opts.MetricsAddr
	if metricsAddr == "" {
		metricsAddr = "0"
	}

	mgr, err := ctrl.NewManager(restCfg, ctrl.Options{
		Scheme:                 scheme,
		Cache:                  cacheOpts,
		Metrics:                metricsserver.Options{BindAddress: metricsAddr},
		HealthProbeBindAddress: opts.HealthProbeAddr,
		LeaderElection:         opts.LeaderElect,
		LeaderElectionID:       "kestrel-operator.kestrel.io",
	})
	if err != nil {
		return fmt.Errorf("create controller-runtime manager: %w", err)
	}

	if opts.HealthProbeAddr != "" && opts.HealthProbeAddr != "0" {
		if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
			return err
		}
		if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
			return err
		}
	}

	store := NewStoreAdapter(mgr.GetClient(), mgr.GetEventRecorderFor("kestrel-operator"))
	rec := reconciler.New(store, rt, reconciler.Config{
		ResyncInterval: opts.ResyncInterval,
		ErrorBackoff:   2 * time.Second,
		InsecureHTTP:   opts.InsecureHTTP,
	}, logger)
	adapter := NewReconcilerAdapter(rec)

	if err := ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.MicroWorkload{}, builder.WithPredicates(ignoreStatusUpdates())).
		Complete(adapter); err != nil {
		return fmt.Errorf("register MicroWorkload controller: %w", err)
	}

	logger.Info("starting controller-runtime manager", "namespace", opts.Namespace)
	return mgr.Start(ctx)
}
