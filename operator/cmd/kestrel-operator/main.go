package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/ajkw7/kestrel-oci/operator/api/v1alpha1"
	"github.com/ajkw7/kestrel-oci/operator/pkg/controller"
	"github.com/ajkw7/kestrel-oci/operator/pkg/ctrlruntime"
	"github.com/ajkw7/kestrel-oci/operator/pkg/kube"
	"github.com/ajkw7/kestrel-oci/operator/pkg/mockkube"
	"github.com/ajkw7/kestrel-oci/operator/pkg/mockregistry"
	"github.com/ajkw7/kestrel-oci/operator/pkg/reconciler"
	"github.com/ajkw7/kestrel-oci/operator/pkg/runtimeclient"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func defaultRuntimeAddr() string {
	if runtime.GOOS == "linux" {
		return "unix:///run/kestrel/kestreld.sock"
	}
	return "tcp://127.0.0.1:50051"
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: kestrel-operator <crd|run|demo> [flags]")
		os.Exit(2)
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	var err error
	switch os.Args[1] {
	case "crd":
		err = cmdCRD()
	case "run":
		err = cmdRun(os.Args[2:], logger)
	case "demo":
		err = cmdDemo(os.Args[2:], logger)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q (expected: crd, run, demo)\n", os.Args[1])
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func cmdCRD() error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v1alpha1.CRDManifest())
}

func cmdRun(args []string, logger *slog.Logger) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	backend := fs.String("backend", "controller-runtime", "Kubernetes backend: controller-runtime or native")
	kubeconfig := fs.String("kubeconfig", "", "Path to kubeconfig file (controller-runtime backend)")
	kubeAPI := fs.String("kube-api", "", "Kubernetes API server URL")
	kubeToken := fs.String("kube-token", "", "Kubernetes bearer token")
	namespace := fs.String("namespace", "default", "Namespace to watch")
	runtimeAddr := fs.String("runtime-addr", defaultRuntimeAddr(), "kestreld gRPC endpoint (unix:///path or tcp://host:port)")
	reconcileInterval := fs.Int("reconcile-interval", 5, "Resync interval in seconds")
	insecureHTTP := fs.Bool("insecure-http", false, "Allow HTTP OCI registries")
	metricsAddr := fs.String("metrics-addr", "0", "Metrics bind address (controller-runtime backend)")
	healthProbeAddr := fs.String("health-probe-addr", "0", "Health probe bind address (controller-runtime backend)")
	leaderElect := fs.Bool("leader-elect", false, "Enable leader election (controller-runtime backend)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	rtClient, err := runtimeclient.Dial(ctx, *runtimeAddr)
	if err != nil {
		return err
	}
	defer rtClient.Close()

	health, err := rtClient.Health(ctx)
	if err != nil {
		return fmt.Errorf("kestreld health check failed at %s: %w", *runtimeAddr, err)
	}
	logger.Info("connected to kestreld", "addr", *runtimeAddr, "mode", health.RuntimeMode, "version", health.Version)

	resync := time.Duration(*reconcileInterval) * time.Second
	switch *backend {
	case "controller-runtime":
		return ctrlruntime.RunManager(ctx, ctrlruntime.ManagerOptions{
			Kubeconfig:      *kubeconfig,
			KubeAPI:         *kubeAPI,
			KubeToken:       *kubeToken,
			Namespace:       *namespace,
			ResyncInterval:  resync,
			MetricsAddr:     *metricsAddr,
			HealthProbeAddr: *healthProbeAddr,
			LeaderElect:     *leaderElect,
			InsecureHTTP:    *insecureHTTP,
		}, rtClient, logger)
	case "native":
		var kcfg kube.Config
		if *kubeAPI != "" {
			kcfg = kube.NewConfigFromURL(*kubeAPI, *kubeToken)
		} else {
			kcfg, err = kube.NewConfigFromInCluster()
			if err != nil {
				return err
			}
		}
		kclient := kube.NewClient(kcfg)
		rec := reconciler.New(kclient, rtClient, reconciler.Config{
			ResyncInterval: resync,
			ErrorBackoff:   2 * time.Second,
			InsecureHTTP:   *insecureHTTP,
		}, logger)
		ctrlLoop := controller.New(kclient, rec, *namespace, resync, logger)
		return ctrlLoop.Run(ctx)
	default:
		return fmt.Errorf("unsupported --backend %q (expected controller-runtime or native)", *backend)
	}
}

func cmdDemo(args []string, logger *slog.Logger) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	backend := fs.String("backend", "native", "Kubernetes backend for demo: native or controller-runtime")
	kestreldBin := fs.String("kestreld-bin", "", "Path to kestreld binary (optional)")
	runtimeAddr := fs.String("runtime-addr", "", "Connect to an already-running kestreld instead of spawning one")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Printf("=== Kestrel Go Operator + Rust kestreld Demo (backend=%s) ===\n", *backend)

	addr := *runtimeAddr
	var cleanupDaemon func()
	if addr == "" {
		bin, err := findKestreldBin(*kestreldBin)
		if err != nil {
			return err
		}
		tmpDir, err := os.MkdirTemp("", "kestrel-demo-*")
		if err != nil {
			return err
		}
		var stopDaemon func()
		addr, stopDaemon, err = startKestreld(ctx, bin, tmpDir)
		if err != nil {
			_ = os.RemoveAll(tmpDir)
			return err
		}
		cleanupDaemon = func() {
			stopDaemon()
			_ = os.RemoveAll(tmpDir)
		}
		defer cleanupDaemon()
	}

	rtClient, err := runtimeclient.Dial(ctx, addr)
	if err != nil {
		return err
	}
	defer rtClient.Close()

	health, err := rtClient.Health(ctx)
	if err != nil {
		return fmt.Errorf("kestreld health check failed: %w", err)
	}
	fmt.Printf("[1/5] Connected to kestreld at %s (mode=%s)\n", addr, health.RuntimeMode)

	reg, err := mockregistry.Start(true)
	if err != nil {
		return err
	}
	defer reg.Close()

	for _, ver := range []string{"1.0", "2.0"} {
		if _, err := reg.PublishImage(
			"kestrel/api",
			ver,
			[]string{"/bin/kestrel-api"},
			[]string{"APP_NAME=kestrel-api"},
			[][]mockregistry.MockFile{
				{mockregistry.TextFile("etc/os-release", "KestrelOS 1.0\n")},
				{mockregistry.TextFile("app/release", ver+"\n")},
			},
		); err != nil {
			return err
		}
	}
	fmt.Printf("[2/5] Started mock OCI registry (Bearer auth) at %s\n", reg.Addr())

	imgV1 := reg.RegistryHost() + "/kestrel/api:1.0"
	imgV2 := reg.RegistryHost() + "/kestrel/api:2.0"

	cpu := "500m"
	mem := "256Mi"
	wl := v1alpha1.NewMicroWorkload("default", "demo-api", v1alpha1.MicroWorkloadSpec{
		Image:          imgV1,
		Replicas:       v1alpha1.Int32Ptr(2),
		Env:            []v1alpha1.EnvVar{{Name: "LOG_LEVEL", Value: "info"}},
		HostnamePrefix: "demo-api",
		Resources: v1alpha1.ResourceRequirements{
			CPU:     &cpu,
			Memory:  &mem,
			PidsMax: v1alpha1.Int64Ptr(64),
		},
		Namespaces:    v1alpha1.DefaultNamespacePolicy(),
		RestartPolicy: v1alpha1.RestartPolicyAlways,
	})

	switch *backend {
	case "native":
		mk, err := mockkube.Start()
		if err != nil {
			return err
		}
		defer mk.Close()
		kc := kube.NewClient(kube.NewConfigFromURL(mk.BaseURL(), ""))
		rec := reconciler.New(kc, rtClient, reconciler.Config{InsecureHTTP: true}, logger)
		if _, err := kc.CreateWorkload(ctx, "default", wl); err != nil {
			return err
		}
		reconcile := func() error {
			_, err := rec.Reconcile(ctx, "default", "demo-api")
			return err
		}
		return runDemoSteps(ctx, rtClient, imgV2, reconcile,
			func(replicas int32) error {
				cur, err := kc.Get(ctx, "default", "demo-api")
				if err != nil {
					return err
				}
				cur.Spec.Replicas = v1alpha1.Int32Ptr(replicas)
				_, err = kc.UpdateWorkload(ctx, "default", cur)
				return err
			},
			func(image string) error {
				cur, err := kc.Get(ctx, "default", "demo-api")
				if err != nil {
					return err
				}
				cur.Spec.Image = image
				_, err = kc.UpdateWorkload(ctx, "default", cur)
				return err
			},
			func() error { return kc.DeleteWorkload(ctx, "default", "demo-api") },
			func() (bool, error) {
				cur, err := kc.Get(ctx, "default", "demo-api")
				return cur != nil, err
			},
		)
	case "controller-runtime":
		scheme := k8sruntime.NewScheme()
		if err := clientgoscheme.AddToScheme(scheme); err != nil {
			return err
		}
		if err := v1alpha1.AddToScheme(scheme); err != nil {
			return err
		}
		fc := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.MicroWorkload{}).WithObjects(wl).Build()
		store := ctrlruntime.NewStoreAdapter(fc, record.NewFakeRecorder(32))
		rec := reconciler.New(store, rtClient, reconciler.Config{InsecureHTTP: true}, logger)
		adapter := ctrlruntime.NewReconcilerAdapter(rec)
		key := types.NamespacedName{Namespace: "default", Name: "demo-api"}
		reconcile := func() error {
			_, err := adapter.Reconcile(ctx, ctrl.Request{NamespacedName: key})
			return err
		}
		return runDemoSteps(ctx, rtClient, imgV2, reconcile,
			func(replicas int32) error {
				var cur v1alpha1.MicroWorkload
				if err := fc.Get(ctx, key, &cur); err != nil {
					return err
				}
				cur.Spec.Replicas = v1alpha1.Int32Ptr(replicas)
				return fc.Update(ctx, &cur)
			},
			func(image string) error {
				var cur v1alpha1.MicroWorkload
				if err := fc.Get(ctx, key, &cur); err != nil {
					return err
				}
				cur.Spec.Image = image
				return fc.Update(ctx, &cur)
			},
			func() error {
				var cur v1alpha1.MicroWorkload
				if err := fc.Get(ctx, key, &cur); err != nil {
					return err
				}
				return fc.Delete(ctx, &cur)
			},
			func() (bool, error) {
				cur, err := store.Get(ctx, "default", "demo-api")
				return cur != nil, err
			},
		)
	default:
		return fmt.Errorf("unsupported --backend %q (expected native or controller-runtime)", *backend)
	}
}

func runDemoSteps(
	ctx context.Context,
	rt runtimeclient.Client,
	imgV2 string,
	reconcile func() error,
	setReplicas func(int32) error,
	setImage func(string) error,
	deleteWL func() error,
	exists func() (bool, error),
) error {
	if err := reconcile(); err != nil {
		return err
	}
	if err := reconcile(); err != nil {
		return err
	}
	running, err := rt.ListContainers(ctx, false)
	if err != nil {
		return err
	}
	fmt.Printf("[3/5] Created MicroWorkload default/demo-api (v1.0, replicas=2) -> %d running\n", len(running))

	if err := setReplicas(3); err != nil {
		return err
	}
	if err := reconcile(); err != nil {
		return err
	}
	up, err := rt.ListContainers(ctx, false)
	if err != nil {
		return err
	}

	if err := setReplicas(1); err != nil {
		return err
	}
	if err := reconcile(); err != nil {
		return err
	}
	down, err := rt.ListContainers(ctx, false)
	if err != nil {
		return err
	}
	fmt.Printf("[4/5] Scaled 2 -> %d -> %d replicas\n", len(up), len(down))

	if err := setImage(imgV2); err != nil {
		return err
	}
	if err := reconcile(); err != nil {
		return err
	}
	rolled, err := rt.ListContainers(ctx, false)
	if err != nil {
		return err
	}
	if len(rolled) != 1 {
		return fmt.Errorf("expected 1 container after rolling update, got %d", len(rolled))
	}
	fmt.Printf("      Rolling update complete -> container %s running image %s\n", rolled[0].Id, rolled[0].Image)

	if err := deleteWL(); err != nil {
		return err
	}
	if err := reconcile(); err != nil {
		return err
	}
	remaining, err := rt.ListContainers(ctx, true)
	if err != nil {
		return err
	}
	stillExists, err := exists()
	if err != nil {
		return err
	}
	fmt.Printf("[5/5] Finalizer cleanup complete -> remaining containers=%d, CRD exists=%v\n", len(remaining), stillExists)
	fmt.Println("=== Demo succeeded ===")
	return nil
}

func findKestreldBin(override string) (string, error) {
	if override != "" {
		return override, nil
	}
	if env := os.Getenv("KESTRELD_BIN"); env != "" {
		return env, nil
	}
	exe := "kestreld"
	if runtime.GOOS == "windows" {
		exe = "kestreld.exe"
	}
	candidates := []string{
		filepath.Join("..", "target", "debug", exe),
		filepath.Join("..", "target", "release", exe),
		filepath.Join("target", "debug", exe),
		filepath.Join("target", "release", exe),
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c, nil
		}
	}
	if p, err := exec.LookPath("kestreld"); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("kestreld binary not found; build it with `cargo build --bin kestreld` or pass --kestreld-bin")
}

func startKestreld(ctx context.Context, bin, stateDir string) (string, func(), error) {
	cmd := exec.CommandContext(ctx, bin, "--simulate", "--state-dir", stateDir, "--listen", "tcp://127.0.0.1:0")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", nil, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return "", nil, err
	}

	lineCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := sc.Text()
			if strings.Contains(line, "listening on ") {
				lineCh <- line
				return
			}
		}
		close(lineCh)
	}()

	select {
	case line, ok := <-lineCh:
		if !ok || line == "" {
			_ = cmd.Process.Kill()
			return "", nil, fmt.Errorf("kestreld exited before printing listen address")
		}
		_, after, found := strings.Cut(line, "listening on ")
		if !found {
			_ = cmd.Process.Kill()
			return "", nil, fmt.Errorf("unexpected kestreld startup line: %q", line)
		}
		addr := strings.Fields(after)[0]
		stop := func() {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
		return addr, stop, nil
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		return "", nil, fmt.Errorf("timed out waiting for kestreld to start")
	}
}
