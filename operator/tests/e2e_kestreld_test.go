package tests

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ajkw7/kestrel-oci/operator/api/v1alpha1"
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

func locateKestreld(t *testing.T) string {
	t.Helper()
	if env := os.Getenv("KESTRELD_BIN"); env != "" {
		return env
	}
	exe := "kestreld"
	if runtime.GOOS == "windows" {
		exe = "kestreld.exe"
	}
	candidates := []string{
		filepath.Join("..", "..", "target", "debug", exe),
		filepath.Join("..", "..", "target", "release", exe),
	}
	for _, c := range candidates {
		if abs, err := filepath.Abs(c); err == nil {
			if _, err := os.Stat(abs); err == nil {
				return abs
			}
		}
	}
	t.Skip("kestreld binary not found; build it with `cargo build --bin kestreld`")
	return ""
}

func startKestreld(t *testing.T, ctx context.Context, bin, stateDir string) string {
	t.Helper()
	cmd := exec.CommandContext(ctx, bin, "--simulate", "--state-dir", stateDir, "--listen", "tcp://127.0.0.1:0")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start kestreld: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})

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
			t.Fatalf("kestreld exited before listening")
		}
		_, after, found := strings.Cut(line, "listening on ")
		if !found {
			t.Fatalf("unexpected startup line: %q", line)
		}
		return strings.Fields(after)[0]
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for kestreld")
		return ""
	}
}

func TestEndToEndKestreldLifecycle(t *testing.T) {
	bin := locateKestreld(t)

	for _, backend := range []string{"native", "controller-runtime"} {
		t.Run(backend, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			reg, err := mockregistry.Start(true)
			if err != nil {
				t.Fatalf("start mockregistry: %v", err)
			}
			defer reg.Close()

			for _, ver := range []string{"v1", "v2"} {
				if _, err := reg.PublishImage(
					"acme/web",
					ver,
					[]string{"/bin/web"},
					nil,
					[][]mockregistry.MockFile{{mockregistry.TextFile("app/version", ver+"\n")}},
				); err != nil {
					t.Fatalf("publish %s: %v", ver, err)
				}
			}

			addr := startKestreld(t, ctx, bin, t.TempDir())
			rt, err := runtimeclient.Dial(ctx, addr)
			if err != nil {
				t.Fatalf("dial kestreld: %v", err)
			}
			defer rt.Close()

			imgV1 := reg.RegistryHost() + "/acme/web:v1"
			imgV2 := reg.RegistryHost() + "/acme/web:v2"
			cpu := "250m"
			mem := "128Mi"
			wl := v1alpha1.NewMicroWorkload("default", "web", v1alpha1.MicroWorkloadSpec{
				Image:          imgV1,
				Replicas:       v1alpha1.Int32Ptr(2),
				HostnamePrefix: "web-pod",
				Resources:      v1alpha1.ResourceRequirements{CPU: &cpu, Memory: &mem, PidsMax: v1alpha1.Int64Ptr(32)},
				Namespaces:     v1alpha1.DefaultNamespacePolicy(),
				RestartPolicy:  v1alpha1.RestartPolicyAlways,
			})

			var (
				reconcile   func()
				setReplicas func(int32)
				setImage    func(string)
				deleteWL    func()
				getWL       func() *v1alpha1.MicroWorkload
				hasCleanup  func() bool
			)

			if backend == "native" {
				mk, err := mockkube.Start()
				if err != nil {
					t.Fatalf("start mockkube: %v", err)
				}
				defer mk.Close()
				kc := kube.NewClient(kube.NewConfigFromURL(mk.BaseURL(), ""))
				rec := reconciler.New(kc, rt, reconciler.Config{InsecureHTTP: true}, nil)
				if _, err := kc.CreateWorkload(ctx, "default", wl); err != nil {
					t.Fatalf("create: %v", err)
				}
				reconcile = func() {
					if _, err := rec.Reconcile(ctx, "default", "web"); err != nil {
						t.Fatalf("reconcile: %v", err)
					}
				}
				setReplicas = func(r int32) {
					cur, _ := kc.Get(ctx, "default", "web")
					cur.Spec.Replicas = v1alpha1.Int32Ptr(r)
					_, _ = kc.UpdateWorkload(ctx, "default", cur)
				}
				setImage = func(img string) {
					cur, _ := kc.Get(ctx, "default", "web")
					cur.Spec.Image = img
					_, _ = kc.UpdateWorkload(ctx, "default", cur)
				}
				deleteWL = func() { _ = kc.DeleteWorkload(ctx, "default", "web") }
				getWL = func() *v1alpha1.MicroWorkload {
					cur, _ := kc.Get(ctx, "default", "web")
					return cur
				}
				hasCleanup = func() bool {
					for _, ev := range mk.Events() {
						if ev.Reason == "CleanupComplete" {
							return true
						}
					}
					return false
				}
			} else {
				scheme := k8sruntime.NewScheme()
				_ = clientgoscheme.AddToScheme(scheme)
				_ = v1alpha1.AddToScheme(scheme)
				fc := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&v1alpha1.MicroWorkload{}).WithObjects(wl).Build()
				recorder := record.NewFakeRecorder(32)
				store := ctrlruntime.NewStoreAdapter(fc, recorder)
				rec := reconciler.New(store, rt, reconciler.Config{InsecureHTTP: true}, nil)
				adapter := ctrlruntime.NewReconcilerAdapter(rec)
				key := types.NamespacedName{Namespace: "default", Name: "web"}
				reconcile = func() {
					if _, err := adapter.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
						t.Fatalf("reconcile: %v", err)
					}
				}
				setReplicas = func(r int32) {
					var cur v1alpha1.MicroWorkload
					_ = fc.Get(ctx, key, &cur)
					cur.Spec.Replicas = v1alpha1.Int32Ptr(r)
					_ = fc.Update(ctx, &cur)
				}
				setImage = func(img string) {
					var cur v1alpha1.MicroWorkload
					_ = fc.Get(ctx, key, &cur)
					cur.Spec.Image = img
					_ = fc.Update(ctx, &cur)
				}
				deleteWL = func() {
					var cur v1alpha1.MicroWorkload
					_ = fc.Get(ctx, key, &cur)
					_ = fc.Delete(ctx, &cur)
				}
				getWL = func() *v1alpha1.MicroWorkload {
					cur, _ := store.Get(ctx, "default", "web")
					return cur
				}
				hasCleanup = func() bool {
					for {
						select {
						case ev := <-recorder.Events:
							if strings.Contains(ev, "CleanupComplete") {
								return true
							}
						default:
							return false
						}
					}
				}
			}

			// 1. Create -> finalizer -> spawn 2 replicas.
			reconcile()
			reconcile()

			running, err := rt.ListContainers(ctx, false)
			if err != nil || len(running) != 2 {
				t.Fatalf("expected 2 running containers, got %d err=%v", len(running), err)
			}
			// Verify real Rust cgroup cpu.max and overlayfs merged file.
			cpuMax, err := os.ReadFile(filepath.Join(running[0].GetCgroupPath(), "cpu.max"))
			if err != nil || string(cpuMax) != "25000 100000\n" {
				t.Fatalf("unexpected cpu.max %q err=%v", string(cpuMax), err)
			}
			verV1, err := os.ReadFile(filepath.Join(running[0].GetOverlayMerged(), "app", "version"))
			if err != nil || string(verV1) != "v1\n" {
				t.Fatalf("unexpected merged app/version %q err=%v", string(verV1), err)
			}

			// 2. Scale 2 -> 3 -> 1.
			setReplicas(3)
			reconcile()
			if up, _ := rt.ListContainers(ctx, false); len(up) != 3 {
				t.Fatalf("expected 3 containers after scale up, got %d", len(up))
			}
			setReplicas(1)
			reconcile()
			down, _ := rt.ListContainers(ctx, false)
			if len(down) != 1 {
				t.Fatalf("expected 1 container after scale down, got %d", len(down))
			}
			oldID := down[0].Id

			// 3. Rolling update v1 -> v2.
			setImage(imgV2)
			reconcile()
			rolled, _ := rt.ListContainers(ctx, false)
			if len(rolled) != 1 || rolled[0].Id == oldID {
				t.Fatalf("expected container replacement on rolling update")
			}
			verV2, err := os.ReadFile(filepath.Join(rolled[0].GetOverlayMerged(), "app", "version"))
			if err != nil || string(verV2) != "v2\n" {
				t.Fatalf("unexpected merged v2 app/version %q err=%v", string(verV2), err)
			}

			// 4. Self-heal on crash.
			crashedID := rolled[0].Id
			if _, err := rt.SimulateCrash(ctx, crashedID, 137); err != nil {
				t.Fatalf("simulate crash: %v", err)
			}
			reconcile()
			healed, _ := rt.ListContainers(ctx, false)
			if len(healed) != 1 || healed[0].Id == crashedID {
				t.Fatalf("expected self-healed container")
			}

			// 5. Finalizer cleanup.
			deleteWL()
			reconcile()
			if getWL() != nil {
				t.Fatalf("expected workload deleted after finalizer cleanup")
			}
			if rem, _ := rt.ListContainers(ctx, true); len(rem) != 0 {
				t.Fatalf("expected 0 remaining containers, got %d", len(rem))
			}
			if !hasCleanup() {
				t.Fatalf("expected CleanupComplete event")
			}
		})
	}
}
