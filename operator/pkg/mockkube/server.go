package mockkube

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ajkw7/kestrel-oci/operator/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

type workloadKey struct {
	namespace string
	name      string
}

// Server is an in-memory Kubernetes API server supporting MicroWorkload CRUD,
// /status merge-patch, finalizers, deletionTimestamp, streaming ?watch=true, and Events.
type Server struct {
	mu              sync.RWMutex
	workloads       map[workloadKey]*v1alpha1.MicroWorkload
	events          []v1alpha1.KubeEvent
	resourceVersion uint64
	watchers        map[int]chan v1alpha1.WatchEvent
	nextWatcherID   int
	baseURL         string
	httpServer      *http.Server
}

func Start() (*Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Server{
		workloads:  make(map[workloadKey]*v1alpha1.MicroWorkload),
		watchers:   make(map[int]chan v1alpha1.WatchEvent),
		baseURL:    "http://" + ln.Addr().String(),
		httpServer: nil,
	}
	s.httpServer = &http.Server{Handler: http.HandlerFunc(s.route)}
	go func() {
		_ = s.httpServer.Serve(ln)
	}()
	return s, nil
}

func (s *Server) Close() error {
	s.mu.Lock()
	for id, ch := range s.watchers {
		close(ch)
		delete(s.watchers, id)
	}
	s.mu.Unlock()
	return s.httpServer.Close()
}

func (s *Server) BaseURL() string {
	return s.baseURL
}

func (s *Server) Events() []v1alpha1.KubeEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]v1alpha1.KubeEvent, len(s.events))
	copy(out, s.events)
	return out
}

func (s *Server) nextRVLocked() string {
	s.resourceVersion++
	return strconv.FormatUint(s.resourceVersion, 10)
}

func (s *Server) broadcastLocked(ev v1alpha1.WatchEvent) {
	for _, ch := range s.watchers {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	crdPrefix := fmt.Sprintf("/apis/%s/%s/namespaces/", v1alpha1.Group, v1alpha1.Version)
	if strings.HasPrefix(path, crdPrefix) {
		rest := strings.TrimPrefix(path, crdPrefix)
		parts := strings.Split(rest, "/")
		if len(parts) < 2 || parts[1] != v1alpha1.Plural {
			http.NotFound(w, r)
			return
		}
		ns := parts[0]
		switch len(parts) {
		case 2:
			switch r.Method {
			case http.MethodGet:
				s.handleListOrWatch(w, r, ns)
			case http.MethodPost:
				s.handleCreate(w, r, ns)
			default:
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			}
			return
		case 3:
			name := parts[2]
			switch r.Method {
			case http.MethodGet:
				s.handleGet(w, ns, name)
			case http.MethodPut:
				s.handleUpdate(w, r, ns, name)
			case http.MethodPatch:
				s.handlePatch(w, r, ns, name)
			case http.MethodDelete:
				s.handleDelete(w, ns, name)
			default:
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			}
			return
		case 4:
			if parts[3] == "status" && r.Method == http.MethodPatch {
				s.handlePatchStatus(w, r, ns, parts[2])
				return
			}
		}
		http.NotFound(w, r)
		return
	}

	if strings.HasPrefix(path, "/api/v1/namespaces/") && strings.HasSuffix(path, "/events") {
		rest := strings.TrimPrefix(path, "/api/v1/namespaces/")
		ns := strings.TrimSuffix(rest, "/events")
		switch r.Method {
		case http.MethodGet:
			s.handleListEvents(w, ns)
		case http.MethodPost:
			s.handleCreateEvent(w, r)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
		return
	}

	http.NotFound(w, r)
}

func (s *Server) handleListOrWatch(w http.ResponseWriter, r *http.Request, ns string) {
	if r.URL.Query().Get("watch") == "true" {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()

		ch := make(chan v1alpha1.WatchEvent, 64)
		s.mu.Lock()
		id := s.nextWatcherID
		s.nextWatcherID++
		s.watchers[id] = ch
		s.mu.Unlock()

		defer func() {
			s.mu.Lock()
			if existing, exists := s.watchers[id]; exists {
				close(existing)
				delete(s.watchers, id)
			}
			s.mu.Unlock()
		}()

		for {
			select {
			case <-r.Context().Done():
				return
			case ev, open := <-ch:
				if !open {
					return
				}
				if ev.Object.Namespace != ns {
					continue
				}
				line, err := json.Marshal(ev)
				if err != nil {
					continue
				}
				if _, err := w.Write(append(line, '\n')); err != nil {
					return
				}
				flusher.Flush()
			}
		}
	}

	s.mu.RLock()
	items := make([]v1alpha1.MicroWorkload, 0)
	for k, wl := range s.workloads {
		if k.namespace == ns {
			items = append(items, *wl.DeepCopy())
		}
	}
	rv := strconv.FormatUint(s.resourceVersion, 10)
	s.mu.RUnlock()

	list := v1alpha1.MicroWorkloadList{
		TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.APIVersion, Kind: v1alpha1.ListKind},
		ListMeta: metav1.ListMeta{ResourceVersion: rv},
		Items:    items,
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleCreate(w http.ResponseWriter, r *http.Request, ns string) {
	var wl v1alpha1.MicroWorkload
	if err := json.NewDecoder(r.Body).Decode(&wl); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	key := workloadKey{namespace: ns, name: wl.Name}
	if _, exists := s.workloads[key]; exists {
		http.Error(w, "already exists", http.StatusConflict)
		return
	}
	wl.Namespace = ns
	wl.APIVersion = v1alpha1.APIVersion
	wl.Kind = v1alpha1.Kind
	wl.UID = types.UID(randomHex(16))
	wl.Generation = 1
	wl.ResourceVersion = s.nextRVLocked()

	stored := wl.DeepCopy()
	s.workloads[key] = stored
	s.broadcastLocked(v1alpha1.WatchEvent{Type: "ADDED", Object: *stored.DeepCopy()})
	writeJSON(w, http.StatusCreated, stored)
}

func (s *Server) handleGet(w http.ResponseWriter, ns, name string) {
	s.mu.RLock()
	wl, exists := s.workloads[workloadKey{namespace: ns, name: name}]
	s.mu.RUnlock()
	if !exists {
		http.NotFound(w, &http.Request{})
		return
	}
	writeJSON(w, http.StatusOK, wl.DeepCopy())
}

func (s *Server) handleUpdate(w http.ResponseWriter, r *http.Request, ns, name string) {
	var wl v1alpha1.MicroWorkload
	if err := json.NewDecoder(r.Body).Decode(&wl); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	key := workloadKey{namespace: ns, name: name}
	existing, exists := s.workloads[key]
	if !exists {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	wl.Namespace = ns
	wl.Name = name
	wl.UID = existing.UID
	wl.Generation = existing.Generation + 1
	wl.DeletionTimestamp = existing.DeletionTimestamp.DeepCopy()
	if wl.Status.Phase == "" && wl.Status.ObservedGeneration == 0 && len(wl.Status.Containers) == 0 {
		existing.Status.DeepCopyInto(&wl.Status)
	}
	wl.ResourceVersion = s.nextRVLocked()

	stored := wl.DeepCopy()
	s.workloads[key] = stored
	s.broadcastLocked(v1alpha1.WatchEvent{Type: "MODIFIED", Object: *stored.DeepCopy()})
	writeJSON(w, http.StatusOK, stored)
}

func (s *Server) handlePatch(w http.ResponseWriter, r *http.Request, ns, name string) {
	var patch map[string]any
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	key := workloadKey{namespace: ns, name: name}
	existing, exists := s.workloads[key]
	if !exists {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	wl := existing.DeepCopy()

	if metaRaw, ok := patch["metadata"].(map[string]any); ok {
		if finRaw, ok := metaRaw["finalizers"]; ok {
			b, err := json.Marshal(finRaw)
			if err == nil {
				var fins []string
				if json.Unmarshal(b, &fins) == nil {
					wl.Finalizers = fins
				}
			}
		}
	}

	wl.ResourceVersion = s.nextRVLocked()
	if wl.DeletionTimestamp != nil && len(wl.Finalizers) == 0 {
		delete(s.workloads, key)
		s.broadcastLocked(v1alpha1.WatchEvent{Type: "DELETED", Object: *wl.DeepCopy()})
		writeJSON(w, http.StatusOK, wl)
		return
	}

	s.workloads[key] = wl
	s.broadcastLocked(v1alpha1.WatchEvent{Type: "MODIFIED", Object: *wl.DeepCopy()})
	writeJSON(w, http.StatusOK, wl)
}

func (s *Server) handlePatchStatus(w http.ResponseWriter, r *http.Request, ns, name string) {
	var patch struct {
		Status v1alpha1.MicroWorkloadStatus `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	key := workloadKey{namespace: ns, name: name}
	existing, exists := s.workloads[key]
	if !exists {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	wl := existing.DeepCopy()
	patch.Status.DeepCopyInto(&wl.Status)
	// Status patches bump resourceVersion but NOT generation.
	wl.ResourceVersion = s.nextRVLocked()

	s.workloads[key] = wl
	s.broadcastLocked(v1alpha1.WatchEvent{Type: "MODIFIED", Object: *wl.DeepCopy()})
	writeJSON(w, http.StatusOK, wl)
}

func (s *Server) handleDelete(w http.ResponseWriter, ns, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := workloadKey{namespace: ns, name: name}
	existing, exists := s.workloads[key]
	if !exists {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	wl := existing.DeepCopy()
	if len(wl.Finalizers) > 0 {
		now := metav1.NewTime(time.Now().UTC())
		wl.DeletionTimestamp = &now
		wl.ResourceVersion = s.nextRVLocked()
		s.workloads[key] = wl
		s.broadcastLocked(v1alpha1.WatchEvent{Type: "MODIFIED", Object: *wl.DeepCopy()})
		writeJSON(w, http.StatusOK, wl)
		return
	}
	delete(s.workloads, key)
	s.broadcastLocked(v1alpha1.WatchEvent{Type: "DELETED", Object: *wl.DeepCopy()})
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleCreateEvent(w http.ResponseWriter, r *http.Request) {
	var ev v1alpha1.KubeEvent
	if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) handleListEvents(w http.ResponseWriter, ns string) {
	s.mu.RLock()
	out := make([]v1alpha1.KubeEvent, 0)
	for _, ev := range s.events {
		if ev.InvolvedObjectNamespace == ns {
			out = append(out, ev)
		}
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, out)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func randomHex(bytesLen int) string {
	b := make([]byte, bytesLen)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
