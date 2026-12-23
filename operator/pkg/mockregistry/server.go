package mockregistry

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
)

const (
	mediaTypeOCIIndex     = "application/vnd.oci.image.index.v1+json"
	mediaTypeOCIManifest  = "application/vnd.oci.image.manifest.v1+json"
	mediaTypeOCIConfig    = "application/vnd.oci.image.config.v1+json"
	mediaTypeOCILayerGzip = "application/vnd.oci.image.layer.v1.tar+gzip"
)

type MockFile struct {
	Path    string
	Content []byte
}

func TextFile(path, content string) MockFile {
	return MockFile{Path: path, Content: []byte(content)}
}

type manifestEntry struct {
	mediaType string
	data      []byte
}

// Server is an in-memory OCI Distribution v2 registry for tests and demos.
type Server struct {
	mu            sync.RWMutex
	manifests     map[string]manifestEntry
	blobs         map[string][]byte
	requireBearer bool
	validToken    string
	baseURL       string
	addr          string
	httpServer    *http.Server
	listener      net.Listener
}

func Start(requireBearer bool) (*Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Server{
		manifests:     make(map[string]manifestEntry),
		blobs:         make(map[string][]byte),
		requireBearer: requireBearer,
		validToken:    "kestrel-mock-token",
		addr:          ln.Addr().String(),
		baseURL:       "http://" + ln.Addr().String(),
		listener:      ln,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/token", s.handleToken)
	mux.HandleFunc("/v2/", s.handleV2)
	s.httpServer = &http.Server{Handler: mux}

	go func() {
		_ = s.httpServer.Serve(ln)
	}()
	return s, nil
}

func (s *Server) Close() error {
	return s.httpServer.Close()
}

func (s *Server) Addr() string {
	return s.addr
}

func (s *Server) RegistryHost() string {
	return s.addr
}

type descriptor struct {
	MediaType string    `json:"mediaType"`
	Digest    string    `json:"digest"`
	Size      int64     `json:"size"`
	Platform  *platform `json:"platform,omitempty"`
}

type platform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
}

type imageManifest struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType,omitempty"`
	Config        descriptor   `json:"config"`
	Layers        []descriptor `json:"layers"`
}

type imageIndex struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType,omitempty"`
	Manifests     []descriptor `json:"manifests"`
}

type containerConfig struct {
	Env        []string `json:"Env,omitempty"`
	Entrypoint []string `json:"Entrypoint,omitempty"`
	Cmd        []string `json:"Cmd,omitempty"`
}

type rootFS struct {
	Type    string   `json:"type"`
	DiffIDs []string `json:"diff_ids"`
}

type imageConfigFile struct {
	Architecture string           `json:"architecture"`
	OS           string           `json:"os"`
	Config       *containerConfig `json:"config,omitempty"`
	RootFS       rootFS           `json:"rootfs"`
}

func (s *Server) PublishImage(repo, tag string, entrypoint, env []string, layers [][]MockFile) (string, error) {
	var layerDescriptors []descriptor
	var diffIDs []string

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, files := range layers {
		tarBytes, gzBytes, err := buildLayerTarGz(files)
		if err != nil {
			return "", err
		}
		diffID := sha256Digest(tarBytes)
		gzDigest := sha256Digest(gzBytes)
		layerDescriptors = append(layerDescriptors, descriptor{
			MediaType: mediaTypeOCILayerGzip,
			Digest:    gzDigest,
			Size:      int64(len(gzBytes)),
		})
		diffIDs = append(diffIDs, diffID)
		s.blobs[gzDigest] = gzBytes
	}

	cfgFile := imageConfigFile{
		Architecture: runtime.GOARCH,
		OS:           "linux",
		Config: &containerConfig{
			Entrypoint: entrypoint,
			Env:        env,
		},
		RootFS: rootFS{
			Type:    "layers",
			DiffIDs: diffIDs,
		},
	}
	cfgBytes, err := json.Marshal(cfgFile)
	if err != nil {
		return "", err
	}
	cfgDigest := sha256Digest(cfgBytes)
	s.blobs[cfgDigest] = cfgBytes

	manifest := imageManifest{
		SchemaVersion: 2,
		MediaType:     mediaTypeOCIManifest,
		Config: descriptor{
			MediaType: mediaTypeOCIConfig,
			Digest:    cfgDigest,
			Size:      int64(len(cfgBytes)),
		},
		Layers: layerDescriptors,
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return "", err
	}
	manifestDigest := sha256Digest(manifestBytes)
	s.manifests[repo+":"+manifestDigest] = manifestEntry{
		mediaType: mediaTypeOCIManifest,
		data:      manifestBytes,
	}

	index := imageIndex{
		SchemaVersion: 2,
		MediaType:     mediaTypeOCIIndex,
		Manifests: []descriptor{
			{
				MediaType: mediaTypeOCIManifest,
				Digest:    manifestDigest,
				Size:      int64(len(manifestBytes)),
				Platform:  &platform{OS: "linux", Architecture: runtime.GOARCH},
			},
		},
	}
	indexBytes, err := json.Marshal(index)
	if err != nil {
		return "", err
	}
	s.manifests[repo+":"+tag] = manifestEntry{
		mediaType: mediaTypeOCIIndex,
		data:      indexBytes,
	}
	return manifestDigest, nil
}

func (s *Server) handleToken(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	token := s.validToken
	s.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"token": token})
}

func (s *Server) handleV2(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/v2/")

	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.requireBearer {
		expected := "Bearer " + s.validToken
		if r.Header.Get("Authorization") != expected {
			challenge := fmt.Sprintf("Bearer realm=\"%s/token\",service=\"kestrel-mock\",scope=\"repository:pull\"", s.baseURL)
			w.Header().Set("WWW-Authenticate", challenge)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("unauthorized"))
			return
		}
	}

	if repo, ref, ok := strings.Cut(path, "/manifests/"); ok {
		entry, found := s.manifests[repo+":"+ref]
		if !found {
			http.NotFound(w, r)
			return
		}
		digest := sha256Digest(entry.data)
		w.Header().Set("Content-Type", entry.mediaType)
		w.Header().Set("Docker-Content-Digest", digest)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(entry.data)
		return
	}

	if _, digest, ok := strings.Cut(path, "/blobs/"); ok {
		data, found := s.blobs[digest]
		if !found {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Docker-Content-Digest", digest)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
		return
	}

	http.NotFound(w, r)
}

func buildLayerTarGz(files []MockFile) ([]byte, []byte, error) {
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for _, f := range files {
		hdr := &tar.Header{
			Name: f.Path,
			Mode: 0o644,
			Size: int64(len(f.Content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, nil, err
		}
		if _, err := tw.Write(f.Content); err != nil {
			return nil, nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, nil, err
	}

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(tarBuf.Bytes()); err != nil {
		return nil, nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, nil, err
	}
	return tarBuf.Bytes(), gzBuf.Bytes(), nil
}

func sha256Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}
