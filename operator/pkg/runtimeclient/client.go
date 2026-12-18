package runtimeclient

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/ajkw7/kestrel-oci/operator/pkg/runtimepb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// Client abstracts the Kestrel node runtime daemon (kestreld) over gRPC.
type Client interface {
	Health(ctx context.Context) (*runtimepb.HealthResponse, error)
	PullImage(ctx context.Context, req *runtimepb.PullImageRequest) (*runtimepb.StoredImageInfo, error)
	RunContainer(ctx context.Context, req *runtimepb.RunContainerRequest) (*runtimepb.ContainerState, error)
	StopContainer(ctx context.Context, id string, timeoutSecs uint64) (*runtimepb.ContainerState, error)
	DeleteContainer(ctx context.Context, id string, force bool) error
	ListContainers(ctx context.Context, includeStopped bool) ([]*runtimepb.ContainerState, error)
	InspectContainer(ctx context.Context, id string) (*runtimepb.ContainerState, error)
	ContainerLogs(ctx context.Context, id string) (string, error)
	ContainerStats(ctx context.Context, id string) (*runtimepb.ContainerStatsResponse, error)
	SimulateCrash(ctx context.Context, id string, exitCode int32) (*runtimepb.ContainerState, error)
	Close() error
}

// GRPCClient implements Client against a live kestreld gRPC server.
type GRPCClient struct {
	conn *grpc.ClientConn
	rpc  runtimepb.RuntimeServiceClient
}

// Dial connects to kestreld over Unix Domain Socket (unix:///path) or TCP (tcp://host:port or host:port).
func Dial(ctx context.Context, addr string) (*GRPCClient, error) {
	if addr == "" {
		return nil, fmt.Errorf("empty runtime address")
	}

	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	}

	target := addr
	if strings.HasPrefix(addr, "unix://") || strings.HasPrefix(addr, "unix:") {
		sockPath := strings.TrimPrefix(addr, "unix://")
		if sockPath == addr {
			sockPath = strings.TrimPrefix(addr, "unix:")
		}
		target = "passthrough:///unix"
		opts = append(opts, grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		}))
	} else {
		target = strings.TrimPrefix(addr, "tcp://")
	}

	conn, err := grpc.NewClient(target, opts...)
	if err != nil {
		return nil, fmt.Errorf("dial kestreld %q: %w", addr, err)
	}
	return &GRPCClient{
		conn: conn,
		rpc:  runtimepb.NewRuntimeServiceClient(conn),
	}, nil
}

func (c *GRPCClient) Health(ctx context.Context) (*runtimepb.HealthResponse, error) {
	return c.rpc.Health(ctx, &runtimepb.HealthRequest{})
}

func (c *GRPCClient) PullImage(ctx context.Context, req *runtimepb.PullImageRequest) (*runtimepb.StoredImageInfo, error) {
	resp, err := c.rpc.PullImage(ctx, req)
	if err != nil {
		return nil, err
	}
	return resp.GetImage(), nil
}

func (c *GRPCClient) RunContainer(ctx context.Context, req *runtimepb.RunContainerRequest) (*runtimepb.ContainerState, error) {
	resp, err := c.rpc.RunContainer(ctx, req)
	if err != nil {
		return nil, err
	}
	return resp.GetState(), nil
}

func (c *GRPCClient) StopContainer(ctx context.Context, id string, timeoutSecs uint64) (*runtimepb.ContainerState, error) {
	resp, err := c.rpc.StopContainer(ctx, &runtimepb.StopContainerRequest{Id: id, TimeoutSecs: timeoutSecs})
	if err != nil {
		return nil, err
	}
	return resp.GetState(), nil
}

func (c *GRPCClient) DeleteContainer(ctx context.Context, id string, force bool) error {
	_, err := c.rpc.DeleteContainer(ctx, &runtimepb.DeleteContainerRequest{Id: id, Force: force})
	return err
}

func (c *GRPCClient) ListContainers(ctx context.Context, includeStopped bool) ([]*runtimepb.ContainerState, error) {
	resp, err := c.rpc.ListContainers(ctx, &runtimepb.ListContainersRequest{IncludeStopped: includeStopped})
	if err != nil {
		return nil, err
	}
	return resp.GetContainers(), nil
}

func (c *GRPCClient) InspectContainer(ctx context.Context, id string) (*runtimepb.ContainerState, error) {
	resp, err := c.rpc.InspectContainer(ctx, &runtimepb.InspectContainerRequest{Id: id})
	if err != nil {
		return nil, err
	}
	return resp.GetState(), nil
}

func (c *GRPCClient) ContainerLogs(ctx context.Context, id string) (string, error) {
	resp, err := c.rpc.ContainerLogs(ctx, &runtimepb.ContainerLogsRequest{Id: id})
	if err != nil {
		return "", err
	}
	return resp.GetLogs(), nil
}

func (c *GRPCClient) ContainerStats(ctx context.Context, id string) (*runtimepb.ContainerStatsResponse, error) {
	return c.rpc.ContainerStats(ctx, &runtimepb.ContainerStatsRequest{Id: id})
}

func (c *GRPCClient) SimulateCrash(ctx context.Context, id string, exitCode int32) (*runtimepb.ContainerState, error) {
	resp, err := c.rpc.SimulateCrash(ctx, &runtimepb.SimulateCrashRequest{Id: id, ExitCode: exitCode})
	if err != nil {
		return nil, err
	}
	return resp.GetState(), nil
}

func (c *GRPCClient) Close() error {
	return c.conn.Close()
}
