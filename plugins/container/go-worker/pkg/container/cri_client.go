package container

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	v1 "k8s.io/cri-api/pkg/apis/runtime/v1"
	"k8s.io/cri-client/pkg/util"
)

// criRuntime is the part of the CRI runtime service the engine uses.
// k8s.io/cri-api's internalapi.RuntimeService satisfies it too.
type criRuntime interface {
	Version(ctx context.Context, apiVersion string) (*v1.VersionResponse, error)
	ListContainers(ctx context.Context, filter *v1.ContainerFilter) ([]*v1.Container, error)
	ContainerStatus(ctx context.Context, containerID string, verbose bool) (*v1.ContainerStatusResponse, error)
	PodSandboxStatus(ctx context.Context, podSandboxID string, verbose bool) (*v1.PodSandboxStatusResponse, error)
	ListPodSandbox(ctx context.Context, filter *v1.PodSandboxFilter) ([]*v1.PodSandbox, error)
	ContainerStats(ctx context.Context, containerID string) (*v1.ContainerStats, error)
	GetContainerEvents(ctx context.Context, ch chan *v1.ContainerEventResponse, cb func(v1.RuntimeService_GetContainerEventsClient)) error
	Close() error
}

// Same connection settings as k8s.io/cri-client's NewRemoteRuntimeService.
const (
	criCallTimeout  = 5 * time.Second
	criMaxMsgSize   = 16 * 1024 * 1024
	criMinConnect   = 5 * time.Second
	criBackoffBase  = 100 * time.Millisecond
	criBackoffLimit = 3 * time.Second
)

// criClient talks CRI over a gRPC connection it owns. Unlike
// remote.NewRemoteRuntimeService, newCriClient closes that connection when
// the socket turns out not to serve the CRI v1 runtime API, and honors ctx.
//
// TODO: go back to remote.NewRemoteRuntimeService once the k8s.io/cri-client
// version we use closes its connection when validation fails
// (https://github.com/kubernetes/kubernetes/pull/144903). criRuntime stays
// private so that switch does not touch the rest of the engine.
type criClient struct {
	conn *grpc.ClientConn
	rt   v1.RuntimeServiceClient
}

func newCriClient(ctx context.Context, socket string) (*criClient, *v1.VersionResponse, error) {
	addr, dialer, err := util.GetAddressAndDialer(socket)
	if err != nil {
		return nil, nil, err
	}
	connParams := grpc.ConnectParams{Backoff: backoff.DefaultConfig, MinConnectTimeout: criMinConnect}
	connParams.Backoff.BaseDelay = criBackoffBase
	connParams.Backoff.MaxDelay = criBackoffLimit
	conn, err := grpc.NewClient("passthrough:///"+addr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithAuthority("localhost"),
		grpc.WithContextDialer(dialer),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(criMaxMsgSize)),
		grpc.WithConnectParams(connParams))
	if err != nil {
		return nil, nil, err
	}
	c := &criClient{conn: conn, rt: v1.NewRuntimeServiceClient(conn)}
	// Version caps the call at criCallTimeout; the engine timeout may be
	// shorter. The engine keeps ctx itself, so bound only this check.
	checkCtx, cancel := WithEngineTimeout(ctx)
	defer cancel()
	version, err := c.Version(checkCtx, "")
	if err != nil {
		_ = conn.Close()
		if status.Code(err) == codes.Unimplemented {
			err = fmt.Errorf("%w: %w", ErrEngineUnsupported, err)
		}
		return nil, nil, fmt.Errorf("validate CRI v1 runtime API for endpoint %q: %w", socket, err)
	}
	return c, version, nil
}

func (c *criClient) Close() error { return c.conn.Close() }

func (c *criClient) Version(ctx context.Context, apiVersion string) (*v1.VersionResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, criCallTimeout)
	defer cancel()
	resp, err := c.rt.Version(ctx, &v1.VersionRequest{Version: apiVersion})
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, f := range [][2]string{
		{"Version", resp.Version}, {"RuntimeName", resp.RuntimeName},
		{"RuntimeApiVersion", resp.RuntimeApiVersion}, {"RuntimeVersion", resp.RuntimeVersion},
	} {
		if f[1] == "" {
			missing = append(missing, f[0])
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("not all fields are set in VersionResponse (missing %s)", strings.Join(missing, ", "))
	}
	return resp, nil
}

func (c *criClient) ListContainers(ctx context.Context, filter *v1.ContainerFilter) ([]*v1.Container, error) {
	ctx, cancel := context.WithTimeout(ctx, criCallTimeout)
	defer cancel()
	resp, err := c.rt.ListContainers(ctx, &v1.ListContainersRequest{Filter: filter})
	if err != nil {
		return nil, err
	}
	return resp.Containers, nil
}

func (c *criClient) ContainerStatus(ctx context.Context, containerID string, verbose bool) (*v1.ContainerStatusResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, criCallTimeout)
	defer cancel()
	resp, err := c.rt.ContainerStatus(ctx, &v1.ContainerStatusRequest{ContainerId: containerID, Verbose: verbose})
	if err != nil {
		return nil, err
	}
	if s := resp.Status; s != nil {
		switch {
		case s.Id == "", s.Metadata == nil, s.Metadata.Name == "", s.CreatedAt == 0,
			s.Image == nil, s.Image.Image == "", s.ImageRef == "":
			return nil, errors.New("container status is missing required fields")
		}
	}
	return resp, nil
}

func (c *criClient) PodSandboxStatus(ctx context.Context, podSandboxID string, verbose bool) (*v1.PodSandboxStatusResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, criCallTimeout)
	defer cancel()
	resp, err := c.rt.PodSandboxStatus(ctx, &v1.PodSandboxStatusRequest{PodSandboxId: podSandboxID, Verbose: verbose})
	if err != nil {
		return nil, err
	}
	if s := resp.Status; s != nil {
		switch {
		case s.Id == "", s.Metadata == nil, s.Metadata.Name == "", s.Metadata.Namespace == "",
			s.Metadata.Uid == "", s.CreatedAt == 0:
			return nil, errors.New("pod sandbox status is missing required fields")
		}
	}
	return resp, nil
}

func (c *criClient) ListPodSandbox(ctx context.Context, filter *v1.PodSandboxFilter) ([]*v1.PodSandbox, error) {
	ctx, cancel := context.WithTimeout(ctx, criCallTimeout)
	defer cancel()
	resp, err := c.rt.ListPodSandbox(ctx, &v1.ListPodSandboxRequest{Filter: filter})
	if err != nil {
		return nil, err
	}
	return resp.Items, nil
}

func (c *criClient) ContainerStats(ctx context.Context, containerID string) (*v1.ContainerStats, error) {
	ctx, cancel := context.WithTimeout(ctx, criCallTimeout)
	defer cancel()
	resp, err := c.rt.ContainerStats(ctx, &v1.ContainerStatsRequest{ContainerId: containerID})
	if err != nil {
		return nil, err
	}
	return resp.GetStats(), nil
}

// GetContainerEvents streams events into ch until the stream or ctx ends,
// like cri-client: no call timeout, and a send to ch blocks.
func (c *criClient) GetContainerEvents(ctx context.Context, ch chan *v1.ContainerEventResponse, cb func(v1.RuntimeService_GetContainerEventsClient)) error {
	stream, err := c.rt.GetContainerEvents(ctx, &v1.GetEventsRequest{})
	if err != nil {
		return err
	}
	if cb != nil {
		cb(stream)
	}
	for {
		resp, err := stream.Recv()
		if err != nil {
			return err
		}
		if resp != nil {
			ch <- resp
		}
	}
}
