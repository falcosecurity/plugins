package container

import (
	"context"
	"log/slog"
	"net"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	v1 "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/falcosecurity/plugins/plugins/container/go-worker/pkg/event"
)

// nilStatusRuntime answers ContainerStatus with neither a status nor an error.
type nilStatusRuntime struct {
	v1.UnimplementedRuntimeServiceServer
}

func (nilStatusRuntime) Version(context.Context, *v1.VersionRequest) (*v1.VersionResponse, error) {
	return &v1.VersionResponse{Version: "0.1.0", RuntimeName: "containerd", RuntimeVersion: "0.1.0", RuntimeApiVersion: "v1"}, nil
}

func (nilStatusRuntime) ListContainers(context.Context, *v1.ListContainersRequest) (*v1.ListContainersResponse, error) {
	return &v1.ListContainersResponse{Containers: []*v1.Container{{Id: "abcdef0123456789", PodSandboxId: "pod"}}}, nil
}

func (nilStatusRuntime) ContainerStatus(context.Context, *v1.ContainerStatusRequest) (*v1.ContainerStatusResponse, error) {
	return &v1.ContainerStatusResponse{}, nil
}

func newNilStatusEngine(t *testing.T) *criEngine {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "cri.sock")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	server := grpc.NewServer()
	v1.RegisterRuntimeServiceServer(server, nilStatusRuntime{})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	engine, err := newCriEngine(context.Background(), slog.Default(), "unix://"+socket)
	require.NoError(t, err)
	return engine.(*criEngine)
}

func TestCRIGetNilContainerStatus(t *testing.T) {
	evt, err := newNilStatusEngine(t).get(context.Background(), "abcdef0123456789")
	assert.NoError(t, err)
	assert.Nil(t, evt)
}

func TestCRIAsyncEventNilContainerStatus(t *testing.T) {
	outCh := make(chan event.Event, 1)
	newNilStatusEngine(t).sendAsyncEvent(context.Background(), &v1.ContainerEventResponse{
		ContainerId:        "abcdef0123456789",
		ContainerEventType: v1.ContainerEventType_CONTAINER_CREATED_EVENT,
	}, outCh)
	require.Len(t, outCh, 1)
	evt := <-outCh
	assert.True(t, evt.IsCreate)
	assert.Equal(t, "abcdef0123456789", evt.Info.Container.FullID)
	assert.True(t, evt.Info.Container.IsPodSandbox)
}
