package container

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	v1 "k8s.io/cri-api/pkg/apis/runtime/v1"
)

type fakeListRuntime struct {
	criRuntime
	sandboxErr error
}

func (f fakeListRuntime) ListContainers(context.Context, *v1.ContainerFilter) ([]*v1.Container, error) {
	return []*v1.Container{
		{Id: "created00000ffff", State: v1.ContainerState_CONTAINER_CREATED},
		{Id: "running00000ffff", State: v1.ContainerState_CONTAINER_RUNNING},
		{Id: "exited000000ffff", State: v1.ContainerState_CONTAINER_EXITED},
		{Id: "unknown00000ffff", State: v1.ContainerState_CONTAINER_UNKNOWN},
	}, nil
}

func (f fakeListRuntime) ListPodSandbox(context.Context, *v1.PodSandboxFilter) ([]*v1.PodSandbox, error) {
	return []*v1.PodSandbox{
		{Id: "sandboxready", State: v1.PodSandboxState_SANDBOX_READY},
		{Id: "sandboxnotrd", State: v1.PodSandboxState_SANDBOX_NOTREADY},
	}, f.sandboxErr
}

func TestLiveContainers(t *testing.T) {
	healthy := &criEngine{client: fakeListRuntime{}, runtime: typeContainerd.ToCTValue()}
	broken := &criEngine{client: fakeListRuntime{sandboxErr: errors.New("boom")}, runtime: typeContainerd.ToCTValue()}
	crio := &criEngine{client: fakeListRuntime{}, runtime: typeCrio.ToCTValue()}

	assert.ElementsMatch(t, []string{"created00000", "running00000", "unknown00000", "sandboxready", "sandboxnotrd"},
		LiveContainers(context.Background(), []Engine{healthy})[typeContainerd.ToCTValue()])

	// One failed engine keeps every container of its type, not of the others.
	for _, engines := range [][]Engine{{healthy, broken, crio}, {broken, healthy, crio}} {
		live := LiveContainers(context.Background(), engines)
		assert.NotContains(t, live, typeContainerd.ToCTValue())
		assert.Len(t, live[typeCrio.ToCTValue()], 5)
	}
}
