package container

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/falcosecurity/plugins/plugins/container/go-worker/pkg/event"
)

type stubCopyEngine struct {
	name, sock string
	containers map[string]string
}

func (e *stubCopyEngine) Name() string                                { return e.name }
func (e *stubCopyEngine) Sock() string                                { return e.sock }
func (e *stubCopyEngine) List(context.Context) ([]event.Event, error) { return nil, nil }
func (e *stubCopyEngine) Listen(context.Context, *sync.WaitGroup) (<-chan event.Event, error) {
	return nil, nil
}
func (e *stubCopyEngine) copy(context.Context) (Engine, error) { return e, nil }
func (e *stubCopyEngine) get(_ context.Context, id string) (*event.Event, error) {
	name, ok := e.containers[id]
	if !ok {
		return nil, nil
	}
	return &event.Event{Info: event.Info{Container: event.Container{ID: shortContainerID(id), Name: name}}, IsCreate: true}, nil
}

func TestFetcherAddEngineServesLookupsAndDeferred(t *testing.T) {
	fetchCh := make(chan string, 4)
	eng := NewFetcherEngine(context.Background(), fetchCh, nil, nil)
	f, ok := eng.(*fetcher)
	require.True(t, ok)
	f.retryBackoff = fastBackoff

	out := runFetcher(t, f)

	late := &stubCopyEngine{
		name: "cri",
		sock: "/run/k3s/containerd/containerd.sock",
		containers: map[string]string{
			"111111111111": "deferred-ctr",
			"222222222222": "ondemand-ctr",
		},
	}
	f.AddEngine(context.Background(), late, &DeferredContainers{
		Engine:     late,
		Containers: []ContainerRef{{ID: "111111111111"}},
	})

	ev := waitOnChannelOrTimeout(t, out)
	assert.Equal(t, "111111111111", ev.ID)
	assert.Equal(t, "deferred-ctr", ev.Name)

	fetchCh <- "222222222222"
	ev = waitOnChannelOrTimeout(t, out)
	assert.Equal(t, "222222222222", ev.ID)
	assert.Equal(t, "ondemand-ctr", ev.Name)
}

type trackedGetter struct {
	stubCopyEngine
	closed int
}

func (e *trackedGetter) Close() error {
	e.closed++
	return nil
}

func (e *trackedGetter) copy(context.Context) (Engine, error) { return e, nil }

func TestFetcherClosesAddedGetter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	f := NewFetcherEngine(ctx, make(chan string), nil, nil).(*fetcher)
	var wg sync.WaitGroup
	_, err := f.Listen(ctx, &wg)
	require.NoError(t, err)
	accepted := &trackedGetter{}
	f.AddEngine(ctx, accepted, nil)
	cancel()
	wg.Wait()
	require.Len(t, f.getters, 1)
	assert.Equal(t, 1, accepted.closed)

	late := &trackedGetter{}
	f.AddEngine(ctx, late, nil)
	assert.Equal(t, 1, late.closed)
}
