package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/falcosecurity/plugins/plugins/container/go-worker/pkg/config"
	"github.com/falcosecurity/plugins/plugins/container/go-worker/pkg/container"
	"github.com/falcosecurity/plugins/plugins/container/go-worker/pkg/event"
)

// listEngine is an Engine whose List returns canned events or an error, or
// blocks until the context is done when unresponsive.
type listEngine struct {
	name, socket string
	events       []event.Event
	err          error
	unresponsive bool
	// notInspected, when set, makes List wait for the context to be done and
	// return the events with a ListIncompleteError for these containers.
	notInspected  []container.ContainerRef
	notEnumerated []string
}

func (e *listEngine) Name() string { return e.name }

func (e *listEngine) Sock() string { return e.socket }

func (e *listEngine) List(ctx context.Context) ([]event.Event, error) {
	if e.unresponsive {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if len(e.notInspected) > 0 || len(e.notEnumerated) > 0 {
		<-ctx.Done()
		return e.events, &container.ListIncompleteError{NotInspected: e.notInspected, NotEnumerated: e.notEnumerated, Err: context.Cause(ctx)}
	}
	return e.events, e.err
}

func (e *listEngine) Listen(context.Context, *sync.WaitGroup) (<-chan event.Event, error) {
	return nil, errors.New("not implemented")
}

func generatorOf(engine container.Engine) container.EngineGenerator {
	return func(context.Context) (container.Engine, error) { return engine, nil }
}

// setEngineTimeout sets the engine timeout, in seconds, for the test duration.
func setEngineTimeout(t *testing.T, seconds int) {
	t.Helper()
	previous := config.Get().EngineTimeout
	require.NoError(t, config.Load(fmt.Sprintf(`{"engine_timeout": %d}`, seconds)))
	t.Cleanup(func() {
		require.NoError(t, config.Load(fmt.Sprintf(`{"engine_timeout": %d}`, previous)))
	})
}

func TestBootstrapEnginesSkipsUnresponsiveEngine(t *testing.T) {
	setEngineTimeout(t, 1)

	unresponsive := &listEngine{name: "podman", socket: "/run/podman/podman.sock", unresponsive: true}
	healthy := &listEngine{name: "docker", socket: "/var/run/docker.sock", events: []event.Event{
		{Info: event.Info{Container: event.Container{ID: "abc123abc123"}}, IsCreate: true},
		{Info: event.Info{Container: event.Container{ID: "def456def456"}}, IsCreate: true},
	}}
	generators := []container.EngineGenerator{
		generatorOf(unresponsive),
		func(context.Context) (container.Engine, error) { return nil, errors.New("connection refused") },
		generatorOf(healthy),
	}

	var delivered []string
	start := time.Now()
	engines, sockets, deferred, failed := bootstrapEngines(context.Background(), generators, func(json string, added, initialState bool) {
		assert.True(t, added)
		assert.True(t, initialState)
		delivered = append(delivered, json)
	})
	elapsed := time.Since(start)

	// The unresponsive engine is given up after the engine timeout, not before.
	assert.GreaterOrEqual(t, elapsed, time.Second)
	assert.Less(t, elapsed, 5*time.Second)
	assert.Equal(t, []container.Engine{healthy}, engines)
	assert.Equal(t, map[string][]string{"docker": {"/var/run/docker.sock"}}, sockets)
	assert.Len(t, delivered, 2)
	assert.Empty(t, deferred)
	// Both the unresponsive engine and the one failing to connect are retried.
	assert.Len(t, failed, 2)
}

func TestBootstrapEnginesDoesNotRetryUnsupportedEngine(t *testing.T) {
	unsupported := func(context.Context) (container.Engine, error) {
		return nil, fmt.Errorf("%w: unknown service runtime.v1.RuntimeService", container.ErrEngineUnsupported)
	}
	engines, _, _, failed := bootstrapEngines(context.Background(), []container.EngineGenerator{unsupported}, func(string, bool, bool) {
		t.Error("an unsupported engine has no containers")
	})
	assert.Empty(t, engines)
	assert.Empty(t, failed)
}

func TestBootstrapEnginesKeepsEngineWhenWorkerStops(t *testing.T) {
	// The engine timeout must never fire: only the worker stops the listing.
	setEngineTimeout(t, 60)

	blocked := &listEngine{name: "podman", socket: "/run/podman/podman.sock", unresponsive: true}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()

	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })

	start := time.Now()
	engines, sockets, deferred, failed := bootstrapEngines(ctx, []container.EngineGenerator{generatorOf(blocked)}, func(string, bool, bool) {
		t.Error("a container of an unlisted engine must not be published")
	})
	elapsed := time.Since(start)

	// The worker stopped, not the engine: it never got its timeout, so it is
	// kept like any engine failing to list, and not blamed for the stop.
	assert.Less(t, elapsed, 10*time.Second)
	assert.Equal(t, []container.Engine{blocked}, engines)
	assert.Equal(t, map[string][]string{"podman": {"/run/podman/podman.sock"}}, sockets)
	assert.Empty(t, deferred)
	assert.Empty(t, failed)
	assert.NotContains(t, logs.String(), "did not answer within the engine timeout")
	assert.Contains(t, logs.String(), "worker stopped during the initial container listing")
}

func TestBootstrapEnginesKeepsEngineWithIncompleteListing(t *testing.T) {
	setEngineTimeout(t, 1)

	notInspected := []container.ContainerRef{{ID: "def456def456"}, {ID: "0123456789ab"}, {ID: "fedcba987654"}, {ID: "aabbccddeeff"}}
	slow := &listEngine{name: "podman", socket: "/run/podman/podman.sock", events: []event.Event{
		{Info: event.Info{Container: event.Container{ID: "abc123abc123", Name: "inspected"}}, IsCreate: true},
	}, notInspected: notInspected}

	var delivered []string
	start := time.Now()
	engines, sockets, deferred, failed := bootstrapEngines(context.Background(), []container.EngineGenerator{generatorOf(slow)}, func(json string, added, initialState bool) {
		assert.True(t, added)
		assert.True(t, initialState)
		delivered = append(delivered, json)
	})
	elapsed := time.Since(start)

	// The engine answers, so it stays in use: the containers it inspected in
	// time are delivered, the others are deferred to the fetcher.
	assert.GreaterOrEqual(t, elapsed, time.Second)
	assert.Equal(t, []container.Engine{slow}, engines)
	assert.Equal(t, map[string][]string{"podman": {"/run/podman/podman.sock"}}, sockets)
	require.Len(t, delivered, 1)
	assert.Contains(t, delivered[0], "abc123abc123")
	require.Len(t, deferred, 1)
	assert.Same(t, slow, deferred[0].Engine)
	assert.Equal(t, notInspected, deferred[0].Containers)
	assert.Empty(t, failed)
}

func TestBootstrapEnginesKeepsEngineFailingToList(t *testing.T) {
	failing := &listEngine{name: "containerd", socket: "/run/containerd/containerd.sock", err: errors.New("permission denied")}

	delivered := 0
	engines, sockets, deferred, failed := bootstrapEngines(context.Background(), []container.EngineGenerator{generatorOf(failing)}, func(string, bool, bool) {
		delivered++
	})

	assert.Equal(t, []container.Engine{failing}, engines)
	assert.Equal(t, map[string][]string{"containerd": {"/run/containerd/containerd.sock"}}, sockets)
	assert.Zero(t, delivered)
	assert.Empty(t, deferred)
	assert.Empty(t, failed)
}

func TestBootstrapEnginesKeepsUnenumeratedNamespaces(t *testing.T) {
	setEngineTimeout(t, 1)
	slow := &listEngine{name: "containerd", socket: "/run/containerd/containerd.sock", notEnumerated: []string{"alpha", "beta"}}
	engines, _, deferred, failed := bootstrapEngines(context.Background(), []container.EngineGenerator{generatorOf(slow)}, func(string, bool, bool) {
		t.Fatal("an unenumerated container must not be published at startup")
	})
	assert.Equal(t, []container.Engine{slow}, engines)
	require.Len(t, deferred, 1)
	assert.Same(t, slow, deferred[0].Engine)
	assert.Empty(t, deferred[0].Containers)
	assert.Equal(t, slow.notEnumerated, deferred[0].Namespaces)
	assert.Empty(t, failed)
}

type listenListEngine struct {
	listEngine
	liveCh chan event.Event
}

func (e *listenListEngine) Listen(ctx context.Context, wg *sync.WaitGroup) (<-chan event.Event, error) {
	out := make(chan event.Event)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case evt, ok := <-e.liveCh:
				if !ok {
					return
				}
				select {
				case out <- evt:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

func setInitRetryBackoff(t *testing.T, backoff []time.Duration) {
	t.Helper()
	prev := engineInitRetryBackoff
	engineInitRetryBackoff = backoff
	t.Cleanup(func() { engineInitRetryBackoff = prev })
}

func TestWorkerLoopRetriesFailedGeneratorAndListens(t *testing.T) {
	setInitRetryBackoff(t, []time.Duration{10 * time.Millisecond, 10 * time.Millisecond})

	liveCh := make(chan event.Event, 1)
	delayed := &listenListEngine{
		listEngine: listEngine{
			name:   "cri",
			socket: "/run/k3s/containerd/containerd.sock",
			events: []event.Event{
				{Info: event.Info{Container: event.Container{ID: "aaa111aaa111"}}, IsCreate: true},
			},
		},
		liveCh: liveCh,
	}

	var attempts atomic.Int32
	flakyGen := func(context.Context) (container.Engine, error) {
		if attempts.Add(1) <= 2 {
			return nil, errors.New("connect: connection refused")
		}
		return delayed, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Initial bootstrap fails on attempt 1 and hands flakyGen to failed.
	engines, _, _, failed := bootstrapEngines(ctx, []container.EngineGenerator{flakyGen}, func(string, bool, bool) {
		t.Error("no container should be delivered on failed bootstrap")
	})
	require.Empty(t, engines)
	require.Len(t, failed, 1)

	gotEvents := make(chan string, 4)
	addedCh := make(chan container.Engine, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		workerLoopWithRetry(ctx, func(jsonEvt string, added, initialState bool) {
			assert.True(t, added)
			assert.False(t, initialState)
			gotEvents <- jsonEvt
		}, nil, failed, func(e container.Engine, d *container.DeferredContainers) {
			assert.Nil(t, d)
			addedCh <- e
		}, &wg)
	}()

	// Pre-existing container is delivered after retry succeeds.
	select {
	case ev := <-gotEvents:
		assert.Contains(t, ev, "aaa111aaa111")
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for recovered engine's listed container")
	}

	// Fetcher callback receives the recovered engine.
	select {
	case e := <-addedCh:
		assert.Same(t, delayed, e)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for onEngineAdded callback")
	}

	// Live events from the recovered engine's Listen() are also delivered.
	liveCh <- event.Event{Info: event.Info{Container: event.Container{ID: "bbb222bbb222"}}, IsCreate: true}
	select {
	case ev := <-gotEvents:
		assert.Contains(t, ev, "bbb222bbb222")
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for live event from recovered engine")
	}

	assert.Equal(t, int32(3), attempts.Load())
	cancel()
	wg.Wait()
}

func TestWorkerLoopStopsRetryingOnContextCancel(t *testing.T) {
	setInitRetryBackoff(t, []time.Duration{10 * time.Millisecond})

	alwaysFails := func(context.Context) (container.Engine, error) {
		return nil, errors.New("connect: connection refused")
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		workerLoopWithRetry(ctx, func(string, bool, bool) {}, nil, []container.EngineGenerator{alwaysFails}, nil, &wg)
	}()

	time.Sleep(35 * time.Millisecond)
	cancel()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("workerLoopWithRetry did not stop promptly on context cancellation")
	}
}

func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })
	return &logs
}

// runRetry runs retryFailedGenerators and fails the test unless it returns
// within a second.
func runRetry(t *testing.T, generators []container.EngineGenerator, backoff []time.Duration, maxDuration time.Duration, out chan recoveredEngine) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		retryFailedGenerators(context.Background(), generators, backoff, maxDuration, &sync.WaitGroup{}, nil, out)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("retryFailedGenerators did not stop after maxDuration")
	}
}

func TestRetryFailedGeneratorsStopsAfterMaxDuration(t *testing.T) {
	logs := captureLogs(t)
	var refused, missing atomic.Int32
	alwaysRefused := func(context.Context) (container.Engine, error) {
		refused.Add(1)
		return nil, errors.New("dial unix /run/k3s/containerd/containerd.sock: connect: connection refused")
	}
	neverPresent := func(context.Context) (container.Engine, error) {
		missing.Add(1)
		return nil, &fs.PathError{Op: "stat", Path: "/run/crio/crio.sock", Err: syscall.ENOENT}
	}

	out := make(chan recoveredEngine, 1)
	runRetry(t, []container.EngineGenerator{alwaysRefused, neverPresent}, []time.Duration{5 * time.Millisecond}, 25*time.Millisecond, out)

	// Attempts at 5, 10, 15, 20 and 25ms: the last one runs at the deadline.
	assert.GreaterOrEqual(t, refused.Load(), int32(1))
	assert.LessOrEqual(t, refused.Load(), int32(5))
	assert.Equal(t, refused.Load(), missing.Load())
	assert.Empty(t, out)
	assert.Contains(t, logs.String(), `level=WARN msg="giving up on container engine`)
	assert.Contains(t, logs.String(), `level=DEBUG msg="giving up on container engine`)
}

func TestRetryFailedGeneratorsDropsUnsupportedEngine(t *testing.T) {
	var attempts atomic.Int32
	unsupported := func(context.Context) (container.Engine, error) {
		attempts.Add(1)
		return nil, fmt.Errorf("%w: unknown service runtime.v1.RuntimeService", container.ErrEngineUnsupported)
	}

	out := make(chan recoveredEngine, 1)
	start := time.Now()
	runRetry(t, []container.EngineGenerator{unsupported}, []time.Duration{5 * time.Millisecond}, time.Minute, out)

	assert.Less(t, time.Since(start), time.Second)
	assert.Equal(t, int32(1), attempts.Load())
	assert.Empty(t, out)
}

type trackedListener struct {
	listEngine
	listenErr error
	closed    atomic.Int32
}

func (e *trackedListener) Close() error {
	e.closed.Add(1)
	return nil
}

func (e *trackedListener) Listen(context.Context, *sync.WaitGroup) (<-chan event.Event, error) {
	return make(chan event.Event), e.listenErr
}

func TestWorkerRetriesListenerBeforePublishingEngine(t *testing.T) {
	setInitRetryBackoff(t, []time.Duration{time.Millisecond})
	first := &trackedListener{listenErr: errors.New("temporarily unavailable")}
	second := &trackedListener{}
	attempts := 0
	gen := func(context.Context) (container.Engine, error) {
		attempts++
		if attempts == 1 {
			return first, nil
		}
		return second, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	added := make(chan container.Engine, 2)
	wg.Go(func() {
		workerLoopWithRetry(ctx, func(string, bool, bool) {}, nil, []container.EngineGenerator{gen},
			func(e container.Engine, _ *container.DeferredContainers) { added <- e }, &wg)
	})
	select {
	case e := <-added:
		require.Same(t, second, e)
	case <-time.After(2 * time.Second):
		t.Fatal("listener was not retried")
	}
	assert.Equal(t, int32(1), first.closed.Load())
	assert.Zero(t, second.closed.Load())
	cancel()
	wg.Wait()
	assert.Equal(t, int32(1), second.closed.Load())
}
