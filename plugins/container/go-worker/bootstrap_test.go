package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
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
	engines, sockets, deferred := bootstrapEngines(context.Background(), generators, func(json string, added, initialState bool) {
		assert.True(t, added)
		assert.True(t, initialState)
		delivered = append(delivered, json)
	})
	elapsed := time.Since(start)

	// The unresponsive engine is given up after the engine timeout, not
	// before, and not kept in the synchronous startup: its listing is
	// deferred to the background instead of being dropped for good.
	assert.GreaterOrEqual(t, elapsed, time.Second)
	assert.Less(t, elapsed, 5*time.Second)
	assert.Equal(t, []container.Engine{healthy}, engines)
	assert.Equal(t, map[string][]string{"docker": {"/var/run/docker.sock"}}, sockets)
	assert.Len(t, delivered, 2)
	require.Len(t, deferred, 1)
	assert.Same(t, unresponsive, deferred[0].Engine)
	assert.True(t, deferred[0].RetryList)
	assert.Empty(t, deferred[0].Containers)
	assert.Empty(t, deferred[0].Namespaces)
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
	engines, sockets, deferred := bootstrapEngines(ctx, []container.EngineGenerator{generatorOf(blocked)}, func(string, bool, bool) {
		t.Error("a container of an unlisted engine must not be published")
	})
	elapsed := time.Since(start)

	// The worker stopped, not the engine: it never got its timeout, so it is
	// kept like any engine failing to list, and not blamed for the stop.
	assert.Less(t, elapsed, 10*time.Second)
	assert.Equal(t, []container.Engine{blocked}, engines)
	assert.Equal(t, map[string][]string{"podman": {"/run/podman/podman.sock"}}, sockets)
	assert.Empty(t, deferred)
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
	engines, sockets, deferred := bootstrapEngines(context.Background(), []container.EngineGenerator{generatorOf(slow)}, func(json string, added, initialState bool) {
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
}

func TestBootstrapEnginesKeepsEngineFailingToList(t *testing.T) {
	failing := &listEngine{name: "containerd", socket: "/run/containerd/containerd.sock", err: errors.New("permission denied")}

	delivered := 0
	engines, sockets, deferred := bootstrapEngines(context.Background(), []container.EngineGenerator{generatorOf(failing)}, func(string, bool, bool) {
		delivered++
	})

	assert.Equal(t, []container.Engine{failing}, engines)
	assert.Equal(t, map[string][]string{"containerd": {"/run/containerd/containerd.sock"}}, sockets)
	assert.Zero(t, delivered)
	assert.Empty(t, deferred)
}

func TestBootstrapEnginesKeepsUnenumeratedNamespaces(t *testing.T) {
	setEngineTimeout(t, 1)
	slow := &listEngine{name: "containerd", socket: "/run/containerd/containerd.sock", notEnumerated: []string{"alpha", "beta"}}
	engines, _, deferred := bootstrapEngines(context.Background(), []container.EngineGenerator{generatorOf(slow)}, func(string, bool, bool) {
		t.Fatal("an unenumerated container must not be published at startup")
	})
	assert.Equal(t, []container.Engine{slow}, engines)
	require.Len(t, deferred, 1)
	assert.Same(t, slow, deferred[0].Engine)
	assert.Empty(t, deferred[0].Containers)
	assert.Equal(t, slow.notEnumerated, deferred[0].Namespaces)
}
