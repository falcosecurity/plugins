package main

/*
#include <stdbool.h>
#include <stdlib.h>
typedef void (*async_cb)(const char *json, bool added, bool initial_state);
extern void makeCallback(const char *json, bool added, bool initial_state, async_cb cb) {
	cb(json, added, initial_state);
}
*/
import "C"

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"reflect"
	"sync"
	"time"

	"github.com/falcosecurity/plugins/plugins/container/go-worker/pkg/config"
	"github.com/falcosecurity/plugins/plugins/container/go-worker/pkg/container"
	"github.com/falcosecurity/plugins/plugins/container/go-worker/pkg/event"
)

const ctxDoneIdx = 0

type asyncCb func(string, bool, bool)

// engineInitRetryBackoff paces background retries for engine generators that
// failed to connect (or whose socket was not present yet) at startup or reload.
// Retries stop once engineInitRetryMaxDuration elapses so stale or uninstalled
// default sockets are not polled forever.
var (
	engineInitRetryBackoff = []time.Duration{
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		30 * time.Second,
	}
	engineInitRetryMaxDuration = 5 * time.Minute
)

type recoveredEngine struct {
	engine     container.Engine
	containers []event.Event
	events     <-chan event.Event
}

// bootstrapEngines creates the engine of each generator and hands the
// containers it already knows about to cb, flagged as initial state.
// StartWorker runs it on the caller's thread, so no runtime socket may stall
// it: each engine gets at most the configured engine timeout to list its
// containers, and one that does not answer in time is logged and returned with
// the failed generators, for the worker to retry in the background.
// An engine that answers but does not finish inspecting its containers in
// time is kept: only the containers it did inspect are delivered, the others
// are returned as deferred, for the fetcher to look them up in the background
// once the worker runs. Delivering them with partial metadata would cache that
// metadata for good, since a cached container is never asked again.
// The generators receive the long-lived ctx unbounded on purpose, since an
// engine keeps it for its whole lifetime; they bound their own connection.
func bootstrapEngines(ctx context.Context, generators []container.EngineGenerator, cb asyncCb) ([]container.Engine, map[string][]string, []container.DeferredContainers, []container.EngineGenerator) {
	engines := make([]container.Engine, 0, len(generators))
	sockets := make(map[string][]string)
	var deferred []container.DeferredContainers
	var failed []container.EngineGenerator
	for _, generator := range generators {
		engine, err := generator(ctx)
		if err != nil {
			// Already logged by the generator; retry in the background while
			// the worker is running.
			if ctx.Err() == nil && !errors.Is(err, container.ErrEngineUnsupported) {
				failed = append(failed, generator)
			}
			continue
		}
		listCtx, cancel := container.WithEngineTimeout(ctx)
		containers, err := engine.List(listCtx)
		// Only the engine's own deadline counts as a timeout: a parent
		// cancellation is the worker stopping, not a slow engine.
		timedOut := listCtx.Err() == context.DeadlineExceeded
		cancel()
		logger := slog.With("engine", engine.Name(), "socket", engine.Sock())
		var incomplete *container.ListIncompleteError
		switch {
		case errors.As(err, &incomplete):
			logger.LogAttrs(ctx, slog.LevelWarn, "initial container listing interrupted: unfinished containers and namespaces will be recovered in the background, their events carry no metadata until then",
				slog.Duration("timeout", config.GetEngineTimeout()), slog.Int("inspected", len(containers)), slog.Int("not_inspected", len(incomplete.NotInspected)), slog.Int("namespaces_not_enumerated", len(incomplete.NotEnumerated)))
			deferred = append(deferred, container.DeferredContainers{Engine: engine, Containers: incomplete.NotInspected, Namespaces: incomplete.NotEnumerated})
		case err != nil && timedOut:
			logger.LogAttrs(ctx, slog.LevelWarn, "container engine did not answer within the engine timeout, will retry in background: its containers have no metadata until then",
				slog.Duration("timeout", config.GetEngineTimeout()), slog.Any("err", err))
			closeEngine(engine)
			failed = append(failed, generator)
			continue
		case err != nil && ctx.Err() != nil:
			logger.LogAttrs(ctx, slog.LevelWarn, "worker stopped during the initial container listing",
				slog.Any("err", err))
		case err != nil:
			logger.LogAttrs(ctx, slog.LevelWarn, "cannot list containers", slog.Any("err", err))
		}
		engines = append(engines, engine)
		sockets[engine.Name()] = append(sockets[engine.Name()], engine.Sock())
		// Deliver all pre-existing containers
		for _, ctr := range containers {
			cb(ctr.String(), true, true)
		}
	}
	return engines, sockets, deferred, failed
}

func closeEngine(engine container.Engine) {
	if c, ok := engine.(io.Closer); ok {
		_ = c.Close()
	}
}

type pendingGenerator struct {
	generator container.EngineGenerator
	socket    string
	err       error
}

// retryFailedGenerators retries engine generators that failed during initial
// bootstrap until they connect or ctx is cancelled. A positive maxDuration
// bounds the retries: the last attempt runs once it elapses. A recovered
// engine is handed to onEngineAdded, when set, and then to out.
func retryFailedGenerators(ctx context.Context, generators []container.EngineGenerator, backoff []time.Duration, maxDuration time.Duration, wg *sync.WaitGroup, onEngineAdded func(container.Engine, *container.DeferredContainers), out chan<- recoveredEngine) {
	if len(generators) == 0 || len(backoff) == 0 {
		return
	}
	pending := make([]pendingGenerator, len(generators))
	for i, generator := range generators {
		pending[i] = pendingGenerator{generator: generator}
	}
	deadline := time.Now().Add(maxDuration)
	nextDelay := func(delay time.Duration) time.Duration {
		if left := time.Until(deadline); maxDuration > 0 && left < delay {
			return max(left, 0)
		}
		return delay
	}
	step := 0
	timer := time.NewTimer(nextDelay(backoff[step]))
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		remaining := pending[:0]
		for _, p := range pending {
			if ctx.Err() != nil {
				return
			}
			engine, err := p.generator(ctx)
			if err != nil {
				if !errors.Is(err, container.ErrEngineUnsupported) {
					remaining = append(remaining, pendingGenerator{generator: p.generator, err: err})
				}
				continue
			}

			listCtx, cancel := container.WithEngineTimeout(ctx)
			containers, err := engine.List(listCtx)
			timedOut := listCtx.Err() == context.DeadlineExceeded
			cancel()

			logger := slog.With("engine", engine.Name(), "socket", engine.Sock())
			var def *container.DeferredContainers
			var incomplete *container.ListIncompleteError
			switch {
			case errors.As(err, &incomplete):
				logger.LogAttrs(ctx, slog.LevelWarn, "container listing interrupted after reconnect: unfinished containers and namespaces will be recovered in the background",
					slog.Duration("timeout", config.GetEngineTimeout()), slog.Int("inspected", len(containers)), slog.Int("not_inspected", len(incomplete.NotInspected)), slog.Int("namespaces_not_enumerated", len(incomplete.NotEnumerated)))
				def = &container.DeferredContainers{Engine: engine, Containers: incomplete.NotInspected, Namespaces: incomplete.NotEnumerated}
			case err != nil && timedOut:
				logger.LogAttrs(ctx, slog.LevelWarn, "container engine did not answer within the engine timeout on retry, will retry again",
					slog.Duration("timeout", config.GetEngineTimeout()), slog.Any("err", err))
				closeEngine(engine)
				remaining = append(remaining, pendingGenerator{generator: p.generator, socket: engine.Sock(), err: err})
				continue
			case err != nil && ctx.Err() != nil:
				closeEngine(engine)
				return
			case err != nil:
				logger.LogAttrs(ctx, slog.LevelWarn, "cannot list containers after reconnect", slog.Any("err", err))
			}

			events, err := engine.Listen(ctx, wg)
			if err != nil {
				closeEngine(engine)
				if ctx.Err() != nil {
					return
				}
				logger.LogAttrs(ctx, slog.LevelWarn, "cannot listen for container events after reconnect, will retry", slog.Any("err", err))
				remaining = append(remaining, pendingGenerator{generator: p.generator, socket: engine.Sock(), err: err})
				continue
			}

			logger.LogAttrs(ctx, slog.LevelInfo, "container engine connected on retry",
				slog.Int("containers", len(containers)))
			if onEngineAdded != nil {
				onEngineAdded(engine, def)
			}
			select {
			case out <- recoveredEngine{engine: engine, containers: containers, events: events}:
			case <-ctx.Done():
				closeEngine(engine)
				return
			}
		}

		pending = remaining
		if len(pending) == 0 {
			return
		}
		if maxDuration > 0 && !time.Now().Before(deadline) {
			for _, p := range pending {
				// Default sockets of runtimes that are not installed never
				// appear: only a socket that was there is worth a warning.
				level := slog.LevelWarn
				if errors.Is(p.err, fs.ErrNotExist) {
					level = slog.LevelDebug
				}
				attrs := []slog.Attr{slog.Duration("retried_for", maxDuration), slog.Any("err", p.err)}
				if p.socket != "" {
					attrs = append(attrs, slog.String("socket", p.socket))
				}
				slog.Default().LogAttrs(ctx, level, "giving up on container engine: its containers will have no metadata for the rest of this run", attrs...)
			}
			return
		}
		if step < len(backoff)-1 {
			step++
		}
		timer.Reset(nextDelay(backoff[step]))
	}
}

func workerLoop(ctx context.Context, cb asyncCb, containerEngines []container.Engine, wg *sync.WaitGroup) {
	workerLoopWithRetry(ctx, cb, containerEngines, nil, nil, wg)
}

func workerLoopWithRetry(ctx context.Context, cb asyncCb, containerEngines []container.Engine, retryGenerators []container.EngineGenerator, onEngineAdded func(container.Engine, *container.DeferredContainers), wg *sync.WaitGroup) {
	var evt event.Event

	// We need to use a reflect.SelectCase here since
	// we will need to select a variable number of channels
	cases := make([]reflect.SelectCase, 0)

	// Emplace back case for `ctx.Done` channel
	cases = append(cases, reflect.SelectCase{
		Dir:  reflect.SelectRecv,
		Chan: reflect.ValueOf(ctx.Done()),
	})

	recoveredIdx := -1
	if len(retryGenerators) > 0 {
		recoveredCh := make(chan recoveredEngine)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer close(recoveredCh)
			retryFailedGenerators(ctx, retryGenerators, engineInitRetryBackoff, engineInitRetryMaxDuration, wg, onEngineAdded, recoveredCh)
		}()
		recoveredIdx = len(cases)
		cases = append(cases, reflect.SelectCase{
			Dir:  reflect.SelectRecv,
			Chan: reflect.ValueOf(recoveredCh),
		})
	}

	// Emplace back cases for each container engine listener
	for _, engine := range containerEngines {
		defer closeEngine(engine)
		ch, err := engine.Listen(ctx, wg)
		if err != nil {
			continue
		}
		cases = append(cases, reflect.SelectCase{
			Dir:  reflect.SelectRecv,
			Chan: reflect.ValueOf(ch),
		})
	}

	for {
		chosen, val, recvOk := reflect.Select(cases)
		if chosen == ctxDoneIdx {
			// ctx.Done!
			return
		}
		if chosen == recoveredIdx {
			if !recvOk {
				cases = append(cases[:chosen], cases[chosen+1:]...)
				recoveredIdx = -1
				continue
			}
			re := val.Interface().(recoveredEngine)
			defer closeEngine(re.engine)
			for _, ctr := range re.containers {
				cb(ctr.String(), true, false)
			}
			cases = append(cases, reflect.SelectCase{
				Dir:  reflect.SelectRecv,
				Chan: reflect.ValueOf(re.events),
			})
			continue
		}
		if recvOk {
			evt, _ = val.Interface().(event.Event)
			cb(evt.String(), evt.IsCreate, false)
		} else {
			// Remove the stopped goroutine.
			cases = append(cases[:chosen], cases[chosen+1:]...)
		}
	}
}
