package main

/*
#include <stdbool.h>
typedef const char cchar_t;
typedef void (*async_cb)(const char *json, bool added, bool initial_state);
void makeCallback(const char *json, bool added, bool initial_state, async_cb cb);
*/
import "C"

import (
	"context"
	"encoding/json"
	"github.com/falcosecurity/plugin-sdk-go/pkg/ptr"
	"github.com/falcosecurity/plugins/plugins/container/go-worker/pkg/config"
	"github.com/falcosecurity/plugins/plugins/container/go-worker/pkg/container"
	"runtime"
	"runtime/cgo"
	"sync"
	"unsafe"
)

type PluginCtx struct {
	wg           sync.WaitGroup
	ctxCancel    context.CancelFunc
	stringBuffer ptr.StringBuffer
	pinner       runtime.Pinner
	fetchCh      chan string
	ctx          context.Context
	engines      []container.Engine
	liveCh       chan string // result of the reconcile in flight
}

//export StartWorker
func StartWorker(cb C.async_cb, initCfg *C.cchar_t, enabledSocks **C.cchar_t) unsafe.Pointer {
	var (
		pluginCtx PluginCtx
		ctx       context.Context
	)
	const fetchChSize = 100
	ctx, pluginCtx.ctxCancel = context.WithCancel(context.Background())

	// See https://github.com/enobufs/go-calls-c-pointer/blob/master/counter_api.go
	goCb := func(containerJson string, added bool, initialState bool) {
		if containerJson == "" {
			return
		}
		// Go cannot call C-function pointers. Instead, use
		// a C-function to have it call the function pointer.
		pluginCtx.stringBuffer.Write(containerJson)
		cadded := C.bool(added)
		cinitialState := C.bool(initialState)
		cStr := (*C.char)(pluginCtx.stringBuffer.CharPtr())
		C.makeCallback(cStr, cadded, cinitialState, cb)
	}

	err := config.Load(ptr.GoString(unsafe.Pointer(initCfg)))
	if err != nil {
		return nil
	}

	generators, err := container.Generators()
	if err != nil {
		return nil
	}

	// Create the engines and deliver all pre-existing containers through
	// `goCb`. This runs synchronously on the caller's thread, hence bounded:
	// the containers not inspected in time are deferred to the fetcher.
	containerEngines, enabledEngines, deferred := bootstrapEngines(ctx, generators, goCb)

	pluginCtx.fetchCh = make(chan string, fetchChSize)
	pluginCtx.ctx = ctx
	pluginCtx.engines = containerEngines
	pluginCtx.liveCh = make(chan string, 1)

	// Always append the dummy engine that is required to
	// be able to fetch container infos on the fly given other enabled engines.
	// It also looks up the deferred containers in the background.
	containerEngines = append(containerEngines, container.NewFetcherEngine(ctx, pluginCtx.fetchCh, containerEngines, deferred))

	// Store json of attached sockets in `enabledSocks`
	bytes, _ := json.Marshal(enabledEngines)
	*enabledSocks = C.CString(string(bytes))

	// Start worker goroutine
	pluginCtx.wg.Add(1)
	go func() {
		defer pluginCtx.wg.Done()
		workerLoop(ctx, goCb, containerEngines, &pluginCtx.wg)
	}()
	h := cgo.NewHandle(&pluginCtx)
	pluginCtx.pinner.Pin(&h)
	return unsafe.Pointer(&h)
}

//export StopWorker
func StopWorker(pCtx unsafe.Pointer) {
	h := (*cgo.Handle)(pCtx)
	pluginCtx := h.Value().(*PluginCtx)

	pluginCtx.ctxCancel()
	pluginCtx.wg.Wait()
	pluginCtx.stringBuffer.Free()
	close(pluginCtx.fetchCh)
	pluginCtx.fetchCh = nil

	pluginCtx.pinner.Unpin()
	h.Delete()
}

// StartReconcile lists the live containers of the engines in the background,
// for ReconcileResult to return. The caller keeps one request in flight.
//
//export StartReconcile
func StartReconcile(pCtx unsafe.Pointer) {
	pluginCtx := (*cgo.Handle)(pCtx).Value().(*PluginCtx)
	pluginCtx.wg.Add(1)
	go func() {
		defer pluginCtx.wg.Done()
		bytes, _ := json.Marshal(container.LiveContainers(pluginCtx.ctx, pluginCtx.engines))
		pluginCtx.liveCh <- string(bytes)
	}()
}

// ReconcileResult returns, without blocking, nil while the listing runs, then
// its result once. The caller frees it.
//
//export ReconcileResult
func ReconcileResult(pCtx unsafe.Pointer) *C.char {
	pluginCtx := (*cgo.Handle)(pCtx).Value().(*PluginCtx)
	select {
	case result := <-pluginCtx.liveCh:
		return C.CString(result)
	default:
		return nil
	}
}

//export AskForContainerInfo
func AskForContainerInfo(pCtx unsafe.Pointer, containerId *C.cchar_t) bool {
	h := (*cgo.Handle)(pCtx)
	pluginCtx := h.Value().(*PluginCtx)

	containerID := C.GoString(containerId)
	if pluginCtx.fetchCh != nil {
		select {
		case pluginCtx.fetchCh <- containerID:
			return true
		default:
			return false
		}
	}
	// In case the fetch channel is nil a retry from falco
	// does not make sense, report the containerId as handled
	return true
}
