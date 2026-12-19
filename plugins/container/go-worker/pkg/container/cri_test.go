package container

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	v1 "k8s.io/cri-api/pkg/apis/runtime/v1"
	remote "k8s.io/cri-client/pkg"
	"k8s.io/cri-client/pkg/fake"

	"github.com/falcosecurity/plugins/plugins/container/go-worker/pkg/config"
	"github.com/falcosecurity/plugins/plugins/container/go-worker/pkg/event"
)

func TestCRIInfoMap(t *testing.T) {
	jsonInfo := `
{
"sandboxID": "7c81e23f249ed06a6a804edcc89eb74e3c44e326257d8709db3a7a74bbbd2efb",
"pid": 0,
"removing": false,
"snapshotKey": "570b00d1f91393c91dfc131d7887f37def66902e360e63a7526e7c74fae53c0d",
"snapshotter": "overlayfs",
"runtimeType": "io.containerd.runc.v2",
"runtimeOptions": null,
"config": {
  "metadata": {
	"name": "test_container"
  },
  "image": {
	"image": "alpine:3.20.3"
  },
  "envs": [
	{
	  "key": "test",
	  "value": "container"
	}
  ],
  "labels": {
	"foo": "bar"
  },
  "linux": {
	"resources": {
	  "cpu_quota": 2000,
	  "cpuset_cpus": "1-3"
	},
	"security_context": {}
  }
},
"runtimeSpec": {
  "ociVersion": "1.1.0",
  "process": {
	"user": {
	  "uid": 0,
	  "gid": 0,
	  "additionalGids": [
		0,
		1,
		2,
		3,
		4,
		6,
		10,
		11,
		20,
		26,
		27
	  ]
	},
	"args": [
	  "/bin/sh"
	],
	"env": [
	  "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	  "HOSTNAME=federico.dipierro",
	  "test=container"
	],
	"cwd": "/",
	"capabilities": {
	  "bounding": [
		"CAP_CHOWN",
		"CAP_DAC_OVERRIDE",
		"CAP_FSETID",
		"CAP_FOWNER",
		"CAP_MKNOD",
		"CAP_NET_RAW",
		"CAP_SETGID",
		"CAP_SETUID",
		"CAP_SETFCAP",
		"CAP_SETPCAP",
		"CAP_NET_BIND_SERVICE",
		"CAP_SYS_CHROOT",
		"CAP_KILL",
		"CAP_AUDIT_WRITE"
	  ],
	  "effective": [
		"CAP_CHOWN",
		"CAP_DAC_OVERRIDE",
		"CAP_FSETID",
		"CAP_FOWNER",
		"CAP_MKNOD",
		"CAP_NET_RAW",
		"CAP_SETGID",
		"CAP_SETUID",
		"CAP_SETFCAP",
		"CAP_SETPCAP",
		"CAP_NET_BIND_SERVICE",
		"CAP_SYS_CHROOT",
		"CAP_KILL",
		"CAP_AUDIT_WRITE"
	  ],
	  "permitted": [
		"CAP_CHOWN",
		"CAP_DAC_OVERRIDE",
		"CAP_FSETID",
		"CAP_FOWNER",
		"CAP_MKNOD",
		"CAP_NET_RAW",
		"CAP_SETGID",
		"CAP_SETUID",
		"CAP_SETFCAP",
		"CAP_SETPCAP",
		"CAP_NET_BIND_SERVICE",
		"CAP_SYS_CHROOT",
		"CAP_KILL",
		"CAP_AUDIT_WRITE"
	  ]
	},
	"apparmorProfile": "cri-containerd.apparmor.d",
	"oomScoreAdj": 0
  },
  "root": {
	"path": "rootfs"
  },
  "mounts": [
	{
	  "destination": "/proc",
	  "type": "proc",
	  "source": "proc",
	  "options": [
		"nosuid",
		"noexec",
		"nodev"
	  ]
	},
	{
	  "destination": "/dev",
	  "type": "tmpfs",
	  "source": "tmpfs",
	  "options": [
		"nosuid",
		"strictatime",
		"mode=755",
		"size=65536k"
	  ]
	}
  ],
  "annotations": {
	"io.kubernetes.cri.container-name": "test_container",
	"io.kubernetes.cri.container-type": "container",
	"io.kubernetes.cri.image-name": "docker.io/library/alpine:3.20.3",
	"io.kubernetes.cri.sandbox-id": "7c81e23f249ed06a6a804edcc89eb74e3c44e326257d8709db3a7a74bbbd2efb",
	"io.kubernetes.cri.sandbox-name": "test",
	"io.kubernetes.cri.sandbox-namespace": "default",
	"io.kubernetes.cri.sandbox-uid": "04688d49-005b-46ec-a200-18ed04a954fb"
  },
  "linux": {
	"resources": {
	  "devices": [
		{
		  "allow": false,
		  "access": "rwm"
		}
	  ],
	  "memory": {},
	  "cpu": {
		"quota": 2000,
		"cpus": "1-3"
	  }
	},
	"cgroupsPath": "/k8s.io/570b00d1f91393c91dfc131d7887f37def66902e360e63a7526e7c74fae53c0d",
	"namespaces": [
	  {
		"type": "pid",
		"path": "/proc/293715/ns/pid"
	  },
	  {
		"type": "ipc",
		"path": "/proc/293715/ns/ipc"
	  }
	]
  }
}
}
`
	var ctrInfo criInfo
	err := json.Unmarshal([]byte(jsonInfo), &ctrInfo)
	assert.NoError(t, err)
}

func testCRIFake(t *testing.T, withFetcher bool) {
	endpoint, err := fake.GenerateEndpoint()
	require.NoError(t, err)

	fakeRuntime := fake.NewFakeRemoteRuntime()
	err = fakeRuntime.Start(endpoint)
	assert.NoError(t, err)
	t.Cleanup(func() {
		fakeRuntime.Stop()
	})

	engine, err := newCriEngine(context.Background(), slog.Default(), endpoint)
	assert.NoError(t, err)

	id := uuid.New()
	podSandboxConfig := &v1.PodSandboxConfig{
		Metadata: &v1.PodSandboxMetadata{
			Name:      "test_sandbox",
			Uid:       id.String(),
			Namespace: "default",
			Attempt:   0,
		},
	}
	_, err = fakeRuntime.RunPodSandbox(context.Background(), &v1.RunPodSandboxRequest{
		Config: podSandboxConfig,
	})
	assert.NoError(t, err)

	ctr, err := fakeRuntime.CreateContainer(context.Background(), &v1.CreateContainerRequest{
		Config: &v1.ContainerConfig{
			Metadata: &v1.ContainerMetadata{
				Name:    "test_container",
				Attempt: 0,
			},
			Image: &v1.ImageSpec{
				Image: "alpine:3.20.3",
			},
			Labels: map[string]string{"foo": "bar"},
			Envs: []*v1.KeyValue{{
				Key:   "test",
				Value: "container",
			}},
			// These won't get set by the fake implementation of cri
			Linux: &v1.LinuxContainerConfig{
				Resources: &v1.LinuxContainerResources{
					CpuQuota:   2,
					CpusetCpus: "1-3",
				},
				SecurityContext: &v1.LinuxContainerSecurityContext{
					Privileged: true,
				},
			},
		},
		PodSandboxId: "test_sandbox",
	})
	assert.NoError(t, err)

	expectedEvent := event.Event{
		Info: event.Info{
			Container: event.Container{
				Type:             typeCri.ToCTValue(),
				ID:               "test_sandbox",
				Name:             "test_container",
				Image:            "alpine:3.20.3",
				ImageDigest:      "",
				ImageID:          "",
				ImageRepo:        "alpine",
				ImageTag:         "3.20.3",
				User:             "0",
				CPUPeriod:        defaultCpuPeriod,
				CPUQuota:         0,
				CPUShares:        defaultCpuShares,
				CPUSetCPUCount:   0,
				Env:              nil, // not returned in fake mode
				FullID:           "test_sandbox_test_container_0",
				Labels:           map[string]string{"foo": "bar", "io.kubernetes.sandbox.id": "test_sandbox_test_container_0"},
				PodSandboxID:     "test_sandbox_test_container_0",
				Privileged:       false,
				PodSandboxLabels: map[string]string{},
				Mounts:           []event.Mount{},
				Size:             -1,
			}},
		IsCreate: true,
	}

	if withFetcher {
		// FakeRuntimeService ListContainers wants the fullID:
		// https://github.com/kubernetes/cri-api/blob/master/pkg/apis/testing/fake_runtime_service.go#L469
		testFetcher(t, engine, expectedEvent.FullID, expectedEvent)
		_, err = fakeRuntime.RemoveContainer(context.Background(), &v1.RemoveContainerRequest{ContainerId: ctr.ContainerId})
		assert.NoError(t, err)
		return
	}

	events, err := engine.List(context.Background())
	assert.NoError(t, err)
	// We don't have this before creation
	found := false
	for _, evt := range events {
		if evt.FullID == ctr.ContainerId {
			found = true
			// We don't have this before creation
			expectedEvent.CreatedTime = evt.CreatedTime
			assert.Equal(t, expectedEvent, evt)
		}
	}
	assert.True(t, found)

	// fakeruntime.GetContainerEvents() returns nil. Cannot be tested.
}

func TestCRIFake(t *testing.T) {
	testCRIFake(t, false)
}

func testCRI(t *testing.T, withFetcher bool) {
	const criSocket = "/run/containerd/containerd.sock"
	client, err := remote.NewRemoteRuntimeService(criSocket, 5*time.Second, nil, nil)
	if err != nil {
		t.Skip("Socket "+criSocket+" mandatory to run cri tests:", err.Error())
	}

	engine, err := newCriEngine(context.Background(), slog.Default(), criSocket)
	assert.NoError(t, err)

	id := uuid.New()
	podSandboxConfig := &v1.PodSandboxConfig{
		Metadata: &v1.PodSandboxMetadata{
			Name:      "test",
			Uid:       id.String(),
			Namespace: "default",
			Attempt:   0,
		},
	}
	sandboxName, err := client.RunPodSandbox(context.Background(), podSandboxConfig, "")
	assert.NoError(t, err)

	// Pull image
	imageClient, err := remote.NewRemoteImageService(criSocket, 20*time.Second, nil, nil)
	assert.NoError(t, err)
	imageSpec := &v1.ImageSpec{
		Image: "alpine:3.20.3",
	}
	if _, err = imageClient.ImageStatus(context.Background(), imageSpec, false); err != nil {
		_, err = imageClient.PullImage(context.Background(), imageSpec, nil, podSandboxConfig)
		assert.NoError(t, err)
	}

	ctr, err := client.CreateContainer(context.Background(), sandboxName, &v1.ContainerConfig{
		Metadata: &v1.ContainerMetadata{
			Name:    "test_container",
			Attempt: 0,
		},
		Image: &v1.ImageSpec{
			Image: "alpine:3.20.3",
		},
		Labels: map[string]string{"foo": "bar"},
		Envs: []*v1.KeyValue{{
			Key:   "test",
			Value: "container",
		}},
		Linux: &v1.LinuxContainerConfig{
			Resources: &v1.LinuxContainerResources{
				CpuQuota:   2000,
				CpusetCpus: "1-3",
			},
			SecurityContext: &v1.LinuxContainerSecurityContext{
				Privileged: false,
			},
		},
	}, podSandboxConfig)
	assert.NoError(t, err)

	expectedEvent := event.Event{
		Info: event.Info{
			Container: event.Container{
				Type:             typeContainerd.ToCTValue(),
				ID:               shortContainerID(ctr),
				Name:             "test_container",
				Image:            "docker.io/library/alpine:3.20.3",
				ImageDigest:      "sha256:1e42bbe2508154c9126d48c2b8a75420c3544343bf86fd041fb7527e017a4b4a",
				ImageID:          "3.20.3",
				ImageRepo:        "docker.io/library/alpine",
				ImageTag:         "3.20.3",
				User:             "0",
				CPUPeriod:        defaultCpuPeriod,
				CPUQuota:         2000,
				CPUShares:        defaultCpuShares,
				CPUSetCPUCount:   3,
				Env:              []string{"test=container"},
				FullID:           ctr,
				Labels:           map[string]string{"foo": "bar", "io.kubernetes.sandbox.id": sandboxName, "io.kubernetes.pod.name": "test", "io.kubernetes.pod.namespace": "default", "io.kubernetes.pod.uid": id.String()},
				PodSandboxID:     sandboxName,
				Privileged:       false,
				PodSandboxLabels: map[string]string{},
				Mounts:           []event.Mount{},
				IsPodSandbox:     true,
				Size:             -1,
			}},
		IsCreate: true,
	}

	if withFetcher {
		// RuntimeService wants the short ID:
		// https://github.com/cri-o/cri-o/blob/592e805f2423ba55054a16d3a7cc66499e2c0dac/server/container_list.go#L41
		testFetcher(t, engine, expectedEvent.ID, expectedEvent)

		err = client.RemoveContainer(context.Background(), "test_sandbox_test_container_0")
		assert.NoError(t, err)

		err = client.RemovePodSandbox(context.Background(), sandboxName)
		assert.NoError(t, err)
		return
	}

	events, err := engine.List(context.Background())
	assert.NoError(t, err)
	found := false
	for _, evt := range events {
		if evt.FullID == ctr {
			found = true
			// We don't have these before creation
			expectedEvent.CreatedTime = evt.CreatedTime
			expectedEvent.Ip = evt.Ip
			assert.Equal(t, expectedEvent, evt)
		}
	}
	assert.True(t, found)

	// Now try the listen API
	wg := sync.WaitGroup{}
	cancelCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})

	listCh, err := engine.Listen(cancelCtx, &wg)

	err = client.RemoveContainer(context.Background(), "test_sandbox_test_container_0")
	assert.NoError(t, err)

	err = client.RemovePodSandbox(context.Background(), sandboxName)
	assert.NoError(t, err)

	// receive the "remove" event
	expectedEvent = event.Event{
		Info: event.Info{
			Container: event.Container{
				Type:        typeContainerd.ToCTValue(),
				ID:          ctr[:shortIDLength],
				FullID:      ctr,
				CreatedTime: expectedEvent.CreatedTime,
			}},
		IsCreate: false,
	}
	for {
		select {
		case evt := <-listCh:
			if evt.IsCreate == false {
				assert.Equal(t, expectedEvent, evt)
				return
			}
		case <-time.After(5 * time.Second):
			t.Error("timed out waiting for channel")
			return
		}
	}
}

func TestCRI(t *testing.T) {
	testCRI(t, false)
}

// mockRuntimeService wraps a RuntimeService and allows injecting events into GetContainerEvents
type mockRuntimeService struct {
	criRuntime
	eventsToSend []*v1.ContainerEventResponse
}

func (m *mockRuntimeService) GetContainerEvents(ctx context.Context, containerEventsCh chan *v1.ContainerEventResponse, callback func(v1.RuntimeService_GetContainerEventsClient)) error {
	for _, evt := range m.eventsToSend {
		select {
		case containerEventsCh <- evt:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func TestCRIListen(t *testing.T) {
	endpoint, err := fake.GenerateEndpoint()
	require.NoError(t, err)

	fakeRuntime := fake.NewFakeRemoteRuntime()
	err = fakeRuntime.Start(endpoint)
	assert.NoError(t, err)
	t.Cleanup(func() {
		fakeRuntime.Stop()
	})

	// Create engine with fake runtime
	engine, err := newCriEngine(context.Background(), slog.Default(), endpoint)
	assert.NoError(t, err)
	criEngine := engine.(*criEngine)

	// Create a test container to get a valid container ID
	id := uuid.New()
	podSandboxConfig := &v1.PodSandboxConfig{
		Metadata: &v1.PodSandboxMetadata{
			Name:      "test_sandbox",
			Uid:       id.String(),
			Namespace: "default",
			Attempt:   0,
		},
	}
	sandboxResp, err := fakeRuntime.RunPodSandbox(context.Background(), &v1.RunPodSandboxRequest{
		Config: podSandboxConfig,
	})
	assert.NoError(t, err)

	ctr, err := fakeRuntime.CreateContainer(context.Background(), &v1.CreateContainerRequest{
		Config: &v1.ContainerConfig{
			Metadata: &v1.ContainerMetadata{
				Name:    "test_container",
				Attempt: 0,
			},
			Image: &v1.ImageSpec{
				Image: "alpine:3.20.3",
			},
		},
		PodSandboxId: sandboxResp.PodSandboxId,
	})
	assert.NoError(t, err)

	containerID := ctr.ContainerId

	tests := []struct {
		name          string
		eventType     v1.ContainerEventType
		hooks         byte
		expectEvent   bool
		validateEvent func(t *testing.T, evt event.Event, containerID string)
	}{
		{
			name:        "filters_container_stopped_events",
			eventType:   v1.ContainerEventType_CONTAINER_STOPPED_EVENT,
			hooks:       config.HookCreate | config.HookStart | config.HookRemove,
			expectEvent: false,
		},
		{
			name:        "processes_container_created_events",
			eventType:   v1.ContainerEventType_CONTAINER_CREATED_EVENT,
			hooks:       config.HookCreate | config.HookStart | config.HookRemove,
			expectEvent: true,
			validateEvent: func(t *testing.T, evt event.Event, containerID string) {
				assert.Equal(t, containerID, evt.Info.Container.FullID)
				assert.True(t, evt.IsCreate)
			},
		},
		{
			name:        "processes_container_started_events",
			eventType:   v1.ContainerEventType_CONTAINER_STARTED_EVENT,
			hooks:       config.HookCreate | config.HookStart | config.HookRemove,
			expectEvent: true,
			validateEvent: func(t *testing.T, evt event.Event, containerID string) {
				assert.Equal(t, containerID, evt.Info.Container.FullID)
				assert.True(t, evt.IsCreate)
			},
		},
		{
			name:        "processes_container_deleted_events",
			eventType:   v1.ContainerEventType_CONTAINER_DELETED_EVENT,
			hooks:       config.HookCreate | config.HookStart | config.HookRemove,
			expectEvent: true,
			validateEvent: func(t *testing.T, evt event.Event, containerID string) {
				assert.Equal(t, containerID, evt.Info.Container.FullID)
				assert.False(t, evt.IsCreate)
			},
		},
		{
			name:        "respects_hook_configuration",
			eventType:   v1.ContainerEventType_CONTAINER_CREATED_EVENT,
			hooks:       config.HookStart | config.HookRemove, // HookCreate disabled
			expectEvent: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Set hook configuration for this test
			config.Load(fmt.Sprintf(`{"hooks": %d}`, tt.hooks))

			mockClient := &mockRuntimeService{
				criRuntime: criEngine.client,
				eventsToSend: []*v1.ContainerEventResponse{{
					ContainerId:        containerID,
					ContainerEventType: tt.eventType,
					CreatedAt:          time.Now().UnixNano(),
				}},
			}
			criEngine.client = mockClient

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			wg := sync.WaitGroup{}
			outCh, err := criEngine.Listen(ctx, &wg)
			assert.NoError(t, err)

			if tt.expectEvent {
				// Verify an event was produced
				select {
				case evt, ok := <-outCh:
					if !ok {
						t.Error("Channel closed unexpectedly")
						return
					}
					if evt.Info.Container.FullID == "" {
						t.Error("Received zero-value event")
						return
					}
					if tt.validateEvent != nil {
						tt.validateEvent(t, evt, containerID)
					}
				case <-time.After(1 * time.Second):
					t.Error("Timeout waiting for event")
				}
			} else {
				// Verify no event was produced
				select {
				case evt, ok := <-outCh:
					if ok && evt.Info.Container.FullID != "" {
						t.Errorf("Unexpected event produced: %+v", evt)
					}
					// If !ok, channel was closed (expected) or zero-value from closed channel
				case <-time.After(1 * time.Second):
					// Expected: no event should be produced
				}
			}

			cancel()
			wg.Wait()
		})
	}
}

type shutdownRuntimeService struct {
	criRuntime
	inspecting   chan struct{}
	release      chan struct{}
	queued       chan struct{}
	finished     chan struct{}
	finishedOnce sync.Once
	sourceError  error
	queueNext    bool
}

func (s *shutdownRuntimeService) GetContainerEvents(ctx context.Context, out chan *v1.ContainerEventResponse, _ func(v1.RuntimeService_GetContainerEventsClient)) error {
	defer s.finishedOnce.Do(func() { close(s.finished) })
	if s.sourceError != nil {
		return s.sourceError
	}
	evt := &v1.ContainerEventResponse{ContainerId: strings.Repeat("b", 64), ContainerEventType: v1.ContainerEventType_CONTAINER_CREATED_EVENT}
	// Match cri-client: once Recv returns an event, its channel send does not
	// select on ctx.Done. Cancellation alone cannot release the producer.
	out <- evt
	if s.queueNext {
		close(s.queued)
		out <- evt
	}
	<-ctx.Done()
	return ctx.Err()
}

func (s *shutdownRuntimeService) ContainerStatus(ctx context.Context, _ string, _ bool) (*v1.ContainerStatusResponse, error) {
	select {
	case <-s.inspecting:
	default:
		close(s.inspecting)
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.release:
		return nil, errors.New("container already removed")
	}
}

func TestCRIListenShutdown(t *testing.T) {
	for _, tc := range []struct {
		name               string
		receive, queueNext bool
	}{
		{name: "delivered_fallback", receive: true},
		{name: "cancel_during_inspection"},
		{name: "cancel_with_pending_source_send", queueNext: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config.Load(`{"hooks":7}`)
			s := &shutdownRuntimeService{inspecting: make(chan struct{}), release: make(chan struct{}), queued: make(chan struct{}), finished: make(chan struct{}), queueNext: tc.queueNext}
			engine := &criEngine{client: s, logger: slog.Default(), runtime: typeCri.ToCTValue()}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var wg sync.WaitGroup
			out, err := engine.Listen(ctx, &wg)
			require.NoError(t, err)
			// Rescue a broken implementation after the assertion, so a failing
			// regression does not leave a producer blocked for the rest of the suite.
			t.Cleanup(func() {
				cancel()
				go func() {
					for range out {
					}
				}()
			})
			select {
			case <-s.inspecting:
			case <-time.After(5 * time.Second):
				t.Fatal("metadata request not started")
			}
			if tc.queueNext {
				select {
				case <-s.queued:
				case <-time.After(5 * time.Second):
					t.Fatal("second source event not queued")
				}
			}
			if tc.receive {
				close(s.release)
				evt := waitOnChannelOrTimeout(t, out)
				require.True(t, evt.IsCreate)
				require.Equal(t, strings.Repeat("b", 64), evt.FullID)
				require.True(t, evt.IsPodSandbox)
			}
			cancel()
			done := make(chan struct{})
			go func() { wg.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("listener did not stop without an event receiver")
			}
			select {
			case <-s.finished:
			default:
				t.Fatal("upstream producer still running")
			}
		})
	}
}

func TestCRIListenInitialErrorStopsProducer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		errUnavailable := errors.New("event stream unavailable")
		s := &shutdownRuntimeService{sourceError: errUnavailable, finished: make(chan struct{})}
		engine := &criEngine{client: s, logger: slog.Default()}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var wg sync.WaitGroup
		out, err := engine.Listen(ctx, &wg)
		require.ErrorIs(t, err, errUnavailable)
		require.Nil(t, out)
		require.NoError(t, ctx.Err(), "failure cleanup must not cancel the caller")
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("failed listener left its producer retrying")
		}
	})
}

// restartingRuntimeService serves one batch of events per call to
// GetContainerEvents, then ends the stream the way a runtime restart does.
type restartingRuntimeService struct {
	criRuntime
	mu     sync.Mutex
	rounds [][]*v1.ContainerEventResponse
	calls  int
}

func (r *restartingRuntimeService) GetContainerEvents(ctx context.Context, containerEventsCh chan *v1.ContainerEventResponse, _ func(v1.RuntimeService_GetContainerEventsClient)) error {
	r.mu.Lock()
	call := r.calls
	r.calls++
	var events []*v1.ContainerEventResponse
	if call < len(r.rounds) {
		events = r.rounds[call]
	}
	r.mu.Unlock()

	for _, evt := range events {
		select {
		case containerEventsCh <- evt:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if call == 0 {
		return errors.New("rpc error: code = Unavailable desc = error reading from server: EOF")
	}
	<-ctx.Done()
	return ctx.Err()
}

func TestCRIListenResubscribes(t *testing.T) {
	endpoint, err := fake.GenerateEndpoint()
	require.NoError(t, err)

	fakeRuntime := fake.NewFakeRemoteRuntime()
	require.NoError(t, fakeRuntime.Start(endpoint))
	t.Cleanup(fakeRuntime.Stop)

	engine, err := newCriEngine(context.Background(), slog.Default(), endpoint)
	require.NoError(t, err)
	criEngine := engine.(*criEngine)

	config.Load(fmt.Sprintf(`{"hooks": %d}`, config.HookCreate|config.HookStart|config.HookRemove))

	// Keep the test from waiting out the production backoff.
	origMin, origMax := minResubscribeBackoff, maxResubscribeBackoff
	minResubscribeBackoff, maxResubscribeBackoff = time.Millisecond, time.Millisecond
	t.Cleanup(func() {
		minResubscribeBackoff, maxResubscribeBackoff = origMin, origMax
	})

	before, after := containerFor(t, fakeRuntime, "before_restart"), containerFor(t, fakeRuntime, "after_restart")
	criEngine.client = &restartingRuntimeService{
		criRuntime: criEngine.client,
		rounds: [][]*v1.ContainerEventResponse{
			{{ContainerId: before, ContainerEventType: v1.ContainerEventType_CONTAINER_CREATED_EVENT, CreatedAt: time.Now().UnixNano()}},
			{{ContainerId: after, ContainerEventType: v1.ContainerEventType_CONTAINER_CREATED_EVENT, CreatedAt: time.Now().UnixNano()}},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wg := sync.WaitGroup{}
	outCh, err := criEngine.Listen(ctx, &wg)
	require.NoError(t, err)

	for _, want := range []string{before, after} {
		select {
		case evt, ok := <-outCh:
			require.True(t, ok, "event channel closed instead of resubscribing after the stream ended")
			assert.Equal(t, want, evt.Info.Container.FullID)
		case <-time.After(5 * time.Second):
			t.Fatalf("timeout waiting for the event for container %s", want)
		}
	}

	cancel()
	wg.Wait()
}

// stallingRuntimeService wraps a RuntimeService and hangs the status request
// at index stallAt, in call order, until its context is done.
type stallingRuntimeService struct {
	criRuntime
	stallAt int
	calls   atomic.Int32
}

func (s *stallingRuntimeService) ContainerStatus(ctx context.Context, containerID string, verbose bool) (*v1.ContainerStatusResponse, error) {
	if int(s.calls.Add(1)) == s.stallAt+1 {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return s.criRuntime.ContainerStatus(ctx, containerID, verbose)
}

func TestCRIListStopsInspectingOnceTheContextIsDone(t *testing.T) {
	endpoint, err := fake.GenerateEndpoint()
	require.NoError(t, err)
	fakeRuntime := fake.NewFakeRemoteRuntime()
	require.NoError(t, fakeRuntime.Start(endpoint))
	t.Cleanup(fakeRuntime.Stop)

	engine, err := newCriEngine(context.Background(), slog.Default(), endpoint)
	require.NoError(t, err)
	criEngine := engine.(*criEngine)
	ids := make(map[string]bool)
	for i := 0; i < 6; i++ {
		ids[shortContainerID(containerFor(t, fakeRuntime, fmt.Sprintf("ctr%d", i)))] = true
	}
	// Six containers, the third status request never answers: with a 200ms
	// deadline the listing returns the two containers inspected so far, with
	// their whole metadata, and leaves the other four to the background lookups.
	stalling := &stallingRuntimeService{criRuntime: criEngine.client, stallAt: 2}
	criEngine.client = stalling

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	evts, err := engine.List(ctx)

	var incomplete *ListIncompleteError
	require.ErrorAs(t, err, &incomplete)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	require.Len(t, evts, 2)
	for _, evt := range evts {
		assert.NotEmpty(t, evt.Name, "a container returned without its status")
		assert.True(t, ids[evt.ID], "unknown container %q returned", evt.ID)
		delete(ids, evt.ID)
	}
	// The containers left retain their full runtime IDs for background lookups.
	require.Len(t, incomplete.NotInspected, 4)
	for _, ref := range incomplete.NotInspected {
		id := shortContainerID(ref.ID)
		assert.True(t, ids[id], "container %q reported as not inspected was returned or never existed", id)
		delete(ids, id)
	}
	// The containers left are not inspected at all.
	assert.EqualValues(t, 3, stalling.calls.Load())
}

func containerFor(t *testing.T, fakeRuntime *fake.RemoteRuntime, name string) string {
	t.Helper()
	sandbox, err := fakeRuntime.RunPodSandbox(context.Background(), &v1.RunPodSandboxRequest{
		Config: &v1.PodSandboxConfig{
			Metadata: &v1.PodSandboxMetadata{
				Name:      name + "_sandbox",
				Uid:       uuid.New().String(),
				Namespace: "default",
			},
		},
	})
	require.NoError(t, err)
	ctr, err := fakeRuntime.CreateContainer(context.Background(), &v1.CreateContainerRequest{
		Config: &v1.ContainerConfig{
			Metadata: &v1.ContainerMetadata{Name: name},
			Image:    &v1.ImageSpec{Image: "alpine:3.20.3"},
		},
		PodSandboxId: sandbox.PodSandboxId,
	})
	require.NoError(t, err)
	return ctr.ContainerId
}

func TestResubscribeWait(t *testing.T) {
	origMin, origMax := minResubscribeBackoff, maxResubscribeBackoff
	minResubscribeBackoff, maxResubscribeBackoff = time.Second, 30*time.Second
	t.Cleanup(func() {
		minResubscribeBackoff, maxResubscribeBackoff = origMin, origMax
	})

	for name, tc := range map[string]struct {
		current time.Duration
		lived   time.Duration
		want    time.Duration
	}{
		"stream died immediately keeps the grown backoff": {
			current: 16 * time.Second,
			lived:   time.Millisecond,
			want:    16 * time.Second,
		},
		"stream that outlived the ceiling starts over": {
			current: 30 * time.Second,
			lived:   31 * time.Second,
			want:    time.Second,
		},
		"stream shorter than the ceiling is not healthy yet": {
			current: 8 * time.Second,
			lived:   29 * time.Second,
			want:    8 * time.Second,
		},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, resubscribeWait(tc.current, tc.lived))
		})
	}
}

// A containerd with its CRI plugin disabled, such as the one Docker Engine
// runs, accepts connections but does not serve the runtime API.
func TestNewCriEngineReportsUnsupportedRuntime(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "containerd.sock")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	server := grpc.NewServer()
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	engine, err := newCriEngine(context.Background(), slog.Default(), socket)
	assert.Nil(t, engine)
	assert.ErrorIs(t, err, ErrEngineUnsupported)
}

// countingListener records how many connections the server accepted and how
// many of them the server has since closed. A gRPC server closes its side
// once the client hangs up, so open == accepted - closed is the number of
// client connections still alive.
type countingListener struct {
	net.Listener
	accepted atomic.Int64
	closed   atomic.Int64
}

func (l *countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.accepted.Add(1)
	return &countingConn{Conn: conn, closed: &l.closed}, nil
}

func (l *countingListener) open() int64 { return l.accepted.Load() - l.closed.Load() }

type countingConn struct {
	net.Conn
	once   sync.Once
	closed *atomic.Int64
}

func (c *countingConn) Close() error {
	c.once.Do(func() { c.closed.Add(1) })
	return c.Conn.Close()
}

func serveCounting(t *testing.T, register func(*grpc.Server)) (string, *countingListener) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "cri.sock")
	l, err := net.Listen("unix", socket)
	require.NoError(t, err)
	listener := &countingListener{Listener: l}
	server := grpc.NewServer()
	register(server)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return socket, listener
}

// newCriEngine must not leave a gRPC connection open to a socket that does not
// serve CRI.
func TestNewCriEngineClosesConnectionOnUnsupportedRuntime(t *testing.T) {
	socket, listener := serveCounting(t, func(*grpc.Server) {})

	engine, err := newCriEngine(context.Background(), slog.Default(), socket)
	require.Nil(t, engine)
	require.ErrorIs(t, err, ErrEngineUnsupported)

	require.Positive(t, listener.accepted.Load())
	require.Eventually(t, func() bool { return listener.open() == 0 }, 2*time.Second, 10*time.Millisecond,
		"connections still open: accepted=%d closed=%d", listener.accepted.Load(), listener.closed.Load())
}

// On a real CRI runtime, newCriEngine keeps exactly one connection: the one
// the engine uses.
func TestNewCriEngineKeepsOnlyEngineConnection(t *testing.T) {
	socket, listener := serveCounting(t, func(s *grpc.Server) {
		v1.RegisterRuntimeServiceServer(s, fake.NewFakeRemoteRuntime())
	})

	engine, err := newCriEngine(context.Background(), slog.Default(), "unix://"+socket)
	require.NoError(t, err)
	require.NotNil(t, engine)
	_, err = engine.(*criEngine).client.Version(context.Background(), "")
	require.NoError(t, err)

	require.Eventually(t, func() bool { return listener.open() == 1 }, 2*time.Second, 10*time.Millisecond,
		"accepted=%d closed=%d", listener.accepted.Load(), listener.closed.Load())
	require.Never(t, func() bool { return listener.open() != 1 }, 300*time.Millisecond, 10*time.Millisecond)

	require.NoError(t, engine.(*criEngine).client.Close())
	require.Eventually(t, func() bool { return listener.open() == 0 }, 2*time.Second, 10*time.Millisecond)
}
