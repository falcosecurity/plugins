package container

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	internalapi "k8s.io/cri-api/pkg/apis"
	v1 "k8s.io/cri-api/pkg/apis/runtime/v1"
	remote "k8s.io/cri-client/pkg"

	"github.com/falcosecurity/plugins/plugins/container/go-worker/pkg/config"
	"github.com/falcosecurity/plugins/plugins/container/go-worker/pkg/event"
)

const maxCNILen = 4096

// How long to wait before resubscribing to the container events stream, and the
// ceiling the wait doubles up to. Variables so the tests can shorten them.
var (
	minResubscribeBackoff = 1 * time.Second
	maxResubscribeBackoff = 30 * time.Second
)

func init() {
	engineGenerators[typeCri] = newCriEngine
}

type criEngine struct {
	logger  *slog.Logger
	client  internalapi.RuntimeService
	runtime int // as CT_FOO value
	socket  string
}

// See https://github.com/falcosecurity/libs/blob/4d04cad02cd27e53cb18f431361a4d031836bb75/userspace/libsinsp/cri.hpp#L71
func getRuntime(runtime string) int {
	if runtime == "containerd" || runtime == "cri-o" {
		tp := engineType(runtime)
		return tp.ToCTValue()
	}
	return typeCri.ToCTValue()
}

func newCriEngine(ctx context.Context, logger *slog.Logger, socket string) (Engine, error) {
	// Probe the unix socket first: remote.NewRemoteRuntimeService dials via gRPC
	// and does not close its ClientConn on validation failure, and ignores ctx.
	var dialer net.Dialer
	dialCtx, cancel := WithEngineTimeout(ctx)
	conn, err := dialer.DialContext(dialCtx, "unix", strings.TrimPrefix(socket, "unix://"))
	cancel()
	if err != nil {
		return nil, err
	}
	_ = conn.Close()

	client, err := remote.NewRemoteRuntimeService(socket, 5*time.Second, nil, nil)
	if err != nil {
		if status.Code(err) == codes.Unimplemented {
			return nil, fmt.Errorf("%w: %w", ErrEngineUnsupported, err)
		}
		return nil, err
	}
	version, err := client.Version(ctx, "")
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	return &criEngine{
		logger:  logger,
		client:  client,
		runtime: getRuntime(version.RuntimeName),
		socket:  socket,
	}, nil
}

func (c *criEngine) copy(ctx context.Context) (Engine, error) {
	return newCriEngine(ctx, c.logger, c.socket)
}

func (c *criEngine) Close() error {
	return c.client.Close()
}

// Structures that maps container.Info() map
type criInfo struct {
	Privileged *bool `json:"privileged"`
	Config     *struct {
		Image *struct {
			Image string `json:"image"`
		} `json:"image"`
		Envs []struct {
			Key   string `json:"key"`
			Value string `json:"value"`
		} `json:"envs"`
		Linux *struct {
			SecurityContext *struct {
				Privileged *bool `json:"privileged"`
			} `json:"security_context"`
		} `json:"linux"`
	} `json:"config"`
	RuntimeSpec *struct {
		Annotations map[string]string `json:"annotations"`
		Linux       *struct {
			SecurityContext *struct {
				Privileged *bool `json:"privileged"`
			} `json:"security_context"`
		} `json:"linux"`
	} `json:"runtimeSpec"`
}

func (info *criInfo) getPrivileged() bool {
	if info.RuntimeSpec != nil &&
		info.RuntimeSpec.Linux != nil &&
		info.RuntimeSpec.Linux.SecurityContext != nil &&
		info.RuntimeSpec.Linux.SecurityContext.Privileged != nil {
		return *info.RuntimeSpec.Linux.SecurityContext.Privileged
	}

	if info.Config != nil &&
		info.Config.Linux != nil &&
		info.Config.Linux.SecurityContext != nil &&
		info.Config.Linux.SecurityContext.Privileged != nil {
		return *info.Config.Linux.SecurityContext.Privileged
	}

	if info.Privileged != nil {
		return *info.Privileged
	}

	return false
}

func (info *criInfo) getEnvs() []string {
	var env []string

	if info.Config != nil &&
		info.Config.Envs != nil {
		for _, e := range info.Config.Envs {
			env = append(env, fmt.Sprintf("%s=%s", e.Key, e.Value))
		}
	}
	return env
}

func (info *criInfo) getAnnotation(key string) (string, bool) {
	if info.RuntimeSpec != nil {
		val, ok := info.RuntimeSpec.Annotations[key]
		return val, ok
	}
	return "", false
}

func (info *criInfo) getImage() string {
	if info.Config != nil &&
		info.Config.Image != nil {
		return info.Config.Image.Image
	}
	return ""
}

type CNIInterface struct {
	Name       string  `json:"name"`
	MTU        uint    `json:"mtu"`
	SocketPath *string `json:"socketPath"`
	PciID      *string `json:"pciID"`
}
type cniSandboxInfo struct {
	CNIResult *struct {
		Interfaces []*CNIInterface `json:"interfaces"`
	} `json:"cniResult"`
	RuntimeSpec *struct {
		Annotations map[string]string `json:"annotations"`
	} `json:"runtimeSpec"`
}

func (c *criEngine) ctrToInfo(ctx context.Context, ctr *v1.ContainerStatus, podSandboxStatus *v1.PodSandboxStatus,
	info map[string]string, sandboxInfo map[string]string) event.Info {

	var ctrInfo criInfo
	jsonInfo, present := info["info"]
	if present {
		_ = json.Unmarshal([]byte(jsonInfo), &ctrInfo)
	}

	// Cpu related
	var (
		cpuPeriod   int64 = defaultCpuPeriod
		cpuQuota    int64
		cpuShares   int64 = defaultCpuShares
		cpusetCount int64
	)
	// Memory related
	var (
		memoryLimit int64
		swapLimit   int64
	)
	if ctr.GetResources().GetLinux() != nil {
		if ctr.GetResources().GetLinux().CpuPeriod > 0 {
			cpuPeriod = ctr.GetResources().GetLinux().CpuPeriod
		}
		cpuQuota = ctr.GetResources().GetLinux().CpuQuota
		if ctr.GetResources().GetLinux().CpuShares > 0 {
			cpuShares = ctr.GetResources().GetLinux().CpuShares
		}
		cpusetCount = countCPUSet(ctr.GetResources().GetLinux().CpusetCpus)

		memoryLimit = ctr.GetResources().GetLinux().MemoryLimitInBytes
		swapLimit = ctr.GetResources().GetLinux().MemorySwapLimitInBytes
	}

	mounts := make([]event.Mount, 0)
	for _, m := range ctr.Mounts {
		var propagation string
		switch m.Propagation {
		case v1.MountPropagation_PROPAGATION_PRIVATE:
			propagation = "private"
		case v1.MountPropagation_PROPAGATION_HOST_TO_CONTAINER:
			propagation = "rslave"
		case v1.MountPropagation_PROPAGATION_BIDIRECTIONAL:
			propagation = "rshared"
		default:
			propagation = "unknown"
		}
		mounts = append(mounts, event.Mount{
			Source:      m.HostPath,
			Destination: m.ContainerPath,
			RW:          !m.Readonly,
			Propagation: propagation,
		})
	}

	podSandboxID := ctr.Id
	if podSandboxStatus == nil {
		podSandboxStatus = &v1.PodSandboxStatus{
			Network: &v1.PodSandboxNetworkStatus{},
			Linux: &v1.LinuxPodSandboxStatus{
				Namespaces: &v1.Namespace{
					Options: &v1.NamespaceOption{},
				},
			},
		}
	} else {
		podSandboxID = podSandboxStatus.Id
	}

	var cniJson string
	var cniInfo cniSandboxInfo
	jsonInfo, present = sandboxInfo["info"]
	if present {
		err := json.Unmarshal([]byte(jsonInfo), &cniInfo)
		if err == nil {
			if cniInfo.CNIResult != nil && cniInfo.CNIResult.Interfaces != nil {
				ifaces := make([]*CNIInterface, 0)
				for _, iface := range cniInfo.CNIResult.Interfaces {
					if iface.Name != "lo" && iface.Name != "veth" {
						ifaces = append(ifaces, iface)
					}
				}
				bytes, err := json.Marshal(ifaces)
				if err != nil {
					cniJson = string(bytes)
				}
			} else if cniInfo.RuntimeSpec != nil {
				if val, ok := cniInfo.RuntimeSpec.Annotations["io.kubernetes.cri-o.CNIResult"]; ok {
					cniJson = val
				}
			}

			if len(cniJson) > maxCNILen {
				cniJson = cniJson[:maxCNILen]
			}
		}
	}

	labels := make(map[string]string)
	for key, val := range ctr.Labels {
		if len(val) <= config.GetLabelMaxLen() {
			labels[key] = val
		}
	}
	labels["io.kubernetes.sandbox.id"] = podSandboxID
	if podSandboxStatus.Metadata != nil {
		labels["io.kubernetes.pod.uid"] = podSandboxStatus.Metadata.Uid
		labels["io.kubernetes.pod.name"] = podSandboxStatus.Metadata.Name
		labels["io.kubernetes.pod.namespace"] = podSandboxStatus.Metadata.Namespace
	}

	podSandboxLabels := make(map[string]string)
	for key, val := range podSandboxStatus.Labels {
		if len(val) <= config.GetLabelMaxLen() {
			podSandboxLabels[key] = val
		}
	}

	var size int64 = -1
	if config.GetWithSize() {
		stats, _ := c.client.ContainerStats(ctx, ctr.Id)
		if stats != nil {
			size = int64(stats.GetWritableLayer().GetUsedBytes().GetValue())
		}
	}

	// image_ref may be one of two forms:
	// host/image@sha256:digest
	// sha256:digest
	// See https://github.com/therealbobo/libs/blob/8267fbb909167541c7f7ed655c93a7dc0c1d615b/userspace/libsinsp/cri.hpp#L320
	// for the original c++ implementation.
	imageName := ctr.GetImage().GetImage()
	imageRef := ctr.GetImageRef()
	var (
		imageRepo   string
		imageTag    string
		imageID     string
		imageDigest string
	)
	getTagFromImage := false
	digestStart := strings.Index(imageRef, "sha256:")
	switch digestStart {
	case 0: // sha256:digest
		imageDigest = imageRef
	case -1:
		break
	default: // host/image@sha256:digest
		if imageRef[digestStart-1] == '@' {
			imageName = imageRef[:digestStart-1]
			imageDigest = imageRef[digestStart:]
			getTagFromImage = true
		}
	}

	if imageName == "" || strings.HasPrefix(imageName, "sha256") {
		var (
			present bool
			val     string
		)
		if val, present = ctrInfo.getAnnotation("io.kubernetes.cri.image-name"); !present {
			if val, present = ctrInfo.getAnnotation("io.kubernetes.cri-o.Image"); !present {
				val, present = ctrInfo.getAnnotation("io.kubernetes.cri-o.ImageName")
			}
		}
		if present {
			imageName = val
			getTagFromImage = false
		}
	}

	imageRepo, imageTag = parseImageRepoTag(imageName)

	if getTagFromImage {
		_, tag := parseImageRepoTag(ctr.GetImage().GetImage())
		if tag != "" {
			imageTag = tag
			imageName += ":" + imageTag
		}
	}

	imageStr := ctrInfo.getImage()
	_, imageID = parseImageRepoTag(imageStr)
	if imageID == "" {
		imageID = ctr.GetImageId()
	}

	evtInfo := event.Info{
		Container: event.Container{
			Type:             c.runtime,
			ID:               shortContainerID(ctr.Id),
			Name:             ctr.GetMetadata().GetName(),
			Image:            imageName,
			ImageDigest:      imageDigest,
			ImageID:          imageID,
			ImageRepo:        imageRepo,
			ImageTag:         imageTag,
			User:             strconv.FormatInt(ctr.GetUser().GetLinux().GetUid(), 10),
			CniJson:          cniJson,
			CPUPeriod:        cpuPeriod,
			CPUQuota:         cpuQuota,
			CPUShares:        cpuShares,
			CPUSetCPUCount:   cpusetCount,
			CreatedTime:      nanoSecondsToUnix(ctr.CreatedAt),
			Env:              ctrInfo.getEnvs(),
			FullID:           ctr.Id,
			Labels:           labels,
			MemoryLimit:      memoryLimit,
			SwapLimit:        swapLimit,
			PodSandboxID:     podSandboxID,
			Privileged:       ctrInfo.getPrivileged(),
			PodSandboxLabels: podSandboxLabels,
			Mounts:           mounts,
			Size:             size,
		},
	}

	if podSandboxStatus.Linux != nil && podSandboxStatus.Linux.Namespaces != nil &&
		podSandboxStatus.Linux.Namespaces.Options != nil {
		evtInfo.HostIPC = podSandboxStatus.Linux.Namespaces.Options.Ipc == v1.NamespaceMode_NODE
		evtInfo.HostNetwork = podSandboxStatus.Linux.Namespaces.Options.Network == v1.NamespaceMode_NODE
		evtInfo.HostPID = podSandboxStatus.Linux.Namespaces.Options.Pid == v1.NamespaceMode_NODE
	}

	if podSandboxStatus.Network != nil {
		evtInfo.Ip = podSandboxStatus.Network.Ip
	}

	return evtInfo
}

func (c *criEngine) get(ctx context.Context, containerId string) (*event.Event, error) {
	ctrs, err := c.client.ListContainers(ctx, &v1.ContainerFilter{Id: containerId})
	if err != nil || len(ctrs) == 0 {
		return nil, err
	}
	ctr := ctrs[0]
	container, err := c.client.ContainerStatus(ctx, ctr.Id, true)
	if err == nil {
		podSandboxStatus, _ := c.client.PodSandboxStatus(ctx, ctr.GetPodSandboxId(), false)
		if podSandboxStatus == nil {
			podSandboxStatus = &v1.PodSandboxStatusResponse{}
		}
		return &event.Event{
			IsCreate: true,
			Info:     c.ctrToInfo(ctx, container.Status, podSandboxStatus.GetStatus(), container.GetInfo(), podSandboxStatus.GetInfo()),
		}, nil
	}
	return nil, nil
}

func (c *criEngine) Name() string {
	return string(typeCri)
}

func (c *criEngine) Sock() string {
	return c.socket
}

func (c *criEngine) List(ctx context.Context) ([]event.Event, error) {
	ctrs, err := c.client.ListContainers(ctx, nil)
	if err != nil {
		return nil, err
	}
	// incomplete reports the containers from index from on as not inspected.
	incomplete := func(from int, cut error) *ListIncompleteError {
		return &ListIncompleteError{NotInspected: notInspectedFrom(len(ctrs), from, func(i int) string { return ctrs[i].Id }), Err: cut}
	}
	evts := make([]event.Event, 0, len(ctrs))
	for idx, ctr := range ctrs {
		// Once the caller's context is done every request fails: leave the
		// remaining containers to the background lookups instead of returning
		// them with partial metadata.
		if cut := listCut(ctx); cut != nil {
			return evts, incomplete(idx, cut)
		}
		// verbose true to return container.Info
		container, err := c.client.ContainerStatus(ctx, ctr.Id, true)
		var evt event.Event
		if err != nil || container.Status == nil {
			evt = event.Event{
				IsCreate: true,
				Info: event.Info{
					Container: event.Container{
						Type:        c.runtime,
						ID:          shortContainerID(ctr.Id),
						FullID:      ctr.Id,
						ImageID:     ctr.ImageId,
						CreatedTime: nanoSecondsToUnix(ctr.CreatedAt),
						Labels:      ctr.Labels,
					},
				},
			}
		} else {
			podSandboxStatus, _ := c.client.PodSandboxStatus(ctx, ctr.GetPodSandboxId(), false)
			if podSandboxStatus == nil {
				podSandboxStatus = &v1.PodSandboxStatusResponse{}
			}
			evt = event.Event{
				IsCreate: true,
				Info:     c.ctrToInfo(ctx, container.Status, podSandboxStatus.GetStatus(), container.GetInfo(), podSandboxStatus.GetInfo()),
			}
		}
		// The status requests fall back to partial metadata on error: a
		// context done meanwhile is such an error, so do not return this
		// container either.
		if cut := listCut(ctx); cut != nil {
			return evts, incomplete(idx, cut)
		}
		evts = append(evts, evt)
	}
	return evts, nil
}

// resubscribeWait returns how long to wait before the next subscription
// attempt. A subscription that outlived the ceiling was healthy, so the wait
// starts over from the minimum instead of inheriting a backoff grown by
// earlier restarts; otherwise the caller's current value stands.
func resubscribeWait(current, lived time.Duration) time.Duration {
	if lived > maxResubscribeBackoff {
		return minResubscribeBackoff
	}
	return current
}

// Listen set up container created event loop by call to GetContainerEvents of the criEngine client
// In case events have been disabled in the criEngine,
// an error will be captured and passed to the caller.
func (c *criEngine) Listen(ctx context.Context, wg *sync.WaitGroup) (<-chan event.Event, error) {
	ctx, cancel := context.WithCancel(ctx)
	containerEventsCh := make(chan *v1.ContainerEventResponse)
	// The CRI client can be blocked sending an event when its receiver exits.
	// Cancel the RPC, then receive until the producer closes its channel.
	stop := func() {
		cancel()
		for range containerEventsCh {
		}
	}
	// Buffered to prevent blocking; only the first subscription reports through it.
	containerEventsErrorCh := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer close(containerEventsCh)
		defer wg.Done()
		backoff := minResubscribeBackoff
		for first := true; ; first = false {
			started := time.Now()
			err := c.client.GetContainerEvents(ctx, containerEventsCh, nil)
			if first {
				containerEventsErrorCh <- err
			}
			if ctx.Err() != nil {
				return
			}
			backoff = resubscribeWait(backoff, time.Since(started))
			// The stream ended without the context being cancelled, which is what
			// a runtime restart looks like from here. Nothing resubscribes for us,
			// so retry until the context goes away. Only the first attempt is
			// worth an operator's attention; a runtime that stays away would
			// otherwise log every backoff period forever.
			level := config.LevelTrace
			if first {
				level = slog.LevelInfo
			}
			c.logger.LogAttrs(ctx, level, "container events stream ended, resubscribing",
				slog.String("socket", c.socket), slog.Duration("backoff", backoff), slog.Any("err", err))
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, maxResubscribeBackoff)
		}
	}()

	// Catch error on initialization containerEventsErrorCh
	const containerEventsErrorTimeout = 10 * time.Millisecond
	select {
	case err := <-containerEventsErrorCh:
		if err != nil {
			stop()
			return nil, err
		}
	case <-time.After(containerEventsErrorTimeout):
		break
	}

	outCh := make(chan event.Event)
	wg.Add(1)
	go func() {
		defer close(outCh)
		defer wg.Done()
		defer stop()
		for {
			select {
			case <-ctx.Done():
				return
			case evt, ok := <-containerEventsCh:
				if !ok {
					// containerEventsCh has been closed - kill the goroutine.
					// It happens only once the producer goroutine is done retrying.
					return
				}
				if evt == nil {
					// Nothing to do for nil event
					break
				}
				switch evt.ContainerEventType {
				case v1.ContainerEventType_CONTAINER_CREATED_EVENT:
					if !config.IsHookEnabled(config.HookCreate) {
						// Skip
						c.logger.LogAttrs(ctx, config.LevelTrace, "skipping container created event because hook is disabled by configuration", slog.String("container_id", evt.ContainerId))
						continue
					}
				case v1.ContainerEventType_CONTAINER_STARTED_EVENT:
					if !config.IsHookEnabled(config.HookStart) {
						// Skip
						c.logger.LogAttrs(ctx, config.LevelTrace, "skipping container started event because hook is disabled by configuration", slog.String("container_id", evt.ContainerId))
						continue
					}
				case v1.ContainerEventType_CONTAINER_DELETED_EVENT:
					if !config.IsHookEnabled(config.HookRemove) {
						// Skip
						c.logger.LogAttrs(ctx, config.LevelTrace, "skipping container deleted event because hook is disabled by configuration", slog.String("container_id", evt.ContainerId))
						continue
					}
				default:
					// Unhandled event type
					c.logger.LogAttrs(ctx, config.LevelTrace, "unhandled event type", slog.String("event_type", evt.ContainerEventType.String()))
					continue
				}
				c.logger.LogAttrs(ctx, config.LevelTrace, "sending container event", slog.String("container_id", evt.ContainerId), slog.String("event_type", evt.ContainerEventType.String()))
				c.sendAsyncEvent(ctx, evt, outCh)
			}
		}
	}()
	return outCh, nil
}

func (c *criEngine) sendAsyncEvent(ctx context.Context, evt *v1.ContainerEventResponse, outCh chan<- event.Event) {
	var info event.Info
	returnInfo := true
	ctr, err := c.client.ContainerStatus(ctx, evt.ContainerId, returnInfo)
	if err != nil || ctr == nil {
		info = event.Info{
			Container: event.Container{
				Type:         c.runtime,
				ID:           shortContainerID(evt.ContainerId),
				FullID:       evt.ContainerId,
				CreatedTime:  nanoSecondsToUnix(evt.CreatedAt),
				IsPodSandbox: true,
			},
		}
	} else {
		cPodSandbox := evt.GetPodSandboxStatus()
		podSandboxStatus, _ := c.client.PodSandboxStatus(ctx, cPodSandbox.GetId(), returnInfo)
		if podSandboxStatus == nil {
			podSandboxStatus = &v1.PodSandboxStatusResponse{}
		}
		info = c.ctrToInfo(ctx, ctr.GetStatus(), cPodSandbox, ctr.GetInfo(), podSandboxStatus.GetInfo())
	}
	select {
	case outCh <- event.Event{
		Info:     info,
		IsCreate: evt.ContainerEventType != v1.ContainerEventType_CONTAINER_DELETED_EVENT,
	}:
	case <-ctx.Done():
		return
	}
}
