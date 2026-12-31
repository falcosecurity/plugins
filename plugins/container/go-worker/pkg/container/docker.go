package container

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/events"
	"github.com/docker/docker/api/types/filters"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/client"

	"github.com/falcosecurity/plugins/plugins/container/go-worker/pkg/config"
	"github.com/falcosecurity/plugins/plugins/container/go-worker/pkg/event"
)


func init() {
	engineGenerators[typeDocker] = newDockerEngine
}

type dockerEngine struct {
	*client.Client
	logger *slog.Logger
	socket string
}

func newDockerEngine(_ context.Context, logger *slog.Logger, socket string) (Engine, error) {
	cl, err := client.NewClientWithOpts(client.FromEnv,
		client.WithAPIVersionNegotiation(),
		client.WithHost(enforceUnixProtocolIfEmpty(socket)))
	if err != nil {
		return nil, err
	}
	return &dockerEngine{Client: cl, logger: logger, socket: socket}, nil
}

func (dc *dockerEngine) copy(ctx context.Context) (Engine, error) {
	return newDockerEngine(ctx, dc.logger, dc.socket)
}

func (dc *dockerEngine) ctrToInfo(ctx context.Context, ctr container.InspectResponse) event.Info {
	hostCfg := ctr.HostConfig
	if hostCfg == nil {
		hostCfg = &container.HostConfig{
			Resources: container.Resources{
				CPUPeriod: defaultCpuPeriod,
				CPUShares: defaultCpuShares,
			},
		}
	}
	mounts := make([]event.Mount, 0)
	for _, m := range ctr.Mounts {
		mounts = append(mounts, event.Mount{
			Source:      m.Source,
			Destination: m.Destination,
			Mode:        m.Mode,
			RW:          m.RW,
			Propagation: string(m.Propagation),
		})
	}

	var name string
	isPodSandbox := false
	name = strings.TrimPrefix(ctr.Name, "/")
	isPodSandbox = strings.Contains(name, "k8s_POD")

	netCfg := ctr.NetworkSettings
	if netCfg == nil {
		netCfg = &container.NetworkSettings{}
	}
	portMappings := make([]event.PortMapping, 0)
	for port, portBindings := range netCfg.Ports {
		if port.Proto() != "tcp" {
			continue
		}
		containerPort := port.Int()
		for _, portBinding := range portBindings {
			hostIP, err := parsePortBindingHostIP(portBinding.HostIP)
			if err != nil {
				continue
			}

			hostPort, err := parsePortBindingHostPort(portBinding.HostPort)
			if err != nil {
				continue
			}

			portMappings = append(portMappings, event.PortMapping{
				HostIP:        hostIP,
				HostPort:      hostPort,
				ContainerPort: containerPort,
			})
		}
	}
	cfg := ctr.Config
	if cfg == nil {
		cfg = &container.Config{}
	}

	var buf bytes.Buffer
	img, err := dc.ImageInspect(ctx, ctr.Image, client.ImageInspectWithRawResponse(&buf))
	if err != nil {
		img = image.InspectResponse{}
	}

	var (
		imageDigest string
		imageRepo   string
		imageTag    string
		imageID     string
	)
	imageDigestSet := make([]string, 0)
	for _, repoDigest := range img.RepoDigests {
		repoDigestParts := strings.Split(repoDigest, "@")
		if len(repoDigestParts) != 2 {
			// malformed
			continue
		}
		if imageRepo == "" {
			imageRepo = repoDigestParts[0]
		}
		digest := repoDigestParts[1]
		imageDigestSet = append(imageDigestSet, digest)
		if strings.Contains(repoDigest, imageRepo) {
			imageDigest = digest
			break
		}
	}
	if len(imageDigest) == 0 && len(imageDigestSet) == 1 {
		imageDigest = imageDigestSet[0]
	}

	for _, repoTag := range img.RepoTags {
		repo, tag := parseImageRepoTag(repoTag)
		if repo == "" || tag == "" {
			// malformed
			continue
		}
		if imageRepo == "" {
			imageRepo = repo
		}
		if strings.Contains(repoTag, imageRepo) {
			imageTag = tag
			break
		}
	}

	if img.ID != "" {
		imageID = strings.TrimPrefix(img.ID, "sha256:")
	}

	labels := make(map[string]string)
	for key, val := range cfg.Labels {
		if len(val) <= config.GetLabelMaxLen() {
			labels[key] = val
		}
	}

	ip := netCfg.IPAddress
	if ip == "" {
		if hostCfg.NetworkMode.IsContainer() {
			secondaryID := hostCfg.NetworkMode.ConnectedContainer()
			secondary, _ := dc.ContainerInspect(ctx, secondaryID)
			if secondary.NetworkSettings != nil {
				ip = secondary.NetworkSettings.IPAddress
			}
		}
	}

	createdTime, _ := time.Parse(time.RFC3339Nano, ctr.Created)

	var (
		cpuShares int64 = defaultCpuShares
		cpuPeriod int64 = defaultCpuPeriod
	)
	if hostCfg.CPUShares > 0 {
		cpuShares = hostCfg.CPUShares
	}
	if hostCfg.CPUPeriod > 0 {
		cpuPeriod = hostCfg.CPUPeriod
	}
	cpusetCount := countCPUSet(hostCfg.CpusetCpus)

	var size int64 = -1
	if ctr.SizeRw != nil {
		size = *ctr.SizeRw
	}

	return event.Info{
		Container: event.Container{
			Type:             typeDocker.ToCTValue(),
			ID:               shortContainerID(ctr.ID),
			Name:             name,
			Image:            cfg.Image,
			ImageDigest:      imageDigest,
			ImageID:          imageID,
			ImageRepo:        imageRepo,
			ImageTag:         imageTag,
			User:             cfg.User,
			CPUPeriod:        cpuPeriod,
			CPUQuota:         hostCfg.CPUQuota,
			CPUShares:        cpuShares,
			CPUSetCPUCount:   cpusetCount,
			CreatedTime:      createdTime.Unix(),
			Env:              cfg.Env,
			FullID:           ctr.ID,
			HostIPC:          hostCfg.IpcMode.IsHost(),
			HostNetwork:      hostCfg.NetworkMode.IsHost(),
			HostPID:          hostCfg.PidMode.IsHost(),
			Ip:               ip,
			IsPodSandbox:     isPodSandbox,
			Labels:           labels,
			MemoryLimit:      hostCfg.Memory,
			SwapLimit:        hostCfg.MemorySwap,
			Privileged:       hostCfg.Privileged,
			PortMappings:     portMappings,
			Mounts:           mounts,
			Size:             size,
		},
	}
}

func (dc *dockerEngine) get(ctx context.Context, containerId string) (*event.Event, error) {
	ctrJson, _, err := dc.ContainerInspectWithRaw(ctx, containerId, config.GetWithSize())
	if err != nil {
		return nil, err
	}

	return &event.Event{
		Info:     dc.ctrToInfo(ctx, ctrJson),
		IsCreate: true,
	}, nil
}

func (dc *dockerEngine) Name() string {
	return string(typeDocker)
}

func (dc *dockerEngine) Sock() string {
	return dc.socket
}

func (dc *dockerEngine) listLive(ctx context.Context) (int, []string, error) {
	ctType := typeDocker.ToCTValue()
	containers, err := dc.ContainerList(ctx, container.ListOptions{All: true})
	if err != nil {
		return ctType, nil, err
	}
	ids := make([]string, 0, len(containers))
	for _, ctr := range containers {
		if ctr.State != "exited" && ctr.State != "dead" {
			ids = append(ids, shortContainerID(ctr.ID))
		}
	}
	return ctType, ids, nil
}

func (dc *dockerEngine) List(ctx context.Context) ([]event.Event, error) {
	containers, err := dc.ContainerList(ctx, container.ListOptions{All: true})
	if err != nil {
		return nil, err
	}

	// incomplete reports the containers from index from on as not inspected.
	incomplete := func(from int, cut error) *ListIncompleteError {
		return &ListIncompleteError{NotInspected: notInspectedFrom(len(containers), from, func(i int) string { return containers[i].ID }), Err: cut}
	}
	evts := make([]event.Event, 0, len(containers))
	for idx, ctr := range containers {
		// Once the caller's context is done every request fails: leave the
		// remaining containers to the background lookups instead of returning
		// them with partial metadata.
		if cut := listCut(ctx); cut != nil {
			return evts, incomplete(idx, cut)
		}
		ctrJson, _, err := dc.ContainerInspectWithRaw(ctx, ctr.ID, config.GetWithSize())
		var evt event.Event
		if err != nil {
			// Minimum set of infos
			evt = event.Event{
				Info: event.Info{
					Container: event.Container{
						Type:        typeDocker.ToCTValue(),
						ID:          shortContainerID(ctr.ID),
						Image:       ctr.Image,
						FullID:      ctr.ID,
						ImageID:     ctr.ImageID,
						CreatedTime: nanoSecondsToUnix(ctr.Created),
					},
				},
				IsCreate: true,
			}
		} else {
			evt = event.Event{
				Info:     dc.ctrToInfo(ctx, ctrJson),
				IsCreate: true,
			}
		}
		// The inspections (ctrToInfo inspects the image too) fall back to
		// partial metadata on error: a context done meanwhile is such an
		// error, so do not return this container either.
		if cut := listCut(ctx); cut != nil {
			return evts, incomplete(idx, cut)
		}
		evts = append(evts, evt)
	}
	return evts, nil
}

func (dc *dockerEngine) Listen(ctx context.Context, wg *sync.WaitGroup) (<-chan event.Event, error) {
	outCh := make(chan event.Event)

	flts := filters.NewArgs()
	flts.Add("type", string(events.ContainerEventType))
	if config.IsHookEnabled(config.HookCreate) {
		flts.Add("event", string(events.ActionCreate))
	}
	if config.IsHookEnabled(config.HookStart) {
		flts.Add("event", string(events.ActionStart))
	}
	if config.IsHookEnabled(config.HookRemove) {
		flts.Add("event", string(events.ActionDestroy))
	}
	// A rename is not a lifecycle hook: it changes the name of a container
	// that may already be cached, whatever hook reported it. docker compose,
	// for instance, creates a recreated container under a temporary
	// `<old-id[:12]>_<name>` name and renames it before starting it.
	flts.Add("event", string(events.ActionRename))

	opts := events.ListOptions{Filters: flts}
	msgs, errs := dc.Events(ctx, opts)
	wg.Add(1)
	go func() {
		defer close(outCh)
		defer wg.Done()
		backoff := minResubscribeBackoff
		started := time.Now()
		// The docker client reports a broken stream on errs and then stops: it
		// neither resubscribes nor closes msgs. Resubscribe until the context
		// goes away, otherwise events are lost after the daemon restarts.
		resubscribe := func(err error) bool {
			backoff = resubscribeWait(backoff, time.Since(started))
			dc.logger.LogAttrs(ctx, config.LevelTrace, "container events stream ended, resubscribing",
				slog.String("socket", dc.socket), slog.Duration("backoff", backoff), slog.Any("err", err))
			select {
			case <-ctx.Done():
				return false
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, maxResubscribeBackoff)
			msgs, errs = dc.Events(ctx, opts)
			started = time.Now()
			return true
		}
		for {
			select {
			case <-ctx.Done():
				return
			case err := <-errs:
				if !resubscribe(err) {
					return
				}
			case msg, ok := <-msgs:
				if !ok {
					if !resubscribe(nil) {
						return
					}
					continue
				}
				var (
					ctrJson container.InspectResponse
					err     error
				)
				switch msg.Action {
				case events.ActionCreate, events.ActionStart, events.ActionRename:
					dc.logger.LogAttrs(ctx, config.LevelTrace, "container "+string(msg.Action)+" event", slog.String("container_id", msg.Actor.ID))
					ctrJson, _, err = dc.ContainerInspectWithRaw(ctx, msg.Actor.ID, config.GetWithSize())
					if err == nil {
						select {
						case outCh <- event.Event{
							Info:     dc.ctrToInfo(ctx, ctrJson),
							IsCreate: true,
						}:
						case <-ctx.Done():
							return
						}
					}
				case events.ActionDestroy:
					dc.logger.LogAttrs(ctx, config.LevelTrace, "container destroy event", slog.String("container_id", msg.Actor.ID))
					err = errors.New("inspect useless on action destroy")
				}

				// This is called for ActionDestroy
				// AND as a fallback whenever ContainerInspectWithRaw fails,
				// but for ActionRename: the renamed container may already be
				// cached, keep its metadata instead of replacing them with
				// the minimum set.
				if err != nil && msg.Action != events.ActionRename {
					// At least send an event with the minimum set of data
					select {
					case outCh <- event.Event{
						Info: event.Info{
							Container: event.Container{
								Type:   typeDocker.ToCTValue(),
								ID:     shortContainerID(msg.Actor.ID),
								FullID: msg.Actor.ID,
								Image:  msg.Actor.Attributes["image"],
							},
						},
						IsCreate: msg.Action != events.ActionDestroy,
					}:
					case <-ctx.Done():
						return
					}
				}
			}
		}
	}()
	return outCh, nil
}
