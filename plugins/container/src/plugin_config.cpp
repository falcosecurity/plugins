#include <filesystem>
#include "plugin_config.h"

void from_json(const nlohmann::json& j, StaticEngine& engine)
{
    engine.enabled = j.value("enabled", false);
    engine.name = j.value("container_name", "");
    engine.id = j.value("container_id", "");
    engine.image = j.value("container_image", "");
}

void from_json(const nlohmann::json& j, SimpleEngine& engine)
{
    engine.enabled = j.value("enabled", true);
}

void from_json(const nlohmann::json& j, SocketsEngine& engine)
{
    engine.enabled = j.value("enabled", true);
    engine.sockets = j.value("sockets", std::vector<std::string>{});
}

void from_json(const nlohmann::json& j, Engines& engines)
{
    engines.bpm = j.value("bpm", SimpleEngine{});
    engines.lxc = j.value("lxc", SimpleEngine{});
    engines.libvirt_lxc = j.value("libvirt_lxc", SimpleEngine{});
    engines.static_ctr = j.value("static", StaticEngine{});

    engines.docker = j.value("docker", SocketsEngine{});
    engines.podman = j.value("podman", SocketsEngine{});
    engines.cri = j.value("cri", SocketsEngine{});
    engines.containerd = j.value("containerd", SocketsEngine{});
}

void from_json(const nlohmann::json& j, PluginConfig& cfg)
{
    cfg.label_max_len = j.value("label_max_len", DEFAULT_LABEL_MAX_LEN);
    cfg.with_size = j.value("with_size", false);
    cfg.engine_timeout = j.value("engine_timeout", DEFAULT_ENGINE_TIMEOUT);
    // libs already rejects a negative value through the init config schema
    // (minimum: 0 in plugin_config_schema.h). Defensive only: a negative value
    // would otherwise disable the timeout like 0 does.
    if(cfg.engine_timeout < 0)
    {
        cfg.engine_timeout = DEFAULT_ENGINE_TIMEOUT;
    }
    cfg.reconcile_interval =
            j.value("reconcile_interval", DEFAULT_RECONCILE_INTERVAL);
    if(cfg.reconcile_interval < 0)
    {
        cfg.reconcile_interval = DEFAULT_RECONCILE_INTERVAL;
    }
    cfg.log_level = j.value("log_level", std::string{"warn"});

    std::vector<std::string> hooks =
            j.value("hooks", std::vector<std::string>{"create"});
    // Reset: by default, it is HOOK_CREATE,
    // but we are now setting it from json.
    cfg.hooks = 0;
    for(const auto& hook : hooks)
    {
        if(hook == "create")
        {
            cfg.hooks |= HOOK_CREATE;
        }
        else if(hook == "start")
        {
            cfg.hooks |= HOOK_START;
        }
    }

    cfg.engines = j.value("engines", Engines{});

    // Set default sockets if emtpy
    if(cfg.engines.docker.sockets.empty())
    {
        cfg.engines.docker.sockets.emplace_back("/var/run/docker.sock");
    }
    if(cfg.engines.podman.sockets.empty())
    {
        cfg.engines.podman.sockets.emplace_back("/run/podman/podman.sock");
        try
        {
            for(const auto& entry : std::filesystem::directory_iterator(
                        cfg.host_root + "/run/user"))
            {
                if(entry.is_directory())
                {
                    if(std::filesystem::exists(entry.path().string() +
                                               "/podman/podman.sock"))
                    {
                        // Remove host root since it will be later added by
                        // go-worker itself
                        auto root = entry.path().string().substr(
                                cfg.host_root.length());
                        cfg.engines.podman.sockets.emplace_back(
                                root + "/podman/podman.sock");
                    }
                }
            }
        }
        catch(...)
        {
            // No error; perhaps /run/user does not exist.
        }
    }
    if(cfg.engines.cri.sockets.empty())
    {
        cfg.engines.cri.sockets.emplace_back("/run/containerd/containerd.sock");
        cfg.engines.cri.sockets.emplace_back("/run/crio/crio.sock");
        cfg.engines.cri.sockets.emplace_back(
                "/run/k3s/containerd/containerd.sock");
        cfg.engines.cri.sockets.emplace_back(
                "/run/host-containerd/containerd.sock");
    }
    if(cfg.engines.containerd.sockets.empty())
    {
        cfg.engines.containerd.sockets.emplace_back(
                "/run/host-containerd/containerd.sock"); // bottlerocket host
                                                         // containers socket
    }
}

void to_json(nlohmann::json& j, const Engines& engines)
{
    j = nlohmann::json{{"docker",
                        {{"enabled", engines.docker.enabled},
                         {"sockets", engines.docker.sockets}}},
                       {"podman",
                        {{"enabled", engines.podman.enabled},
                         {"sockets", engines.podman.sockets}}},
                       {"cri",
                        {{"enabled", engines.cri.enabled},
                         {"sockets", engines.cri.sockets}}},
                       {"containerd",
                        {{"enabled", engines.containerd.enabled},
                         {"sockets", engines.containerd.sockets}}}};
}

void to_json(nlohmann::json& j, const PluginConfig& cfg)
{
    j["label_max_len"] = cfg.label_max_len;
    j["with_size"] = cfg.with_size;
    j["engine_timeout"] = cfg.engine_timeout;
    j["host_root"] = cfg.host_root;
    j["hooks"] = cfg.hooks;
    j["log_level"] = cfg.log_level;
    j["engines"] = cfg.engines;
}
