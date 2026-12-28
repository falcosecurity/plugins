/*
Copyright (C) 2026 The Falco Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

*/

#include <gtest/gtest.h>
#include <reconcile.h>

TEST(reconcile, container_gone)
{
    const live_containers live = {{"7", {"aaaaaaaaaaaa"}}, {"0", {}}};

    EXPECT_FALSE(container_gone(live, 7, "aaaaaaaaaaaa"));
    EXPECT_TRUE(container_gone(live, 7, "bbbbbbbbbbbb"));
    // An engine with no live container at all
    EXPECT_TRUE(container_gone(live, 0, "aaaaaaaaaaaa"));
    // A type that could not be listed, or has no engine to list it
    EXPECT_FALSE(container_gone(live, 11, "bbbbbbbbbbbb"));
}

#ifdef __linux__

#include <atomic>
#include <chrono>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <linux/un.h> // clashes with sys/un.h, and libsinsp includes it
#include <sys/socket.h>
#include <unistd.h>

#include <helpers/threads_helpers.h>
#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <container_tests/plugin_test_var.h>

// A docker daemon that only knows how to list and inspect its containers.
class fake_docker
{
    public:
    // Containers by full ID, with their state
    fake_docker(const std::string& path,
                const std::map<std::string, std::string>& containers):
            m_path(path), m_containers(containers)
    {
        sockaddr_un addr = {};
        addr.sun_family = AF_UNIX;
        strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);
        m_fd = socket(AF_UNIX, SOCK_STREAM, 0);
        EXPECT_EQ(bind(m_fd, (sockaddr*)&addr, sizeof(addr)), 0);
        EXPECT_EQ(listen(m_fd, 16), 0);
        m_threads.emplace_back(
                [this]()
                {
                    int fd;
                    while((fd = accept(m_fd, nullptr, nullptr)) >= 0)
                    {
                        m_clients.push_back(fd);
                        m_threads.emplace_back([this, fd]() { serve(fd); });
                    }
                });
    }

    ~fake_docker()
    {
        shutdown(m_fd, SHUT_RDWR);
        m_threads.front().join();
        for(size_t i = 0; i < m_clients.size(); i++)
        {
            shutdown(m_clients[i], SHUT_RDWR);
            m_threads[i + 1].join();
            close(m_clients[i]);
        }
        close(m_fd);
        unlink(m_path.c_str());
    }

    void set_state(const std::string& id, const std::string& state)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_containers[id] = state;
    }

    void remove_all()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_containers.clear();
    }

    // While set, the lists of containers are built but not sent
    std::atomic<bool> m_hold{false};
    // Whether a list is being held
    std::atomic<bool> m_held{false};

    private:
    void serve(int fd)
    {
        std::string in;
        char buf[4096];
        ssize_t n;
        while((n = read(fd, buf, sizeof(buf))) > 0)
        {
            in.append(buf, n);
            size_t end;
            while((end = in.find("\r\n\r\n")) != std::string::npos)
            {
                auto path = in.substr(0, in.find("\r\n"));
                in.erase(0, end + 4);
                std::string out = "HTTP/1.1 200 OK\r\nAPI-Version: 1.47\r\n"
                                  "Content-Type: application/json\r\n";
                if(path.find("/events") != std::string::npos)
                {
                    // A stream without any event
                    out += "Transfer-Encoding: chunked\r\n\r\n";
                }
                else
                {
                    auto body = respond(path);
                    while(m_hold &&
                          path.find("/containers/json") != std::string::npos)
                    {
                        m_held = true;
                        std::this_thread::sleep_for(
                                std::chrono::milliseconds(1));
                    }
                    out += "Content-Length: " + std::to_string(body.size()) +
                           "\r\n\r\n" + body;
                }
                EXPECT_EQ(write(fd, out.data(), out.size()),
                          (ssize_t)out.size());
            }
        }
    }

    std::string respond(const std::string& path)
    {
        if(path.find("/_ping") != std::string::npos)
        {
            return "";
        }
        if(path.find("/images/") != std::string::npos)
        {
            return "{}";
        }
        std::lock_guard<std::mutex> lock(m_mutex);
        auto list = nlohmann::json::array();
        for(const auto& c : m_containers)
        {
            if(path.find(c.first) != std::string::npos)
            {
                return nlohmann::json{{"Id", c.first},
                                      {"Name", "/" + c.first.substr(0, 12)}}
                        .dump();
            }
            list.push_back({{"Id", c.first}, {"State", c.second}});
        }
        return list.dump();
    }

    std::string m_path;
    std::mutex m_mutex;
    std::map<std::string, std::string> m_containers;
    int m_fd;
    std::vector<int> m_clients;
    std::vector<std::thread> m_threads;
};

// These are regression tests for
// https://github.com/falcosecurity/falco/issues/4097
class container_reconcile : public sinsp_with_test_input
{
    protected:
    const std::string m_socket =
            "/tmp/container_reconcile_" + std::to_string(getpid()) + ".sock";
    filter_check_list m_flist;
    // `container_removed` events received by container name. The plugin keeps
    // the pre-existing containers of the previous tests, that are evicted as
    // well.
    std::map<std::string, int> m_removed;

    void start()
    {
        nlohmann::json config = {{"reconcile_interval", 1}};
        for(const auto engine : {"docker", "podman", "cri", "containerd", "lxc",
                                 "libvirt_lxc", "bpm"})
        {
            config["engines"][engine]["enabled"] = false;
        }
        config["engines"]["docker"] = {{"enabled", true},
                                       {"sockets", {m_socket}}};

        auto plugin_owner = m_inspector.register_plugin(PLUGIN_PATH);
        std::string err;
        ASSERT_TRUE(plugin_owner->init(config.dump(), err)) << "err: " << err;
        m_flist.add_filter_check(m_inspector.new_generic_filtercheck());
        m_flist.add_filter_check(sinsp_plugin::new_filtercheck(plugin_owner));

        add_default_init_thread();
        open_inspector();
    }

    // Host processes keep starting: reads the events they cause, and the async
    // ones, until done or for the given time.
    void read_events(
            std::chrono::milliseconds duration,
            const std::function<bool()>& done = []() { return false; })
    {
        const auto end = std::chrono::steady_clock::now() + duration;
        while(std::chrono::steady_clock::now() < end && !done())
        {
            auto ts = increasing_ts();
            int64_t ret = -1; // failed chroot: the cheapest event that counts
            add_event(ts, INIT_TID, PPME_SYSCALL_CHROOT_X, 2, ret, "/");
            for(auto evt = next_event(); evt != nullptr; evt = next_event())
            {
                if(evt->get_type() == PPME_ASYNCEVENT_E &&
                   get_field_as_string(evt, "evt.asynctype", m_flist) ==
                           "container_removed")
                {
                    m_removed[get_field_as_string(evt, "container.name",
                                                  m_flist)]++;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }
};

TEST_F(container_reconcile, evicts_exited)
{
    const std::string hostpid(64, 'a'), regular(64, 'b'), running(64, 'c');
    fake_docker docker(
            m_socket,
            {{hostpid, "running"}, {regular, "running"}, {running, "running"}});
    ASSERT_NO_FATAL_FAILURE(start());

    // The init process of the regular container is vpid 1, while the one of
    // the hostPID container is not.
    generate_clone_x_event(0, 200, 200, INIT_TID, PPM_CL_CLONE_NEWPID, 1, 1,
                           "init", {"cpu=/docker/" + regular});
    generate_clone_x_event(0, 300, 300, INIT_TID, 0, 300, 300, "init",
                           {"cpu=/docker/" + hostpid});

    // Everything is running: checks go on, nothing is removed.
    read_events(std::chrono::milliseconds(1500));
    ASSERT_TRUE(m_removed.empty());

    docker.set_state(regular, "exited");
    docker.set_state(hostpid, "exited");
    generate_proc_exit_event(300, INIT_TID);
    generate_proc_exit_event(200, INIT_TID);

    // Only the regular container is removed right away, the other one is by
    // the next check. No container is removed twice.
    read_events(std::chrono::milliseconds(100));
    EXPECT_EQ(m_removed[std::string(12, 'b')], 1);
    read_events(std::chrono::milliseconds(2500));
    EXPECT_EQ(m_removed,
              (std::map<std::string, int>{{std::string(12, 'a'), 1},
                                          {std::string(12, 'b'), 1}}));

    // The running container is still cached
    auto evt = generate_execve_enter_and_exit_event(0, 400, 400, 400, INIT_TID,
                                                    "/bin/sh", "sh", "/bin/sh",
                                                    {"cpu=/docker/" + running});
    EXPECT_EQ(get_field_as_string(evt, "container.name", m_flist),
              std::string(12, 'c'));
}

TEST_F(container_reconcile, keeps_restarted)
{
    const std::string restarted(64, 'd');
    fake_docker docker(m_socket, {{restarted, "running"}});
    ASSERT_NO_FATAL_FAILURE(start());

    // The container starts again after docker listed it as exited, but before
    // the plugin gets the answer.
    docker.set_state(restarted, "exited");
    docker.m_hold = true;
    read_events(std::chrono::seconds(5),
                [&]() { return docker.m_held.load(); });
    ASSERT_TRUE(docker.m_held);
    docker.set_state(restarted, "running");
    generate_clone_x_event(0, 300, 300, INIT_TID, 0, 300, 300, "init",
                           {"cpu=/docker/" + restarted});
    docker.m_hold = false;

    read_events(std::chrono::milliseconds(1500));
    EXPECT_EQ(m_removed.count(std::string(12, 'd')), 0);

    // It is evicted once it exits for good
    docker.set_state(restarted, "exited");
    read_events(std::chrono::milliseconds(2500));
    EXPECT_EQ(m_removed[std::string(12, 'd')], 1);
}

TEST_F(container_reconcile, bounds_evictions)
{
    const size_t total = RECONCILE_MAX_EVICTIONS + 100;
    std::map<std::string, std::string> containers;
    for(size_t i = 0; i < total; i++)
    {
        containers[fmt::format("{:012x}{:052}", i + 1, 0)] = "running";
    }
    fake_docker docker(m_socket, containers);
    ASSERT_NO_FATAL_FAILURE(start());

    docker.remove_all();
    read_events(std::chrono::seconds(10),
                [&]() { return m_removed.size() >= RECONCILE_MAX_EVICTIONS; });
    EXPECT_EQ(m_removed.size(), RECONCILE_MAX_EVICTIONS);

    // The next check evicts the others
    read_events(std::chrono::seconds(10),
                [&]() { return m_removed.size() >= total; });
    for(const auto& c : containers)
    {
        EXPECT_EQ(m_removed[c.first.substr(0, 12)], 1);
    }
}

#endif
