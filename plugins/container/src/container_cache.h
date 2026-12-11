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

#pragma once

#include "container_info.h"

#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>

// The container table, keyed by container id. It keeps the counts reported by
// the n_containers and n_missing_container_images metrics up to date on every
// mutation, using the entry being added and the one being replaced or erased,
// so that reading them is O(1). Entries are immutable, so an entry still
// counts the same way when it leaves the table.
class container_cache
{
    public:
    using entry_t = std::shared_ptr<const container_info>;
    using map_t = std::unordered_map<std::string, entry_t>;
    using const_iterator = map_t::const_iterator;

    // Adds the entry, replacing any entry with the same id.
    void set(const std::string& id, entry_t info)
    {
        auto& slot = m_containers[id];
        remove_counts(slot);
        add_counts(info);
        slot = std::move(info);
    }

    // Adds the entry unless there is already one with the same id.
    bool insert(const std::string& id, const entry_t& info)
    {
        auto [it, inserted] = m_containers.emplace(id, info);
        if(inserted)
        {
            add_counts(it->second);
        }
        return inserted;
    }

    bool erase(const std::string& id)
    {
        auto it = m_containers.find(id);
        if(it == m_containers.end())
        {
            return false;
        }
        remove_counts(it->second);
        m_containers.erase(it);
        return true;
    }

    void clear()
    {
        m_containers.clear();
        m_n_containers = 0;
        m_n_missing_images = 0;
    }

    const_iterator find(const std::string& id) const
    {
        return m_containers.find(id);
    }
    const_iterator begin() const { return m_containers.begin(); }
    const_iterator end() const { return m_containers.end(); }
    size_t count(const std::string& id) const { return m_containers.count(id); }
    const entry_t& at(const std::string& id) const
    {
        return m_containers.at(id);
    }
    // Includes the host entry.
    size_t size() const { return m_containers.size(); }

    // The entries other than the host.
    uint64_t n_containers() const { return m_n_containers; }
    // The containers, other than pod sandboxes, without an image.
    uint64_t n_missing_images() const { return m_n_missing_images; }

    private:
    static bool is_container(const entry_t& c)
    {
        return c != nullptr && c->m_type != CT_HOST;
    }
    static bool is_missing_image(const entry_t& c)
    {
        return is_container(c) && !c->m_is_pod_sandbox && c->m_image.empty();
    }

    void add_counts(const entry_t& c)
    {
        m_n_containers += is_container(c);
        m_n_missing_images += is_missing_image(c);
    }
    void remove_counts(const entry_t& c)
    {
        m_n_containers -= is_container(c);
        m_n_missing_images -= is_missing_image(c);
    }

    map_t m_containers;
    uint64_t m_n_containers = 0;
    uint64_t m_n_missing_images = 0;
};
