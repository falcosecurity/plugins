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

#include <cstddef>
#include <string>
#include <unordered_map>
#include <unordered_set>

// How many containers a single reconcile evicts at most, the next ones evict
// the rest. The queue of async events holds 4096 of them and drops the
// others: leave room for the ones of the containers being added meanwhile.
constexpr size_t RECONCILE_MAX_EVICTIONS = 2000;

// The IDs of the live containers by CT_ type, for each type whose engines all
// answered (see LiveContainers() in the go-worker).
using live_containers =
        std::unordered_map<std::string, std::unordered_set<std::string>>;

// Whether the container of the given CT_ type is known to have exited or been
// removed. A container of a type that is not in live is not known to be gone.
inline bool container_gone(const live_containers& live, int type,
                           const std::string& id)
{
    auto ids = live.find(std::to_string(type));
    return ids != live.end() && ids->second.count(id) == 0;
}
