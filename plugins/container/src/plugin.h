/*
Copyright (C) 2023 The Falco Authors.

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

#include <asked_containers.h>
#include <consts.h>
#include <macros.h>
#include <matchers/matcher.h>
#include <unordered_map>

enum command_category
{
    CAT_NONE = 0,
    CAT_CONTAINER,
    CAT_HEALTHCHECK,
    CAT_LIVENESS_PROBE,
    CAT_READINESS_PROBE
};

class my_plugin
{
    public:
    //////////////////////////
    // General plugin API
    //////////////////////////

    virtual ~my_plugin() = default;

    std::string get_name();
    std::string get_version();
    std::string get_description();
    std::string get_contact();
    std::string get_required_api_version();
    std::string get_last_error();
    std::string get_required_event_schema_version();
    void destroy();
    falcosecurity::init_schema get_init_schema();
    void parse_init_config(nlohmann::json& config_json);
    bool init(falcosecurity::init_input& in);
    const std::vector<falcosecurity::metric>& get_metrics();

#ifdef _HAS_ASYNC
    //////////////////////////
    // Async capability
    //////////////////////////

    std::vector<std::string> get_async_events();
    std::vector<std::string> get_async_event_sources();
    bool start_async_events(
            std::shared_ptr<falcosecurity::async_event_handler_factory> f);
    bool stop_async_events() noexcept;
    void
    dump(std::unique_ptr<falcosecurity::async_event_handler> async_handler);
#endif

#ifdef _HAS_EXTRACT
    //////////////////////////
    // Extract capability
    //////////////////////////

    std::vector<std::string> get_extract_event_sources();
    std::vector<falcosecurity::field_info> get_fields();
    bool extract(const falcosecurity::extract_fields_input& in);
#endif

#ifdef _HAS_PARSE
    //////////////////////////
    // Parse capability
    //////////////////////////

    std::vector<std::string> get_parse_event_sources();
    std::vector<falcosecurity::event_type> get_parse_event_types();
    bool parse_async_event(const falcosecurity::parse_event_input& in);
    bool parse_container_event(const falcosecurity::parse_event_input& in);
    bool parse_container_json_event(const falcosecurity::parse_event_input& in);
    bool
    parse_container_json_2_event(const falcosecurity::parse_event_input& in);
    bool parse_exit_process_event(const falcosecurity::parse_event_input& in);
    bool parse_new_process_event(const falcosecurity::parse_event_input& in);
    bool parse_event(const falcosecurity::parse_event_input& in);
#endif

#ifdef _HAS_LISTENING
    //////////////////////////
    // Listening capability
    //////////////////////////
    bool capture_open(const falcosecurity::capture_listen_input& in);
    bool capture_close(const falcosecurity::capture_listen_input& in);
#endif

    //////////////////////////
    // Helpers
    //////////////////////////
#ifdef _HAS_ASYNC
    void
    send_container_removed(const std::shared_ptr<const container_info>& cinfo);
    void reconcile_containers();
#endif
    void on_new_process(const falcosecurity::table_entry& thread_entry,
                        const falcosecurity::table_reader& tr,
                        const falcosecurity::table_writer& tw);
    std::string compute_container_id_for_thread(
            const falcosecurity::table_entry& thread_entry,
            const falcosecurity::table_reader& tr, container_info::ptr_t& info);
    void
    write_thread_category(const std::shared_ptr<const container_info>& cinfo,
                          const falcosecurity::table_entry& thread_entry,
                          const falcosecurity::table_reader& tr,
                          const falcosecurity::table_writer& tw);

    falcosecurity::_internal::ss_plugin_table_input& get_table();

    private:
    // State table
    std::unordered_map<std::string, std::shared_ptr<const container_info>>
            m_containers;
    // Last container enriched from an async event parsing.
    // Used to extract container info from aforementioned async events.
    std::pair<uint64_t, std::shared_ptr<const container_info>> m_last_container;
    // Containers asked to the go-worker through the AskForContainerInfo()
    // API. Avoids asking again while a request may be in flight, and lets a
    // container be asked again once the go-worker has given up on it.
    asked_containers m_asked_containers;
    // Containers whose "container_removed" event has been sent but not parsed
    // yet, so that procexit and reconciliation do not both send it. It expires
    // like a request, in case the event is lost.
    asked_containers m_removing;
    // The containers cached when the reconcile in flight was started, the only
    // ones it can evict.
    std::unordered_map<std::string, std::shared_ptr<const container_info>>
            m_reconcile_candidates;
    bool m_reconciling = false;
    std::chrono::steady_clock::time_point m_next_reconcile;

    std::vector<falcosecurity::metric> m_metrics;

    PluginConfig m_cfg;

    std::unique_ptr<matcher_manager> m_mgr;

    falcosecurity::logger m_logger;

    void* m_async_ctx = nullptr;

    // Last error of the plugin
    std::string m_lasterr;
    // Accessor to the thread table
    falcosecurity::table m_threads_table;
    // Accessors to the thread table "pidns_init_start_ts" field
    falcosecurity::table_field m_threads_field_pidns_init_start_ts;
    // Accessors to the thread table "category" field
    falcosecurity::table_field m_threads_field_category;
    // Accessors to the thread table "vpid" field
    falcosecurity::table_field m_threads_field_vpid;
    // Accessors to the thread table "vtid" field
    falcosecurity::table_field m_threads_field_vtid;
    // Accessors to the thread table "ptid" field
    falcosecurity::table_field m_threads_field_ptid;
    // Accessors to the thread table "args" sub table
    falcosecurity::table_field m_threads_field_args;
    // Accessors to the thread table "args" field values
    falcosecurity::table_field m_args_field;
    // Accessors to the thread table "exe" field
    falcosecurity::table_field m_threads_field_exe;
    // Accessors to the thread table "cgroups" table
    falcosecurity::table_field m_threads_field_cgroups;
    // Accessors to the thread table "cgroups" "second" field, ie: the cgroups
    // path
    falcosecurity::table_field m_cgroups_field_second;
    // Accessors to the thread table "container_id" foreign key field
    falcosecurity::table_field m_container_id_field;
};