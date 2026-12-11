#include <gtest/gtest.h>
#include <container_cache.h>

namespace
{
container_info::ptr_t make_container(const std::string& id,
                                     const std::string& image,
                                     bool is_pod_sandbox = false)
{
    auto c = std::make_shared<container_info>();
    c->m_id = id;
    c->m_type = CT_DOCKER;
    c->m_image = image;
    c->m_is_pod_sandbox = is_pod_sandbox;
    return c;
}

void expect_counts(const container_cache& cache, uint64_t n_containers,
                   uint64_t n_missing_images)
{
    EXPECT_EQ(cache.n_containers(), n_containers);
    EXPECT_EQ(cache.n_missing_images(), n_missing_images);
}
} // namespace

TEST(container_cache, host_is_not_counted)
{
    container_cache cache;
    cache.set("", container_info::host_container_info());
    EXPECT_EQ(cache.size(), 1u);
    expect_counts(cache, 0, 0);

    // A capture written by dump() replays the host under its own id
    cache.set(HOST_CONTAINER_ID, container_info::host_container_info());
    cache.set("a", make_container("a", ""));
    expect_counts(cache, 1, 1);

    EXPECT_TRUE(cache.erase(""));
    EXPECT_TRUE(cache.erase(HOST_CONTAINER_ID));
    expect_counts(cache, 1, 1);
}

TEST(container_cache, set_replaces_the_counts_of_the_old_entry)
{
    container_cache cache;
    cache.set("a", make_container("a", ""));
    expect_counts(cache, 1, 1);

    cache.set("a", make_container("a", ""));
    expect_counts(cache, 1, 1);

    cache.set("a", make_container("a", "busybox"));
    expect_counts(cache, 1, 0);

    cache.set("a", make_container("a", ""));
    expect_counts(cache, 1, 1);
}

TEST(container_cache, pod_sandbox_is_not_missing_an_image)
{
    container_cache cache;
    cache.set("s", make_container("s", "", true));
    expect_counts(cache, 1, 0);

    cache.set("s", make_container("s", ""));
    expect_counts(cache, 1, 1);
    cache.set("s", make_container("s", "", true));
    expect_counts(cache, 1, 0);

    cache.erase("s");
    expect_counts(cache, 0, 0);
}

TEST(container_cache, insert_keeps_the_existing_entry)
{
    container_cache cache;
    EXPECT_TRUE(cache.insert("a", make_container("a", "busybox")));
    EXPECT_FALSE(cache.insert("a", make_container("a", "")));
    EXPECT_EQ(cache.at("a")->m_image, "busybox");
    expect_counts(cache, 1, 0);
}

TEST(container_cache, erase_uncounts_the_cached_entry)
{
    container_cache cache;
    cache.set("a", make_container("a", ""));
    cache.set("b", make_container("b", "nginx"));
    expect_counts(cache, 2, 1);

    EXPECT_TRUE(cache.erase("a"));
    expect_counts(cache, 1, 0);
    EXPECT_FALSE(cache.erase("a"));
    EXPECT_FALSE(cache.erase("unknown"));
    expect_counts(cache, 1, 0);
}

TEST(container_cache, clear)
{
    container_cache cache;
    cache.set("", container_info::host_container_info());
    cache.set("a", make_container("a", ""));
    cache.clear();
    EXPECT_EQ(cache.size(), 0u);
    expect_counts(cache, 0, 0);

    cache.set("a", make_container("a", ""));
    expect_counts(cache, 1, 1);
}
