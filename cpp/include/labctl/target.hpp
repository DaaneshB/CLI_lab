#pragma once

#include <string>
#include <utility>
#include <vector>

namespace labctl {

// A single lab target, as described by one entry in catalog.yaml.
struct Target {
    std::string name;
    std::string image;
    std::string description;
    // (container_port, host_port) pairs, kept in catalog order.
    std::vector<std::pair<int, int>> ports;
    std::string notes;

    // The Docker container name labctl uses for this target. Prefixed so we
    // can find our own containers with `docker ps --filter name=labctl-`
    // without ever touching unrelated containers on the user's machine.
    std::string container_name() const { return "labctl-" + name; }
};

}  // namespace labctl
