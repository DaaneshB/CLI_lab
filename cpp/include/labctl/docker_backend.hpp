#pragma once

#include <stdexcept>
#include <string>
#include <vector>

#include "labctl/backend.hpp"
#include "labctl/catalog.hpp"
#include "labctl/process.hpp"
#include "labctl/target.hpp"

namespace labctl {

// Raised when a docker command fails or docker isn't available. It is a
// BackendError so callers can handle Docker and offline backends uniformly.
class DockerError : public BackendError {
public:
    explicit DockerError(const std::string& msg) : BackendError(msg) {}
};

// Each function takes an explicit runner (defaulting to the real, shell-free
// process runner) so tests can substitute a fake and exercise the command-
// building logic without a Docker daemon.

bool is_running(const Target& target, const Runner& runner = run_process);
void start(const Target& target, const Runner& runner = run_process);
void stop(const Target& target, const Runner& runner = run_process);
std::vector<std::string> list_running(const Catalog& catalog, const Runner& runner = run_process);
std::string logs(const Target& target, const Runner& runner = run_process);

}  // namespace labctl
