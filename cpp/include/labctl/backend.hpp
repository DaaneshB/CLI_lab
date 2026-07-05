#pragma once

#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "labctl/catalog.hpp"
#include "labctl/target.hpp"

namespace labctl {

// Base error for any backend operation. DockerError derives from this, so a
// single `catch (const BackendError&)` in the CLI covers both the real Docker
// backend and the offline local-state backend.
class BackendError : public std::runtime_error {
public:
    explicit BackendError(const std::string& msg) : std::runtime_error(msg) {}
};

// Abstraction over "where do targets actually run". Two implementations:
//   * DockerBackend -- shells out to `docker` (the real thing).
//   * LocalBackend  -- records state in a local file when Docker is absent,
//                      so the tool stays usable offline.
class Backend {
public:
    virtual ~Backend() = default;

    virtual bool is_running(const Target& target) = 0;
    virtual void start(const Target& target) = 0;
    virtual void stop(const Target& target) = 0;
    virtual std::vector<std::string> list_running(const Catalog& catalog) = 0;
    virtual std::string logs(const Target& target) = 0;

    // True for the local-state backend (no real containers).
    virtual bool offline() const = 0;
};

// Choose a backend: the real Docker backend when the `docker` CLI is present,
// otherwise the offline local-state backend. Honors LABCTL_BACKEND=docker|local
// to force a specific one.
std::unique_ptr<Backend> make_backend();

}  // namespace labctl
