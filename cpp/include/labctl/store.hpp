#pragma once

#include <set>
#include <string>

namespace labctl {

// A tiny file-backed record of which targets are "running". Used by the
// offline backend so labctl remains usable on a machine without Docker: the
// state is a plain-text file (one target name per line), keeping the port
// dependency-free.
//
// The store is intentionally simple and best-effort: it reads the file on
// each query and rewrites it on each mutation. That is fine for the handful
// of targets a home lab has, and avoids holding any long-lived handle.
class LocalStore {
public:
    // Construct against `path`, or the default location when empty
    // (env LABCTL_STATE, else labctl-state.txt beside the catalog).
    explicit LocalStore(std::string path = "");

    std::set<std::string> running() const;
    bool is_running(const std::string& name) const;

    // Mutations rewrite the backing file; throw std::runtime_error if it
    // cannot be written.
    void mark_running(const std::string& name);
    void mark_stopped(const std::string& name);

    const std::string& path() const { return path_; }

private:
    void write(const std::set<std::string>& names) const;

    std::string path_;
};

// The default state-file path (env LABCTL_STATE, else beside the catalog).
std::string default_state_path();

}  // namespace labctl
