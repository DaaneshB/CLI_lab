#include "labctl/backend.hpp"

#include <cstdlib>
#include <string>

#include "labctl/docker_backend.hpp"
#include "labctl/process.hpp"
#include "labctl/store.hpp"

namespace labctl {

namespace {

// Real Docker: delegates straight to the docker_backend free functions.
// Those throw DockerError, which is a BackendError, so the CLI's
// catch(BackendError) handles it uniformly.
class DockerBackend : public Backend {
public:
    bool is_running(const Target& target) override { return labctl::is_running(target); }
    void start(const Target& target) override { labctl::start(target); }
    void stop(const Target& target) override { labctl::stop(target); }
    std::vector<std::string> list_running(const Catalog& catalog) override {
        return labctl::list_running(catalog);
    }
    std::string logs(const Target& target) override { return labctl::logs(target); }
    bool offline() const override { return false; }
};

// Offline: tracks "running" targets in a local file. No containers are
// launched; this exists so labctl is usable (and demoable) without Docker.
class LocalBackend : public Backend {
public:
    bool is_running(const Target& target) override { return store_.is_running(target.name); }

    void start(const Target& target) override {
        if (store_.is_running(target.name)) {
            throw BackendError("'" + target.name + "' is already running");
        }
        try {
            store_.mark_running(target.name);
        } catch (const std::exception& e) {
            throw BackendError(e.what());
        }
    }

    void stop(const Target& target) override {
        if (!store_.is_running(target.name)) {
            throw BackendError("'" + target.name + "' is not running");
        }
        try {
            store_.mark_stopped(target.name);
        } catch (const std::exception& e) {
            throw BackendError(e.what());
        }
    }

    std::vector<std::string> list_running(const Catalog& catalog) override {
        std::set<std::string> running = store_.running();
        std::vector<std::string> result;
        for (const auto& target : catalog.all()) {
            if (running.count(target.name)) result.push_back(target.name);
        }
        return result;
    }

    std::string logs(const Target& target) override {
        if (!store_.is_running(target.name)) {
            throw BackendError("'" + target.name + "' is not running");
        }
        return "[offline mode] no container logs available for '" + target.name +
               "' -- start Docker for real logs.\n";
    }

    bool offline() const override { return true; }

private:
    LocalStore store_;
};

// Is the `docker` CLI on PATH at all? We don't care whether the daemon is up
// here -- if the binary is missing we go offline; if it's present but the
// daemon is down, the docker backend will surface that per-command.
bool docker_cli_present() {
    try {
        run_process({"docker", "version", "--format", "{{.Server.Version}}"});
        return true;
    } catch (const ProcessNotFound&) {
        return false;
    }
}

}  // namespace

std::unique_ptr<Backend> make_backend() {
    if (const char* forced = std::getenv("LABCTL_BACKEND")) {
        std::string value = forced;
        if (value == "local") return std::make_unique<LocalBackend>();
        if (value == "docker") return std::make_unique<DockerBackend>();
    }
    if (docker_cli_present()) return std::make_unique<DockerBackend>();
    return std::make_unique<LocalBackend>();
}

}  // namespace labctl
