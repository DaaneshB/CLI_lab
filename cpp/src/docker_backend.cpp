#include "labctl/docker_backend.hpp"

#include <set>
#include <sstream>

namespace labctl {

namespace {

std::string strip(const std::string& s) {
    std::size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
    return s.substr(a, b - a);
}

std::set<std::string> to_lines(const std::string& text) {
    std::set<std::string> lines;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty()) lines.insert(line);
    }
    return lines;
}

// Run a docker command, translating a missing `docker` binary into a
// DockerError with an actionable message.
CommandResult run_docker(const std::vector<std::string>& args, const Runner& runner) {
    try {
        return runner(args);
    } catch (const ProcessNotFound&) {
        throw DockerError(
            "docker command not found -- install Docker and make sure it's on your PATH");
    }
}

}  // namespace

bool is_running(const Target& target, const Runner& runner) {
    CommandResult r = run_docker(
        {"docker", "ps", "--filter", "name=^" + target.container_name() + "$", "--format",
         "{{.Names}}"},
        runner);
    if (r.returncode != 0) {
        throw DockerError("docker ps failed: " + strip(r.stderr_data));
    }
    return to_lines(r.stdout_data).count(target.container_name()) > 0;
}

void start(const Target& target, const Runner& runner) {
    if (is_running(target, runner)) {
        throw DockerError("'" + target.name + "' is already running");
    }

    std::vector<std::string> args = {"docker", "run", "-d", "--rm", "--name",
                                     target.container_name()};
    for (const auto& mapping : target.ports) {
        int container_port = mapping.first;
        int host_port = mapping.second;
        args.push_back("-p");
        args.push_back(std::to_string(host_port) + ":" + std::to_string(container_port));
    }
    args.push_back(target.image);

    CommandResult r = run_docker(args, runner);
    if (r.returncode != 0) {
        throw DockerError("failed to start '" + target.name + "': " + strip(r.stderr_data));
    }
}

void stop(const Target& target, const Runner& runner) {
    if (!is_running(target, runner)) {
        throw DockerError("'" + target.name + "' is not running");
    }
    CommandResult r = run_docker({"docker", "stop", target.container_name()}, runner);
    if (r.returncode != 0) {
        throw DockerError("failed to stop '" + target.name + "': " + strip(r.stderr_data));
    }
}

std::vector<std::string> list_running(const Catalog& catalog, const Runner& runner) {
    CommandResult r = run_docker(
        {"docker", "ps", "--filter", "name=^labctl-", "--format", "{{.Names}}"}, runner);
    if (r.returncode != 0) {
        throw DockerError("docker ps failed: " + strip(r.stderr_data));
    }
    std::set<std::string> running = to_lines(r.stdout_data);

    std::vector<std::string> result;
    for (const auto& target : catalog.all()) {
        if (running.count(target.container_name())) {
            result.push_back(target.name);
        }
    }
    return result;
}

std::string logs(const Target& target, const Runner& runner) {
    if (!is_running(target, runner)) {
        throw DockerError("'" + target.name + "' is not running");
    }
    CommandResult r = run_docker({"docker", "logs", target.container_name()}, runner);
    if (r.returncode != 0) {
        throw DockerError("failed to get logs for '" + target.name + "': " + strip(r.stderr_data));
    }
    return r.stdout_data;
}

}  // namespace labctl
