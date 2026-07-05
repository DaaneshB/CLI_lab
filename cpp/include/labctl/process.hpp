#pragma once

#include <exception>
#include <functional>
#include <string>
#include <vector>

namespace labctl {

// The captured result of running a child process.
struct CommandResult {
    int returncode = 0;
    std::string stdout_data;
    std::string stderr_data;
};

// Thrown when the executable itself cannot be launched (e.g. `docker` is not
// installed / not on PATH). Distinct from a process that runs and exits
// non-zero, which is reported through CommandResult::returncode.
class ProcessNotFound : public std::exception {
public:
    explicit ProcessNotFound(std::string msg) : msg_(std::move(msg)) {}
    const char* what() const noexcept override { return msg_.c_str(); }

private:
    std::string msg_;
};

// A runner takes an argv vector (argv[0] is the program) and returns its
// result. Injecting this makes the docker backend testable without a real
// Docker daemon -- tests substitute a fake runner.
using Runner = std::function<CommandResult(const std::vector<std::string>&)>;

// Default runner: spawns the process directly with NO shell, capturing
// stdout and stderr separately.
//
// Passing an explicit argv (never a single command string handed to a shell)
// is the core security property of this port: target names, image names and
// ports read from the catalog can never be re-interpreted as shell syntax, so
// there is no command-injection surface even if the catalog is attacker-
// influenced.
CommandResult run_process(const std::vector<std::string>& args);

}  // namespace labctl
