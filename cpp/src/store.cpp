#include "labctl/store.hpp"

#include <cstdlib>
#include <fstream>
#include <stdexcept>

#include "labctl/catalog.hpp"

namespace labctl {

std::string default_state_path() {
    if (const char* env = std::getenv("LABCTL_STATE")) {
        return env;
    }
    // Sit next to the catalog file, in the same data directory.
    std::string catalog = default_catalog_path();
    auto pos = catalog.find_last_of("/\\");
    std::string dir = (pos == std::string::npos) ? "." : catalog.substr(0, pos);
    return dir + "/labctl-state.txt";
}

LocalStore::LocalStore(std::string path) : path_(path.empty() ? default_state_path() : std::move(path)) {}

std::set<std::string> LocalStore::running() const {
    std::set<std::string> names;
    std::ifstream f(path_);
    if (!f) return names;  // no file yet == nothing running
    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        // Trim surrounding whitespace.
        std::size_t a = line.find_first_not_of(" \t");
        std::size_t b = line.find_last_not_of(" \t");
        if (a == std::string::npos) continue;
        names.insert(line.substr(a, b - a + 1));
    }
    return names;
}

bool LocalStore::is_running(const std::string& name) const {
    return running().count(name) > 0;
}

void LocalStore::write(const std::set<std::string>& names) const {
    std::ofstream f(path_, std::ios::trunc);
    if (!f) {
        throw std::runtime_error("cannot write local state file: " + path_);
    }
    for (const auto& name : names) {
        f << name << "\n";
    }
}

void LocalStore::mark_running(const std::string& name) {
    auto names = running();
    names.insert(name);
    write(names);
}

void LocalStore::mark_stopped(const std::string& name) {
    auto names = running();
    names.erase(name);
    write(names);
}

}  // namespace labctl
