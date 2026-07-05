#include "labctl/cli.hpp"

#include <iostream>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "labctl/backend.hpp"
#include "labctl/catalog.hpp"

namespace labctl {

namespace {

void print_usage(std::ostream& os) {
    os << "usage: labctl <command> [args]\n"
          "\n"
          "commands:\n"
          "  list            List all targets in the catalog\n"
          "  up <name>       Start a target\n"
          "  down <name>     Stop a target\n"
          "  down --all      Stop every currently-running labctl-managed target\n"
          "  status          Show which targets are currently running\n"
          "  logs <name>     Show a running target's container logs\n";
}

std::string join_ports(const Target& t) {
    std::string out;
    bool first = true;
    for (const auto& mapping : t.ports) {
        if (!first) out += ", ";
        first = false;
        out += std::to_string(mapping.second) + "->" + std::to_string(mapping.first);
    }
    return out;
}

int cmd_list(Backend& backend, const Catalog& catalog) {
    if (catalog.empty()) {
        std::cout << "No targets in catalog.\n";
        return 0;
    }

    // One lookup for the whole listing rather than one per target.
    bool unavailable = false;
    std::set<std::string> running;
    try {
        auto names = backend.list_running(catalog);
        running.insert(names.begin(), names.end());
    } catch (const BackendError&) {
        unavailable = true;
    }

    for (const auto& target : catalog.all()) {
        std::string status;
        if (unavailable) {
            status = " [docker unavailable]";
        } else if (running.count(target.name)) {
            status = " [running]";
        }
        std::cout << target.name << status << "\n";
        std::cout << "  " << target.description << "\n";
        std::cout << "  image: " << target.image << "  ports: " << join_ports(target) << "\n";
    }
    return 0;
}

int cmd_up(Backend& backend, const Catalog& catalog, const std::vector<std::string>& rest) {
    if (rest.empty()) {
        std::cerr << "Error: 'up' requires a target name.\n";
        return 2;
    }
    const Target* target = catalog.find(rest[0]);
    if (!target) {
        std::cerr << "Unknown target '" << rest[0]
                  << "'. Run `labctl list` to see available targets.\n";
        return 1;
    }
    try {
        backend.start(*target);
    } catch (const BackendError& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }
    std::cout << "Started '" << target->name << "'.\n";
    if (!target->notes.empty()) {
        std::cout << "  " << target->notes << "\n";
    }
    if (backend.offline()) {
        std::cout << "  (offline: recorded in local state; no container was started)\n";
    }
    return 0;
}

int cmd_down(Backend& backend, const Catalog& catalog, const std::vector<std::string>& rest) {
    bool all = false;
    std::string name;
    for (const auto& arg : rest) {
        if (arg == "--all") {
            all = true;
        } else if (name.empty()) {
            name = arg;
        }
    }

    if (all && !name.empty()) {
        std::cerr << "Error: argument name not allowed with --all.\n";
        return 2;
    }
    if (!all && name.empty()) {
        std::cerr << "Error: specify a target name or use --all.\n";
        return 1;
    }

    if (all) {
        std::vector<std::string> running;
        try {
            running = backend.list_running(catalog);
        } catch (const BackendError& e) {
            std::cerr << "Error: " << e.what() << "\n";
            return 1;
        }
        if (running.empty()) {
            std::cout << "No labctl targets currently running.\n";
            return 0;
        }

        std::vector<std::string> stopped;
        std::vector<std::pair<std::string, std::string>> failed;
        for (const auto& n : running) {
            const Target* target = catalog.find(n);
            if (!target) continue;
            try {
                backend.stop(*target);
                stopped.push_back(n);
            } catch (const BackendError& e) {
                failed.emplace_back(n, e.what());
            }
        }

        if (!stopped.empty()) {
            std::cout << "Stopped:\n";
            for (const auto& n : stopped) std::cout << "  " << n << "\n";
        }
        if (!failed.empty()) {
            std::cerr << "Failed to stop:\n";
            for (const auto& f : failed) std::cerr << "  " << f.first << ": " << f.second << "\n";
            return 1;
        }
        return 0;
    }

    const Target* target = catalog.find(name);
    if (!target) {
        std::cerr << "Unknown target '" << name
                  << "'. Run `labctl list` to see available targets.\n";
        return 1;
    }
    try {
        backend.stop(*target);
    } catch (const BackendError& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }
    std::cout << "Stopped '" << target->name << "'.\n";
    return 0;
}

int cmd_status(Backend& backend, const Catalog& catalog) {
    std::vector<std::string> running;
    try {
        running = backend.list_running(catalog);
    } catch (const BackendError& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }
    if (running.empty()) {
        std::cout << "No labctl targets currently running.\n";
        return 0;
    }
    std::cout << "Running:\n";
    for (const auto& n : running) std::cout << "  " << n << "\n";
    return 0;
}

int cmd_logs(Backend& backend, const Catalog& catalog, const std::vector<std::string>& rest) {
    if (rest.empty()) {
        std::cerr << "Error: 'logs' requires a target name.\n";
        return 2;
    }
    const Target* target = catalog.find(rest[0]);
    if (!target) {
        std::cerr << "Unknown target '" << rest[0]
                  << "'. Run `labctl list` to see available targets.\n";
        return 1;
    }
    try {
        std::cout << backend.logs(*target);
    } catch (const BackendError& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }
    return 0;
}

}  // namespace

int cli_main(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    if (args.empty()) {
        print_usage(std::cerr);
        return 2;
    }
    const std::string command = args[0];
    std::vector<std::string> rest(args.begin() + 1, args.end());

    Catalog catalog;
    try {
        catalog = load_catalog();
    } catch (const CatalogError& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }

    std::unique_ptr<Backend> backend = make_backend();
    if (backend->offline()) {
        std::cerr << "labctl: docker not available -- using local offline state "
                     "(set LABCTL_BACKEND=docker to force real Docker)\n";
    }

    if (command == "list") return cmd_list(*backend, catalog);
    if (command == "up") return cmd_up(*backend, catalog, rest);
    if (command == "down") return cmd_down(*backend, catalog, rest);
    if (command == "status") return cmd_status(*backend, catalog);
    if (command == "logs") return cmd_logs(*backend, catalog, rest);

    std::cerr << "Unknown command '" << command << "'.\n";
    print_usage(std::cerr);
    return 2;
}

}  // namespace labctl
