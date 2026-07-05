// Minimal, dependency-free test harness for the native labctl port.
//
// Mirrors the intent of the Python test suite: parse catalogs from in-memory
// strings, and exercise the docker backend's command-building against a fake
// runner (no Docker daemon required).

#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <map>
#include <string>
#include <vector>

#include "labctl/backend.hpp"
#include "labctl/catalog.hpp"
#include "labctl/docker_backend.hpp"
#include "labctl/process.hpp"
#include "labctl/store.hpp"
#include "labctl/target.hpp"

namespace {

int g_failures = 0;
int g_checks = 0;

#define CHECK(cond)                                                                     \
    do {                                                                                \
        ++g_checks;                                                                     \
        if (!(cond)) {                                                                  \
            ++g_failures;                                                               \
            std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << ": " << #cond << "\n"; \
        }                                                                               \
    } while (0)

#define CHECK_THROWS(expr, ExType)                                                          \
    do {                                                                                    \
        ++g_checks;                                                                          \
        bool caught = false;                                                                \
        try {                                                                               \
            (void)(expr);                                                                   \
        } catch (const ExType&) {                                                           \
            caught = true;                                                                  \
        } catch (...) {                                                                     \
        }                                                                                   \
        if (!caught) {                                                                      \
            ++g_failures;                                                                    \
            std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << ": expected " #ExType "\n"; \
        }                                                                                   \
    } while (0)

const char* kSampleCatalog =
    "targets:\n"
    "  - name: juice-shop\n"
    "    image: bkimminich/juice-shop\n"
    "    description: \"OWASP Juice Shop\"\n"
    "    ports:\n"
    "      3000: 3000\n"
    "    notes: \"open http://localhost:3000\"\n"
    "  - name: dvwa\n"
    "    image: vulnerables/web-dvwa\n"
    "    description: \"DVWA\"\n"
    "    ports:\n"
    "      80: 8080\n";

// Records docker invocations and returns scripted responses keyed by the
// docker subcommand (argv[1]), e.g. "ps" / "run" / "stop" / "logs".
class FakeRunner {
public:
    struct Response {
        std::string stdout_data;
        int returncode = 0;
    };

    explicit FakeRunner(std::map<std::string, Response> responses = {})
        : responses_(std::move(responses)) {}

    labctl::CommandResult operator()(const std::vector<std::string>& args) {
        calls.push_back(args);
        std::string key = args.size() > 1 ? args[1] : args[0];
        auto it = responses_.find(key);
        if (it == responses_.end()) return {0, "", ""};
        return {it->second.returncode, it->second.stdout_data, ""};
    }

    std::vector<std::vector<std::string>> calls;

private:
    std::map<std::string, Response> responses_;
};

labctl::Target make_target() {
    labctl::Target t;
    t.name = "juice-shop";
    t.image = "bkimminich/juice-shop";
    t.description = "test";
    t.ports = {{3000, 3000}};
    return t;
}

void test_catalog_parsing() {
    labctl::Catalog cat = labctl::parse_catalog_string(kSampleCatalog);
    CHECK(cat.size() == 2);
    CHECK(cat.find("juice-shop") != nullptr);
    CHECK(cat.find("dvwa") != nullptr);
    CHECK(cat.find("nope") == nullptr);

    const labctl::Target* js = cat.find("juice-shop");
    CHECK(js->ports.size() == 1);
    CHECK(js->ports[0].first == 3000 && js->ports[0].second == 3000);
    CHECK(js->container_name() == "labctl-juice-shop");
    CHECK(js->notes == "open http://localhost:3000");  // colons inside value preserved
}

void test_catalog_errors() {
    CHECK_THROWS(labctl::parse_catalog_string("targets:\n  - name: a\n    image: x\n"
                                              "  - name: a\n    image: y\n"),
                 labctl::CatalogError);  // duplicate name
    CHECK_THROWS(labctl::parse_catalog_string("targets:\n  - name: broken\n"),
                 labctl::CatalogError);  // missing image
    CHECK_THROWS(labctl::parse_catalog_string("nothing: here\n"),
                 labctl::CatalogError);  // no targets
    CHECK_THROWS(labctl::parse_catalog_string(
                     "targets:\n  - name: a\n    image: x\n    ports:\n      70000: 80\n"),
                 labctl::CatalogError);  // port out of range
}

void test_is_running() {
    {
        FakeRunner runner({{"ps", {"labctl-juice-shop\n", 0}}});
        CHECK(labctl::is_running(make_target(), std::ref(runner)) == true);
    }
    {
        FakeRunner runner({{"ps", {"some-other-container\n", 0}}});
        CHECK(labctl::is_running(make_target(), std::ref(runner)) == false);
    }
}

void test_start_builds_command() {
    FakeRunner runner({{"ps", {"", 0}}, {"run", {"cid123\n", 0}}});
    labctl::start(make_target(), std::ref(runner));

    std::vector<std::string> run_call;
    for (const auto& c : runner.calls) {
        if (c.size() > 1 && c[1] == "run") run_call = c;
    }
    CHECK(!run_call.empty());
    bool has_name = false, has_port = false, has_image = false;
    for (std::size_t i = 0; i < run_call.size(); ++i) {
        if (run_call[i] == "labctl-juice-shop") has_name = true;
        if (run_call[i] == "3000:3000") has_port = true;
        if (run_call[i] == "bkimminich/juice-shop") has_image = true;
    }
    CHECK(has_name);
    CHECK(has_port);
    CHECK(has_image);
    CHECK(run_call.back() == "bkimminich/juice-shop");
}

void test_start_raises_if_running() {
    FakeRunner runner({{"ps", {"labctl-juice-shop\n", 0}}});
    CHECK_THROWS(labctl::start(make_target(), std::ref(runner)), labctl::DockerError);
}

void test_stop_raises_if_not_running() {
    FakeRunner runner({{"ps", {"", 0}}});
    CHECK_THROWS(labctl::stop(make_target(), std::ref(runner)), labctl::DockerError);
}

void test_list_running_filters() {
    labctl::Catalog cat = labctl::parse_catalog_string(kSampleCatalog);
    FakeRunner runner({{"ps", {"labctl-juice-shop\nlabctl-unrelated\n", 0}}});
    auto running = labctl::list_running(cat, std::ref(runner));
    CHECK(running.size() == 1);
    CHECK(!running.empty() && running[0] == "juice-shop");
}

void test_logs_returns_stdout() {
    FakeRunner runner({{"ps", {"labctl-juice-shop\n", 0}}, {"logs", {"some log output\n", 0}}});
    CHECK(labctl::logs(make_target(), std::ref(runner)) == "some log output\n");
}

void test_docker_not_found() {
    auto missing = [](const std::vector<std::string>&) -> labctl::CommandResult {
        throw labctl::ProcessNotFound("docker command not found");
    };
    CHECK_THROWS(labctl::is_running(make_target(), missing), labctl::DockerError);
    // DockerError is a BackendError, so a BackendError catch covers it too.
    CHECK_THROWS(labctl::is_running(make_target(), missing), labctl::BackendError);
}

void set_env(const char* key, const char* value) {
#ifdef _WIN32
    _putenv_s(key, value);
#else
    setenv(key, value, 1);
#endif
}

void test_local_store() {
    const std::string path = "labctl_test_store.txt";
    std::remove(path.c_str());

    labctl::LocalStore store(path);
    CHECK(store.running().empty());
    CHECK(store.is_running("juice-shop") == false);

    store.mark_running("juice-shop");
    CHECK(store.is_running("juice-shop") == true);

    // A fresh store over the same file sees the persisted state.
    labctl::LocalStore reopened(path);
    CHECK(reopened.is_running("juice-shop") == true);

    store.mark_stopped("juice-shop");
    CHECK(store.is_running("juice-shop") == false);

    std::remove(path.c_str());
}

void test_local_backend_via_make_backend() {
    const std::string state = "labctl_test_backend_state.txt";
    std::remove(state.c_str());
    set_env("LABCTL_STATE", state.c_str());
    set_env("LABCTL_BACKEND", "local");

    auto backend = labctl::make_backend();
    CHECK(backend->offline() == true);

    labctl::Target t = make_target();
    CHECK(backend->is_running(t) == false);

    backend->start(t);
    CHECK(backend->is_running(t) == true);
    CHECK_THROWS(backend->start(t), labctl::BackendError);  // already running

    labctl::Catalog cat = labctl::parse_catalog_string(kSampleCatalog);
    auto running = backend->list_running(cat);
    CHECK(running.size() == 1);
    CHECK(!running.empty() && running[0] == "juice-shop");

    CHECK(backend->logs(t).find("offline") != std::string::npos);

    backend->stop(t);
    CHECK(backend->is_running(t) == false);
    CHECK_THROWS(backend->stop(t), labctl::BackendError);  // not running

    std::remove(state.c_str());
    set_env("LABCTL_BACKEND", "");
    set_env("LABCTL_STATE", "");
}

}  // namespace

int main() {
    test_catalog_parsing();
    test_catalog_errors();
    test_is_running();
    test_start_builds_command();
    test_start_raises_if_running();
    test_stop_raises_if_not_running();
    test_list_running_filters();
    test_logs_returns_stdout();
    test_docker_not_found();
    test_local_store();
    test_local_backend_via_make_backend();

    std::cout << (g_checks - g_failures) << "/" << g_checks << " checks passed\n";
    if (g_failures) {
        std::cerr << g_failures << " check(s) failed\n";
        return 1;
    }
    return 0;
}
