#include "labctl/catalog.hpp"

#include <cstdlib>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <limits.h>
#include <unistd.h>
#endif

namespace labctl {

// ---------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------

void Catalog::add(Target target) {
    if (index_.count(target.name)) {
        throw CatalogError("Duplicate target name in catalog: '" + target.name + "'");
    }
    index_[target.name] = targets_.size();
    targets_.push_back(std::move(target));
}

const Target* Catalog::find(const std::string& name) const {
    auto it = index_.find(name);
    if (it == index_.end()) return nullptr;
    return &targets_[it->second];
}

// ---------------------------------------------------------------------------
// A tiny YAML parser for the restricted catalog format.
//
// We deliberately do NOT pull in a general YAML library: the catalog is a
// small, hand-maintained file with a fixed shape, and staying dependency-free
// keeps the trusted surface tiny. We accept exactly the structure documented
// in the README (a top-level `targets:` list, each item a mapping with
// name/image/description/ports/notes, ports being int->int).
// ---------------------------------------------------------------------------

namespace {

std::string rstrip(std::string s) {
    while (!s.empty() &&
           (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.pop_back();
    }
    return s;
}

std::string strip(const std::string& s) {
    std::size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
    return rstrip(s.substr(i));
}

std::size_t indent_of(const std::string& line) {
    std::size_t i = 0;
    while (i < line.size() && line[i] == ' ') ++i;
    return i;
}

// Drop a trailing "  # comment", but only when the '#' is outside quotes and
// preceded by whitespace (matching YAML's inline-comment rule).
std::string strip_inline_comment(const std::string& s) {
    bool in_single = false, in_double = false;
    for (std::size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if (c == '\'' && !in_double) {
            in_single = !in_single;
        } else if (c == '"' && !in_single) {
            in_double = !in_double;
        } else if (c == '#' && !in_single && !in_double &&
                   (i == 0 || s[i - 1] == ' ' || s[i - 1] == '\t')) {
            return s.substr(0, i);
        }
    }
    return s;
}

std::string unquote(std::string v) {
    v = strip(v);
    if (v.size() >= 2 &&
        ((v.front() == '"' && v.back() == '"') || (v.front() == '\'' && v.back() == '\''))) {
        return v.substr(1, v.size() - 2);
    }
    return v;
}

// Split "key: value" at the first colon. Returns false if there is no colon.
bool split_kv(const std::string& content, std::string& key, std::string& val) {
    auto pos = content.find(':');
    if (pos == std::string::npos) return false;
    key = strip(content.substr(0, pos));
    val = strip(content.substr(pos + 1));
    return true;
}

int parse_port(const std::string& s, const std::string& src) {
    try {
        std::size_t consumed = 0;
        int v = std::stoi(s, &consumed);
        if (consumed != s.size() || v < 1 || v > 65535) {
            throw std::out_of_range(s);
        }
        return v;
    } catch (const std::exception&) {
        throw CatalogError("Catalog has an invalid port value '" + s +
                           "' (must be an integer 1-65535): " + src);
    }
}

}  // namespace

Catalog parse_catalog_string(const std::string& text, const std::string& src) {
    std::istringstream in(text);
    Catalog catalog;

    Target current;
    bool have_target = false;
    bool seen_targets = false;
    bool in_ports = false;
    std::size_t ports_indent = 0;

    auto assign_field = [&](const std::string& key, const std::string& val) {
        if (key == "name") {
            current.name = unquote(val);
        } else if (key == "image") {
            current.image = unquote(val);
        } else if (key == "description") {
            current.description = unquote(val);
        } else if (key == "notes") {
            current.notes = unquote(val);
        } else if (key == "ports") {
            in_ports = true;  // ports_indent set by caller
        }
        // Unknown keys are ignored, matching how a YAML loader would leave
        // them unused by the consuming code.
    };

    auto flush = [&]() {
        if (!have_target) return;
        if (current.name.empty()) {
            throw CatalogError("Catalog entry missing required field 'name': " + src);
        }
        if (current.image.empty()) {
            throw CatalogError("Catalog entry '" + current.name +
                               "' missing required field 'image'");
        }
        catalog.add(current);  // throws on duplicate name
        current = Target{};
        have_target = false;
    };

    std::string raw;
    while (std::getline(in, raw)) {
        std::string noc = strip_inline_comment(raw);
        std::string content = strip(noc);
        if (content.empty()) continue;
        std::size_t ind = indent_of(noc);

        if (content == "targets:" && ind == 0) {
            seen_targets = true;
            in_ports = false;
            continue;
        }

        if (content == "-" || content.rfind("- ", 0) == 0) {
            flush();
            have_target = true;
            in_ports = false;
            std::string rest = (content == "-") ? "" : strip(content.substr(2));
            if (!rest.empty()) {
                std::string k, v;
                if (split_kv(rest, k, v)) {
                    if (k == "ports") ports_indent = ind;
                    assign_field(k, v);
                }
            }
            continue;
        }

        if (in_ports && ind > ports_indent) {
            std::string k, v;
            if (split_kv(content, k, v)) {
                current.ports.emplace_back(parse_port(k, src), parse_port(v, src));
            }
            continue;
        }

        in_ports = false;
        std::string k, v;
        if (!split_kv(content, k, v)) continue;
        if (k == "ports") ports_indent = ind;
        assign_field(k, v);
    }
    flush();

    if (!seen_targets || catalog.empty()) {
        throw CatalogError("Catalog file has no 'targets' entries: " + src);
    }
    return catalog;
}

// ---------------------------------------------------------------------------
// Path resolution
// ---------------------------------------------------------------------------

namespace {

std::string executable_dir() {
#ifdef _WIN32
    char buf[MAX_PATH];
    DWORD n = GetModuleFileNameA(nullptr, buf, MAX_PATH);
    std::string p(buf, n);
    auto pos = p.find_last_of("\\/");
    return pos == std::string::npos ? "." : p.substr(0, pos);
#else
    char buf[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return ".";
    std::string p(buf, static_cast<std::size_t>(n));
    auto pos = p.find_last_of('/');
    return pos == std::string::npos ? "." : p.substr(0, pos);
#endif
}

bool file_exists(const std::string& path) {
    std::ifstream f(path);
    return static_cast<bool>(f);
}

}  // namespace

std::string default_catalog_path() {
    if (const char* env = std::getenv("LABCTL_CATALOG")) {
        return env;
    }
    return executable_dir() + "/data/catalog.yaml";
}

Catalog load_catalog(const std::string& path) {
    std::string resolved = path;
    if (resolved.empty()) {
        // Try, in order: env/next-to-binary, cwd, and the repo layout, so the
        // tool works both installed and when run straight from a build tree.
        const std::string candidates[] = {
            default_catalog_path(),
            "data/catalog.yaml",
            "cpp/data/catalog.yaml",
            "labctl/data/catalog.yaml",
        };
        resolved = candidates[0];
        for (const auto& c : candidates) {
            if (file_exists(c)) {
                resolved = c;
                break;
            }
        }
    }

    std::ifstream f(resolved);
    if (!f) {
        throw CatalogError("Catalog file not found: " + resolved);
    }
    std::stringstream ss;
    ss << f.rdbuf();
    return parse_catalog_string(ss.str(), resolved);
}

}  // namespace labctl
