#pragma once

#include <map>
#include <stdexcept>
#include <string>
#include <vector>

#include "labctl/target.hpp"

namespace labctl {

// Raised when the catalog file is missing or malformed.
class CatalogError : public std::runtime_error {
public:
    explicit CatalogError(const std::string& msg) : std::runtime_error(msg) {}
};

// An ordered collection of targets with name-based lookup. Iteration order
// matches the order entries appear in the catalog file.
class Catalog {
public:
    // Append a target. Throws CatalogError on a duplicate name.
    void add(Target target);

    // Look up a target by name, or nullptr if absent.
    const Target* find(const std::string& name) const;

    const std::vector<Target>& all() const { return targets_; }
    bool empty() const { return targets_.empty(); }
    std::size_t size() const { return targets_.size(); }

private:
    std::vector<Target> targets_;
    std::map<std::string, std::size_t> index_;
};

// Load the catalog from `path`, or from the default location when empty.
Catalog load_catalog(const std::string& path = "");

// Parse a catalog directly from an in-memory string (used by tests).
Catalog parse_catalog_string(const std::string& text, const std::string& src = "<string>");

// The default catalog path (env LABCTL_CATALOG, else next to the executable).
std::string default_catalog_path();

}  // namespace labctl
