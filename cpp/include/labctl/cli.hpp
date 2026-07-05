#pragma once

namespace labctl {

// Parse argv, load the catalog, and dispatch to the requested subcommand.
// Returns the process exit code.
int cli_main(int argc, char** argv);

}  // namespace labctl
