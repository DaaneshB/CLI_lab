#include "labctl/process.hpp"

#include <stdexcept>
#include <thread>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <cerrno>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace labctl {

#ifdef _WIN32

namespace {

// Quote a single argument per the CommandLineToArgvW parsing rules, so that
// building one command line from an argv vector round-trips back to the same
// arguments. We never hand this string to a shell -- CreateProcess does not
// use one -- so there is no shell metacharacter to worry about, only the
// argv-splitting quoting.
std::string win_quote(const std::string& arg) {
    if (!arg.empty() && arg.find_first_of(" \t\"") == std::string::npos) {
        return arg;
    }
    std::string out = "\"";
    std::size_t backslashes = 0;
    for (char c : arg) {
        if (c == '\\') {
            ++backslashes;
        } else if (c == '"') {
            out.append(backslashes * 2 + 1, '\\');
            out.push_back('"');
            backslashes = 0;
        } else {
            if (backslashes) {
                out.append(backslashes, '\\');
                backslashes = 0;
            }
            out.push_back(c);
        }
    }
    out.append(backslashes * 2, '\\');
    out.push_back('"');
    return out;
}

std::string read_handle(HANDLE h) {
    std::string out;
    char buf[4096];
    DWORD n = 0;
    while (ReadFile(h, buf, sizeof(buf), &n, nullptr) && n > 0) {
        out.append(buf, n);
    }
    return out;
}

}  // namespace

CommandResult run_process(const std::vector<std::string>& args) {
    if (args.empty()) {
        throw std::invalid_argument("run_process: empty argv");
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE out_rd = nullptr, out_wr = nullptr, err_rd = nullptr, err_wr = nullptr;
    if (!CreatePipe(&out_rd, &out_wr, &sa, 0)) {
        throw std::runtime_error("failed to create pipe");
    }
    if (!CreatePipe(&err_rd, &err_wr, &sa, 0)) {
        CloseHandle(out_rd);
        CloseHandle(out_wr);
        throw std::runtime_error("failed to create pipe");
    }
    // The read ends stay in this process only.
    SetHandleInformation(out_rd, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_rd, HANDLE_FLAG_INHERIT, 0);

    std::string cmdline;
    for (std::size_t i = 0; i < args.size(); ++i) {
        if (i) cmdline.push_back(' ');
        cmdline += win_quote(args[i]);
    }
    std::vector<char> mutable_cmd(cmdline.begin(), cmdline.end());
    mutable_cmd.push_back('\0');

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = out_wr;
    si.hStdError = err_wr;

    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessA(nullptr, mutable_cmd.data(), nullptr, nullptr,
                             TRUE, 0, nullptr, nullptr, &si, &pi);

    // Close our copies of the write ends so the readers see EOF once the
    // child (and any children that inherited them) exit.
    CloseHandle(out_wr);
    CloseHandle(err_wr);

    if (!ok) {
        DWORD e = GetLastError();
        CloseHandle(out_rd);
        CloseHandle(err_rd);
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) {
            throw ProcessNotFound(args[0] +
                                  " command not found -- install it and make sure it's on your PATH");
        }
        throw std::runtime_error("CreateProcess failed for " + args[0]);
    }

    std::string out, err;
    std::thread t_out([&] { out = read_handle(out_rd); });
    std::thread t_err([&] { err = read_handle(err_rd); });
    t_out.join();
    t_err.join();
    CloseHandle(out_rd);
    CloseHandle(err_rd);

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    return CommandResult{static_cast<int>(code), std::move(out), std::move(err)};
}

#else  // POSIX

namespace {

std::string read_fd(int fd) {
    std::string out;
    char buf[4096];
    ssize_t n;
    while ((n = ::read(fd, buf, sizeof(buf))) > 0) {
        out.append(buf, static_cast<std::size_t>(n));
    }
    return out;
}

}  // namespace

CommandResult run_process(const std::vector<std::string>& args) {
    if (args.empty()) {
        throw std::invalid_argument("run_process: empty argv");
    }

    int out_pipe[2];
    int err_pipe[2];
    if (pipe(out_pipe) != 0) {
        throw std::runtime_error("failed to create pipe");
    }
    if (pipe(err_pipe) != 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        throw std::runtime_error("failed to create pipe");
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        close(err_pipe[0]);
        close(err_pipe[1]);
        throw std::runtime_error("fork failed");
    }

    if (pid == 0) {
        // Child: wire pipes to stdout/stderr and exec with an explicit argv.
        dup2(out_pipe[1], STDOUT_FILENO);
        dup2(err_pipe[1], STDERR_FILENO);
        close(out_pipe[0]);
        close(out_pipe[1]);
        close(err_pipe[0]);
        close(err_pipe[1]);

        std::vector<char*> argv;
        argv.reserve(args.size() + 1);
        for (const auto& a : args) {
            argv.push_back(const_cast<char*>(a.c_str()));
        }
        argv.push_back(nullptr);

        execvp(argv[0], argv.data());
        // Only reached if exec failed (e.g. binary not found).
        _exit(127);
    }

    // Parent.
    close(out_pipe[1]);
    close(err_pipe[1]);

    std::string out, err;
    std::thread t_out([&] { out = read_fd(out_pipe[0]); });
    std::thread t_err([&] { err = read_fd(err_pipe[0]); });
    t_out.join();
    t_err.join();
    close(out_pipe[0]);
    close(err_pipe[0]);

    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    if (code == 127) {
        throw ProcessNotFound(args[0] +
                              " command not found -- install it and make sure it's on your PATH");
    }
    return CommandResult{code, std::move(out), std::move(err)};
}

#endif

}  // namespace labctl
