#include "argus/collector.hpp"

#include <unistd.h>

#include <cctype>
#include <filesystem>
#include <fstream>
#include <pwd.h>
#include <sstream>

namespace fs = std::filesystem;

namespace argus {

// --- small procfs helpers --------------------------------------------------

static std::string read_text(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return "";
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// /proc/<pid>/cmdline is NUL-separated; turn it into a space-joined string.
static std::string read_cmdline(int pid) {
    std::string raw = read_text("/proc/" + std::to_string(pid) + "/cmdline");
    for (char& c : raw)
        if (c == '\0') c = ' ';
    while (!raw.empty() && raw.back() == ' ') raw.pop_back();
    return raw;
}

// Resolve /proc/<pid>/exe to the backing executable path.
static std::string read_exe(int pid) {
    std::error_code ec;
    fs::path target = fs::read_symlink("/proc/" + std::to_string(pid) + "/exe", ec);
    return ec ? "" : target.string();
}

// Parse PPid and Uid out of /proc/<pid>/status.
static void read_status(int pid, int& ppid, std::string& user) {
    std::ifstream in("/proc/" + std::to_string(pid) + "/status");
    std::string line;
    ppid = 0;
    while (std::getline(in, line)) {
        if (line.rfind("PPid:", 0) == 0) {
            ppid = std::atoi(line.c_str() + 5);
        } else if (line.rfind("Uid:", 0) == 0) {
            int uid = std::atoi(line.c_str() + 4);
            if (struct passwd* pw = getpwuid(uid))
                user = pw->pw_name;
            else
                user = std::to_string(uid);
        }
    }
}

static bool is_pid_dir(const std::string& name) {
    if (name.empty()) return false;
    for (char c : name)
        if (!std::isdigit((unsigned char)c)) return false;
    return true;
}

// --- collector -------------------------------------------------------------

size_t ProcCollector::poll(const EventCallback& cb) {
    size_t emitted = 0;
    std::error_code ec;

    for (const auto& entry : fs::directory_iterator("/proc", ec)) {
        const std::string name = entry.path().filename().string();
        if (!is_pid_dir(name)) continue;
        int pid = std::atoi(name.c_str());

        // Already known: nothing to emit.
        if (seen_.count(pid)) continue;
        seen_.insert(pid);

        // On the very first scan we only record the baseline.
        if (!baselined_) continue;

        Event ev;
        ev.type = EventType::Process;
        ev.timestamp_ms = now_ms();
        ev.set("pid", std::to_string(pid));
        ev.set("image", read_exe(pid));
        ev.set("cmdline", read_cmdline(pid));

        int ppid = 0;
        std::string user;
        read_status(pid, ppid, user);
        ev.set("ppid", std::to_string(ppid));
        ev.set("user", user);
        if (ppid > 0) ev.set("parent_image", read_exe(ppid));

        cb(ev);
        ++emitted;
    }

    baselined_ = true;
    return emitted;
}

}  // namespace argus
