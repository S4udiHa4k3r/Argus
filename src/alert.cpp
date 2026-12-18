#include "argus/alert.hpp"

#include <sstream>

namespace argus {

std::string Alert::to_text() const {
    std::ostringstream os;
    std::string sev = to_string(severity);
    for (auto& c : sev) c = std::toupper((unsigned char)c);
    os << "[" << sev << "] " << title << " (" << rule_id << ")";
    std::string image = event.get("image");
    std::string pid = event.get("pid");
    if (!image.empty()) os << "\n    process: " << image << (pid.empty() ? "" : " (pid " + pid + ")");
    std::string parent = event.get("parent_image");
    if (!parent.empty()) os << "\n    parent:  " << parent;
    std::string cmd = event.get("cmdline");
    if (!cmd.empty()) os << "\n    cmdline: " << cmd;
    if (!mitre.empty()) os << "\n    att&ck:  " << mitre;
    return os.str();
}

std::string Alert::to_json() const {
    std::ostringstream os;
    os << "{\"rule_id\":\"" << rule_id << "\",\"title\":\"" << title
       << "\",\"severity\":\"" << to_string(severity) << "\"";
    if (!mitre.empty()) os << ",\"mitre\":\"" << mitre << "\"";
    os << ",\"timestamp_ms\":" << timestamp_ms << ",\"event\":" << event.to_json() << "}";
    return os.str();
}

}  // namespace argus
