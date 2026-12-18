#include "argus/event.hpp"

#include <chrono>
#include <sstream>

namespace argus {

std::string to_string(EventType t) {
    switch (t) {
        case EventType::Process: return "process";
        case EventType::File: return "file";
        case EventType::Network: return "network";
        default: return "unknown";
    }
}

EventType event_type_from_string(const std::string& s) {
    if (s == "process") return EventType::Process;
    if (s == "file") return EventType::File;
    if (s == "network") return EventType::Network;
    return EventType::Unknown;
}

int64_t now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

// Escape a string for embedding in JSON output.
static std::string esc(const std::string& in) {
    std::string out;
    for (char c : in) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\t': out += "\\t"; break;
            case '\r': out += "\\r"; break;
            default: out += c;
        }
    }
    return out;
}

std::string Event::to_json() const {
    std::ostringstream os;
    os << "{\"type\":\"" << to_string(type) << "\",\"timestamp_ms\":" << timestamp_ms
       << ",\"fields\":{";
    bool first = true;
    for (const auto& [k, v] : fields) {
        if (!first) os << ",";
        first = false;
        os << "\"" << esc(k) << "\":\"" << esc(v) << "\"";
    }
    os << "}}";
    return os.str();
}

}  // namespace argus
