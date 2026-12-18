// Telemetry event model.
//
// Every sensor (the /proc collector today; eBPF and the Windows driver later)
// normalizes what it observes into a flat `Event`: a type plus a bag of
// string fields. Keeping events uniform means the detection engine never needs
// to know which sensor produced them.
#pragma once

#include <cstdint>
#include <map>
#include <string>

namespace argus {

enum class EventType { Process, File, Network, Unknown };

std::string to_string(EventType t);
EventType event_type_from_string(const std::string& s);

/// A single normalized observation. Common process fields: image, comm,
/// cmdline, pid, ppid, parent_image, user.
struct Event {
    EventType type = EventType::Unknown;
    std::map<std::string, std::string> fields;
    int64_t timestamp_ms = 0;

    std::string get(const std::string& key, const std::string& def = "") const {
        auto it = fields.find(key);
        return it == fields.end() ? def : it->second;
    }
    void set(const std::string& key, const std::string& value) { fields[key] = value; }

    std::string to_json() const;
};

/// Current wall-clock time in milliseconds since the epoch.
int64_t now_ms();

}  // namespace argus
