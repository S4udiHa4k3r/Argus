// An alert is a rule that fired on an event.
#pragma once

#include <string>

#include "argus/event.hpp"
#include "argus/rule.hpp"

namespace argus {

struct Alert {
    std::string rule_id;
    std::string title;
    std::string description;
    std::string mitre;
    Severity severity = Severity::Medium;
    Event event;
    int64_t timestamp_ms = 0;

    /// One-line, colourless terminal representation.
    std::string to_text() const;
    /// Structured line for forwarding to a SIEM / the ARGUS server.
    std::string to_json() const;
};

}  // namespace argus
