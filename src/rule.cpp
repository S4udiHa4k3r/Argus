#include "argus/rule.hpp"

#include <algorithm>
#include <regex>

namespace argus {

Op op_from_string(const std::string& s) {
    if (s == "equals" || s == "eq" || s == "is") return Op::Equals;
    if (s == "iequals" || s == "ieq") return Op::IEquals;
    if (s == "contains") return Op::Contains;
    if (s == "startswith") return Op::StartsWith;
    if (s == "endswith") return Op::EndsWith;
    if (s == "regex" || s == "re") return Op::Regex;
    if (s == "in") return Op::In;
    return Op::Equals;
}

std::string to_string(Op op) {
    switch (op) {
        case Op::Equals: return "equals";
        case Op::IEquals: return "iequals";
        case Op::Contains: return "contains";
        case Op::StartsWith: return "startswith";
        case Op::EndsWith: return "endswith";
        case Op::Regex: return "regex";
        case Op::In: return "in";
    }
    return "equals";
}

Severity severity_from_string(const std::string& s) {
    if (s == "info") return Severity::Info;
    if (s == "low") return Severity::Low;
    if (s == "medium" || s == "med") return Severity::Medium;
    if (s == "high") return Severity::High;
    if (s == "critical" || s == "crit") return Severity::Critical;
    return Severity::Medium;
}

std::string to_string(Severity sev) {
    switch (sev) {
        case Severity::Info: return "info";
        case Severity::Low: return "low";
        case Severity::Medium: return "medium";
        case Severity::High: return "high";
        case Severity::Critical: return "critical";
    }
    return "medium";
}

int severity_rank(Severity sev) { return static_cast<int>(sev); }

static std::string lower(std::string v) {
    std::transform(v.begin(), v.end(), v.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return v;
}

bool Condition::matches(const std::string& fv) const {
    switch (op) {
        case Op::Equals:
            return fv == value;
        case Op::IEquals:
            return lower(fv) == lower(value);
        case Op::Contains:
            return fv.find(value) != std::string::npos;
        case Op::StartsWith:
            return fv.size() >= value.size() &&
                   fv.compare(0, value.size(), value) == 0;
        case Op::EndsWith:
            return fv.size() >= value.size() &&
                   fv.compare(fv.size() - value.size(), value.size(), value) == 0;
        case Op::Regex:
            try {
                return std::regex_search(fv, std::regex(value));
            } catch (const std::regex_error&) {
                return false;  // a bad pattern never matches, never crashes
            }
        case Op::In:
            return std::find(values.begin(), values.end(), fv) != values.end();
    }
    return false;
}

}  // namespace argus
