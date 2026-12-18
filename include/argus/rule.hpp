// Detection rules.
//
// A rule is a Sigma-inspired AND of field conditions over an event. It is kept
// deliberately simple and declarative so analysts can write detections as data
// (JSON) without touching the engine. Each condition compares one event field
// against a value with one operator.
#pragma once

#include <string>
#include <vector>

namespace argus {

enum class Op { Equals, IEquals, Contains, StartsWith, EndsWith, Regex, In };

Op op_from_string(const std::string& s);
std::string to_string(Op op);

enum class Severity { Info, Low, Medium, High, Critical };

Severity severity_from_string(const std::string& s);
std::string to_string(Severity sev);
int severity_rank(Severity sev);

/// One `field OP value` test. For Op::In, `values` holds the candidate set.
struct Condition {
    std::string field;
    Op op = Op::Equals;
    std::string value;
    std::vector<std::string> values;

    /// True if the given field value satisfies this condition.
    bool matches(const std::string& field_value) const;
};

/// A full detection. All conditions must match (logical AND). An empty
/// `event_type` matches any event type.
struct Rule {
    std::string id;
    std::string title;
    std::string description;
    std::string mitre;                  // optional ATT&CK technique id
    Severity severity = Severity::Medium;
    std::string event_type;
    std::vector<Condition> conditions;
};

}  // namespace argus
