// The detection engine: match events against the loaded rule set.
#pragma once

#include <string>
#include <vector>

#include "argus/alert.hpp"
#include "argus/event.hpp"
#include "argus/rule.hpp"

namespace argus {

/// Parse a single rule from a JSON string. Throws std::runtime_error on a
/// malformed rule so a bad file is reported rather than silently ignored.
Rule rule_from_json(const std::string& text);

class RuleEngine {
public:
    void add_rule(const Rule& r) { rules_.push_back(r); }

    /// Load every *.json rule under `dir`. Returns the number loaded; files
    /// that fail to parse are counted in `errors` (out-param) and skipped.
    size_t load_from_dir(const std::string& dir, std::vector<std::string>* errors = nullptr);

    const std::vector<Rule>& rules() const { return rules_; }

    /// Return every alert produced by matching `ev` against all rules.
    std::vector<Alert> evaluate(const Event& ev) const;

private:
    std::vector<Rule> rules_;
};

}  // namespace argus
