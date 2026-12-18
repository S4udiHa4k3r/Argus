#include "argus/rule_engine.hpp"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>

#include "argus/json.hpp"

namespace fs = std::filesystem;

namespace argus {

Rule rule_from_json(const std::string& text) {
    json::Value root = json::parse(text);
    if (!root.is_object()) throw std::runtime_error("rule must be a JSON object");

    Rule r;
    auto str_field = [&](const char* key) -> std::string {
        const json::Value* v = root.find(key);
        return v ? v->as_string() : "";
    };

    r.id = str_field("id");
    r.title = str_field("title");
    r.description = str_field("description");
    r.mitre = str_field("mitre");
    r.event_type = str_field("event_type");
    r.severity = severity_from_string(str_field("severity"));

    if (r.id.empty()) throw std::runtime_error("rule is missing 'id'");

    const json::Value* conds = root.find("conditions");
    if (!conds || !conds->is_array() || !conds->arr)
        throw std::runtime_error("rule '" + r.id + "' has no 'conditions' array");

    for (const json::Value& c : *conds->arr) {
        if (!c.is_object()) continue;
        Condition cond;
        if (const json::Value* f = c.find("field")) cond.field = f->as_string();
        if (const json::Value* o = c.find("op")) cond.op = op_from_string(o->as_string());
        if (const json::Value* v = c.find("value")) cond.value = v->as_string();
        if (const json::Value* vs = c.find("values"); vs && vs->is_array() && vs->arr) {
            for (const json::Value& item : *vs->arr) cond.values.push_back(item.as_string());
        }
        if (cond.field.empty())
            throw std::runtime_error("rule '" + r.id + "' has a condition without 'field'");
        r.conditions.push_back(std::move(cond));
    }
    return r;
}

size_t RuleEngine::load_from_dir(const std::string& dir, std::vector<std::string>* errors) {
    size_t loaded = 0;
    std::error_code ec;
    if (!fs::exists(dir, ec)) {
        if (errors) errors->push_back("rules directory not found: " + dir);
        return 0;
    }
    for (const auto& entry : fs::directory_iterator(dir, ec)) {
        if (!entry.is_regular_file()) continue;
        if (entry.path().extension() != ".json") continue;
        std::ifstream in(entry.path());
        std::ostringstream ss;
        ss << in.rdbuf();
        try {
            add_rule(rule_from_json(ss.str()));
            ++loaded;
        } catch (const std::exception& e) {
            if (errors)
                errors->push_back(entry.path().filename().string() + ": " + e.what());
        }
    }
    return loaded;
}

std::vector<Alert> RuleEngine::evaluate(const Event& ev) const {
    std::vector<Alert> alerts;
    for (const Rule& r : rules_) {
        // Event-type gate: an empty rule type matches anything.
        if (!r.event_type.empty() && event_type_from_string(r.event_type) != ev.type)
            continue;

        // All conditions must hold (logical AND).
        bool all = true;
        for (const Condition& c : r.conditions) {
            if (!c.matches(ev.get(c.field))) { all = false; break; }
        }
        if (!all) continue;

        Alert a;
        a.rule_id = r.id;
        a.title = r.title.empty() ? r.id : r.title;
        a.description = r.description;
        a.mitre = r.mitre;
        a.severity = r.severity;
        a.event = ev;
        a.timestamp_ms = ev.timestamp_ms ? ev.timestamp_ms : now_ms();
        alerts.push_back(std::move(a));
    }
    return alerts;
}

}  // namespace argus
