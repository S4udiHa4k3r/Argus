// Lightweight test suite - no external framework, just a CHECK macro so the
// whole project builds with a bare C++17 compiler.
#include <iostream>
#include <string>

#include "argus/json.hpp"
#include "argus/rule.hpp"
#include "argus/rule_engine.hpp"

static int g_failures = 0;

#define CHECK(cond)                                                       \
    do {                                                                  \
        if (!(cond)) {                                                    \
            std::cerr << "FAIL: " << #cond << " (" << __FILE__ << ":"     \
                      << __LINE__ << ")\n";                               \
            ++g_failures;                                                 \
        }                                                                 \
    } while (0)

using namespace argus;

static void test_json() {
    auto v = json::parse(R"({"a":"x","n":3,"arr":[1,2],"b":true})");
    CHECK(v.is_object());
    CHECK(v.find("a") && v.find("a")->as_string() == "x");
    CHECK(v.find("arr") && v.find("arr")->is_array());
    bool threw = false;
    try { json::parse("{bad"); } catch (const json::ParseError&) { threw = true; }
    CHECK(threw);
}

static void test_operators() {
    Condition c;
    c.op = Op::EndsWith; c.value = "/sh";
    CHECK(c.matches("/bin/sh"));
    CHECK(!c.matches("/bin/bash"));

    c.op = Op::Contains; c.value = "nginx";
    CHECK(c.matches("/usr/sbin/nginx"));

    c.op = Op::StartsWith; c.value = "/tmp/";
    CHECK(c.matches("/tmp/payload"));
    CHECK(!c.matches("/usr/bin/x"));

    c.op = Op::Regex; c.value = "^/(tmp|dev/shm)/";
    CHECK(c.matches("/dev/shm/x"));
    CHECK(!c.matches("/home/x"));

    c.op = Op::IEquals; c.value = "ROOT";
    CHECK(c.matches("root"));

    c.op = Op::In; c.values = {"root", "www-data"};
    CHECK(c.matches("www-data"));
    CHECK(!c.matches("alice"));
}

static void test_rule_parsing() {
    const char* good = R"({
      "id": "r1", "title": "t", "severity": "high", "event_type": "process",
      "conditions": [{"field": "image", "op": "endswith", "value": "/sh"}]
    })";
    Rule r = rule_from_json(good);
    CHECK(r.id == "r1");
    CHECK(r.severity == Severity::High);
    CHECK(r.conditions.size() == 1);

    bool threw = false;
    try { rule_from_json(R"({"title":"no id","conditions":[]})"); }
    catch (const std::exception&) { threw = true; }
    CHECK(threw);
}

static void test_engine_matching() {
    RuleEngine eng;
    eng.add_rule(rule_from_json(R"({
      "id": "shell_from_web", "title": "shell from web", "severity": "critical",
      "event_type": "process",
      "conditions": [
        {"field": "image", "op": "endswith", "value": "/sh"},
        {"field": "parent_image", "op": "contains", "value": "nginx"}
      ]
    })"));

    Event hit;
    hit.type = EventType::Process;
    hit.set("image", "/bin/sh");
    hit.set("parent_image", "/usr/sbin/nginx");
    CHECK(eng.evaluate(hit).size() == 1);
    CHECK(eng.evaluate(hit)[0].severity == Severity::Critical);

    Event miss = hit;
    miss.set("parent_image", "/usr/bin/bash");  // not a web server
    CHECK(eng.evaluate(miss).empty());

    Event wrong_type = hit;
    wrong_type.type = EventType::File;          // rule is process-only
    CHECK(eng.evaluate(wrong_type).empty());
}

int main() {
    test_json();
    test_operators();
    test_rule_parsing();
    test_engine_matching();

    if (g_failures == 0) {
        std::cout << "All ARGUS tests passed.\n";
        return 0;
    }
    std::cerr << g_failures << " test(s) failed.\n";
    return 1;
}
