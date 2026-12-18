// ARGUS agent - command-line entry point.
//
//   argus rules   --rules <dir>                     list loaded detections
//   argus check   --rules <dir> --type process \    evaluate a synthetic event
//                 --set image=/bin/sh --set parent_image=/usr/sbin/nginx
//   argus monitor --rules <dir> [--interval 1000] [--duration 0] [--json]
//
// `monitor` is the live agent: it polls the host and raises alerts. `check`
// feeds one hand-built event through the engine - handy for testing a rule
// without having to reproduce the real activity.
#include <chrono>
#include <csignal>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#include "argus/collector.hpp"
#include "argus/rule_engine.hpp"

namespace {

const char* kBanner =
    "\n"
    "   .-.   .-.\n"
    "  (   ARGUS   )   open-source endpoint detection & response\n"
    "   `-'   `-'      the hundred-eyed watchman\n";

volatile std::sig_atomic_t g_stop = 0;
void on_signal(int) { g_stop = 1; }

// Minimal flag reader: --key value (repeatable keys collected in order).
struct Args {
    std::vector<std::pair<std::string, std::string>> kv;
    std::string value(const std::string& key, const std::string& def = "") const {
        for (const auto& [k, v] : kv)
            if (k == key) return v;
        return def;
    }
    std::vector<std::string> all(const std::string& key) const {
        std::vector<std::string> out;
        for (const auto& [k, v] : kv)
            if (k == key) out.push_back(v);
        return out;
    }
};

Args parse_args(int argc, char** argv, int start) {
    Args a;
    for (int i = start; i < argc; ++i) {
        std::string tok = argv[i];
        if (tok.rfind("--", 0) == 0 && i + 1 < argc) {
            a.kv.emplace_back(tok.substr(2), argv[++i]);
        }
    }
    return a;
}

int cmd_rules(const Args& a) {
    argus::RuleEngine engine;
    std::vector<std::string> errors;
    size_t n = engine.load_from_dir(a.value("rules", "rules"), &errors);
    std::cout << "Loaded " << n << " rule(s):\n";
    for (const auto& r : engine.rules())
        std::cout << "  [" << argus::to_string(r.severity) << "] " << r.id
                  << " - " << r.title << "\n";
    for (const auto& e : errors) std::cerr << "  skipped " << e << "\n";
    return 0;
}

int cmd_check(const Args& a) {
    argus::RuleEngine engine;
    engine.load_from_dir(a.value("rules", "rules"));

    argus::Event ev;
    ev.type = argus::event_type_from_string(a.value("type", "process"));
    ev.timestamp_ms = argus::now_ms();
    for (const auto& kv : a.all("set")) {
        auto eq = kv.find('=');
        if (eq != std::string::npos)
            ev.set(kv.substr(0, eq), kv.substr(eq + 1));
    }

    auto alerts = engine.evaluate(ev);
    if (alerts.empty()) {
        std::cout << "No rules matched.\n";
        return 1;
    }
    for (const auto& al : alerts)
        std::cout << (a.value("json").empty() ? al.to_text() : al.to_json()) << "\n";
    return 0;
}

int cmd_monitor(const Args& a) {
    std::cerr << kBanner;
    argus::RuleEngine engine;
    std::vector<std::string> errors;
    size_t n = engine.load_from_dir(a.value("rules", "rules"), &errors);
    for (const auto& e : errors) std::cerr << "warning: skipped " << e << "\n";
    std::cerr << "Loaded " << n << " rule(s). Watching for new processes...\n";

    const bool json = !a.value("json").empty();
    const int interval = std::stoi(a.value("interval", "1000"));
    const int duration = std::stoi(a.value("duration", "0"));  // 0 = run forever

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    argus::ProcCollector collector;
    auto start = std::chrono::steady_clock::now();

    while (!g_stop) {
        collector.poll([&](const argus::Event& ev) {
            for (const auto& al : engine.evaluate(ev))
                std::cout << (json ? al.to_json() : al.to_text()) << std::endl;
        });

        if (duration > 0) {
            auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                               std::chrono::steady_clock::now() - start).count();
            if (elapsed >= duration) break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(interval));
    }
    std::cerr << "ARGUS stopped.\n";
    return 0;
}

void usage() {
    std::cerr << "usage: argus <monitor|check|rules> [--rules DIR] ...\n";
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) { usage(); return 2; }
    std::string cmd = argv[1];
    Args a = parse_args(argc, argv, 2);
    if (cmd == "rules") return cmd_rules(a);
    if (cmd == "check") return cmd_check(a);
    if (cmd == "monitor") return cmd_monitor(a);
    usage();
    return 2;
}
