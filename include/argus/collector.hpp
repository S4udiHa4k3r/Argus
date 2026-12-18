// Event sources.
//
// A collector observes the host and emits normalized Events. v0.1 ships a
// Linux process collector built on /proc - zero dependencies, works anywhere a
// kernel exposes procfs. The roadmap replaces polling with an eBPF sensor for
// real-time, lossless capture, and adds a Windows ETW/driver collector; both
// will emit the same Event type, so the engine above them never changes.
#pragma once

#include <functional>
#include <set>
#include <string>

#include "argus/event.hpp"

namespace argus {

using EventCallback = std::function<void(const Event&)>;

/// Polls /proc and emits a Process event for each newly observed pid.
///
/// The first poll establishes a baseline of already-running processes (so the
/// agent does not alert on everything that was running before it started);
/// subsequent polls emit only processes that appeared since.
class ProcCollector {
public:
    /// Scan /proc once and invoke `cb` for each new process. Returns the number
    /// of events emitted.
    size_t poll(const EventCallback& cb);

private:
    std::set<int> seen_;
    bool baselined_ = false;
};

}  // namespace argus
