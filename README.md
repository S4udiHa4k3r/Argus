<div align="center">

<img src="assets/banner.svg" alt="ARGUS" width="760"/>

### The hundred-eyed watchman for your fleet.

ARGUS is an open-source **endpoint detection and response** agent. It watches
each host for malicious behaviour, matches it against a library of detection
rules, and raises alerts mapped to MITRE ATT&CK - in real time, with a tiny,
dependency-free footprint.

[![CI](https://github.com/S4udiHa4k3r/ARGUS/actions/workflows/ci.yml/badge.svg)](https://github.com/S4udiHa4k3r/ARGUS/actions)
[![C++17](https://img.shields.io/badge/C%2B%2B-17-00599C.svg)](https://isocpp.org/)
[![CMake](https://img.shields.io/badge/build-CMake-064F8C.svg)](https://cmake.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Zero deps](https://img.shields.io/badge/dependencies-none-2dd4bf.svg)](#why-argus)

</div>

---

## Why ARGUS

Commercial EDR is a black box and open alternatives are heavy, hard to deploy,
or tied to a single platform. ARGUS takes the opposite stance:

- **Behaviour-based detection.** Rules describe *what an attacker does*
  (a web server spawning a shell, a payload executing from `/tmp`, a reverse
  shell one-liner), not file hashes that change every build.
- **Detections are data.** Rules are plain JSON, Sigma-inspired, and loaded at
  runtime - write a detection without recompiling the agent.
- **MITRE ATT&CK mapped.** Every alert carries the technique id, so it slots
  straight into your coverage matrix.
- **Zero dependencies, tiny footprint.** The agent is C++17 and the standard
  library. It builds and drops onto a locked-down host with nothing else.
- **One event model, many sensors.** Today a `/proc` collector; next an eBPF
  sensor and a Windows ETW/driver collector - the detection engine above them
  never changes.

## Architecture

```
  +--------- sensors ---------+        +------- engine -------+       +--- output ---+
  |  /proc collector  (now)   |        |  rule set (JSON)     |       |  text alerts |
  |  eBPF sensor      (v0.2)  |  --->  |  AND-of-conditions   | --->  |  JSON -> SIEM |
  |  Windows ETW      (v0.5)  | events |  ATT&CK mapping      | alert |  console     |
  +---------------------------+        +----------------------+       +--------------+
                                                                      (response: v0.3)
```

Every sensor normalizes what it sees into a flat `Event`. The `RuleEngine`
evaluates each event against every loaded `Rule` (all conditions must match),
and emits an `Alert`. Swapping or adding a sensor never touches the engine.

## Build

ARGUS needs only CMake and a C++17 compiler:

```bash
git clone https://github.com/S4udiHa4k3r/ARGUS
cd ARGUS
cmake -B build -S . && cmake --build build -j
ctest --test-dir build        # run the test suite
```

## Run

```bash
# Live: watch the host and alert on new processes (Ctrl-C to stop)
./build/argus monitor --rules rules

# List the loaded detections
./build/argus rules --rules rules

# Evaluate a hand-built event against the rules (no need to reproduce it live)
./build/argus check --rules rules --type process \
    --set image=/bin/sh --set parent_image=/usr/sbin/nginx
```

Live detection of a payload executed from `/tmp`:

```
$ ./build/argus monitor --rules rules
Loaded 4 rule(s). Watching for new processes...

[HIGH] Executable launched from a temporary directory (exec_from_tmp)
    process: /tmp/argus_demo_payload (pid 615)
    parent:  /usr/bin/bash
    cmdline: /tmp/argus_demo_payload 2
    att&ck:  T1059
```

Pass `--json` for machine-readable alerts ready to ship to a SIEM.

## Writing a detection

A rule is a JSON file in `rules/`. All conditions must match (logical AND);
operators are `equals`, `iequals`, `contains`, `startswith`, `endswith`,
`regex`, and `in`.

```json
{
  "id": "shell_from_webserver",
  "title": "Shell spawned by a web server process",
  "severity": "critical",
  "mitre": "T1505.003",
  "event_type": "process",
  "conditions": [
    { "field": "image",        "op": "regex",    "value": "/(sh|bash|dash|zsh)$" },
    { "field": "parent_image", "op": "regex",    "value": "(nginx|apache2|httpd|php-fpm)" }
  ]
}
```

Process events expose: `image`, `parent_image`, `cmdline`, `pid`, `ppid`,
`user`. ARGUS ships with starter rules for web-shell spawns, `/tmp` execution,
reverse-shell patterns, and `/etc/shadow` access.

## Project layout

```
argus/
  include/argus/   event, rule, rule_engine, collector, alert, json  (public headers)
  src/             engine + /proc collector + CLI
  rules/           JSON detections (loaded at runtime)
  tests/           dependency-free unit tests (CTest)
```

## Roadmap

- [x] **v0.1** - detection engine, `/proc` sensor, JSON rules, ATT&CK mapping, CLI
- [ ] **v0.2** - eBPF sensor (real-time process/file/network, no polling)
- [ ] **v0.2** - file and network event types + rules
- [ ] **v0.3** - response actions (kill process, isolate host, quarantine)
- [ ] **v0.4** - central server: telemetry ingest, storage, correlation
- [ ] **v0.4** - C# / web management console (alerts, timeline, fleet view)
- [ ] **v0.5** - Windows sensor (ETW + minifilter driver)

## Responsible use

ARGUS is defensive software for monitoring systems you own or are authorized to
defend. See [SECURITY.md](SECURITY.md).

## License

MIT (c) [S4udiHa4k3r](https://github.com/S4udiHa4k3r)

---

<div align="center">

**A hundred eyes on every endpoint. Star the repo to follow the build.**

`edr` `endpoint-security` `blue-team` `threat-detection` `mitre-attack`
`cybersecurity` `cpp` `ebpf` `dfir` `sigma` `security-monitoring` `soc`

</div>
