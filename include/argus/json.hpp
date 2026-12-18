// Minimal, dependency-free JSON parser.
//
// ARGUS loads detection rules from JSON files. Rather than pull in a heavy
// third-party library, we ship a small recursive-descent parser that covers
// the subset we need (objects, arrays, strings, numbers, booleans, null).
// Keeping it in-tree means the whole agent builds with nothing but a C++17
// compiler - important for deploying a sensor onto locked-down hosts.
#pragma once

#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace argus::json {

class Value;
using Array = std::vector<Value>;
using Object = std::map<std::string, Value>;

enum class Type { Null, Bool, Number, String, Array, Object };

/// A parsed JSON node. Arrays/objects are held behind shared_ptr so Value stays
/// cheap to copy and can reference itself recursively.
class Value {
public:
    Type type = Type::Null;
    bool b = false;
    double num = 0.0;
    std::string str;
    std::shared_ptr<Array> arr;
    std::shared_ptr<Object> obj;

    bool is_object() const { return type == Type::Object; }
    bool is_array() const { return type == Type::Array; }
    bool is_string() const { return type == Type::String; }

    /// Look up a key on an object node; nullptr if absent or not an object.
    const Value* find(const std::string& key) const;

    std::string as_string(const std::string& def = "") const {
        return type == Type::String ? str : def;
    }
};

struct ParseError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

/// Parse a complete JSON document. Throws ParseError on malformed input.
Value parse(const std::string& text);

}  // namespace argus::json
