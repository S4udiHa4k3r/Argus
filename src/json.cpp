#include "argus/json.hpp"

#include <cctype>

namespace argus::json {

const Value* Value::find(const std::string& key) const {
    if (type != Type::Object || !obj) return nullptr;
    auto it = obj->find(key);
    return it == obj->end() ? nullptr : &it->second;
}

namespace {

// A tiny recursive-descent parser over a string buffer.
struct Parser {
    const std::string& s;
    size_t i = 0;
    explicit Parser(const std::string& str) : s(str) {}

    [[noreturn]] void err(const std::string& m) {
        throw ParseError("JSON: " + m + " at offset " + std::to_string(i));
    }
    void ws() {
        while (i < s.size() && std::isspace((unsigned char)s[i])) i++;
    }
    char peek() { return i < s.size() ? s[i] : '\0'; }
    char get() { return i < s.size() ? s[i++] : '\0'; }

    Value parse_value() {
        ws();
        char c = peek();
        if (c == '{') return parse_object();
        if (c == '[') return parse_array();
        if (c == '"') { Value v; v.type = Type::String; v.str = parse_string(); return v; }
        if (c == '-' || std::isdigit((unsigned char)c)) return parse_number();
        if (s.compare(i, 4, "true") == 0) { i += 4; Value v; v.type = Type::Bool; v.b = true; return v; }
        if (s.compare(i, 5, "false") == 0) { i += 5; Value v; v.type = Type::Bool; v.b = false; return v; }
        if (s.compare(i, 4, "null") == 0) { i += 4; return Value{}; }
        err("unexpected token");
    }

    std::string parse_string() {
        if (get() != '"') err("expected string");
        std::string out;
        while (true) {
            if (i >= s.size()) err("unterminated string");
            char c = get();
            if (c == '"') break;
            if (c != '\\') { out += c; continue; }
            char e = get();
            switch (e) {
                case '"': out += '"'; break;
                case '\\': out += '\\'; break;
                case '/': out += '/'; break;
                case 'n': out += '\n'; break;
                case 't': out += '\t'; break;
                case 'r': out += '\r'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'u': {
                    if (i + 4 > s.size()) err("bad \\u escape");
                    unsigned code = std::stoul(s.substr(i, 4), nullptr, 16);
                    i += 4;
                    if (code < 0x80) {
                        out += (char)code;
                    } else if (code < 0x800) {
                        out += (char)(0xC0 | (code >> 6));
                        out += (char)(0x80 | (code & 0x3F));
                    } else {
                        out += (char)(0xE0 | (code >> 12));
                        out += (char)(0x80 | ((code >> 6) & 0x3F));
                        out += (char)(0x80 | (code & 0x3F));
                    }
                    break;
                }
                default: err("bad escape");
            }
        }
        return out;
    }

    Value parse_number() {
        size_t start = i;
        if (peek() == '-') get();
        while (std::isdigit((unsigned char)peek())) get();
        if (peek() == '.') { get(); while (std::isdigit((unsigned char)peek())) get(); }
        if (peek() == 'e' || peek() == 'E') {
            get();
            if (peek() == '+' || peek() == '-') get();
            while (std::isdigit((unsigned char)peek())) get();
        }
        Value v;
        v.type = Type::Number;
        v.num = std::stod(s.substr(start, i - start));
        return v;
    }

    Value parse_array() {
        get();  // consume '['
        Value v;
        v.type = Type::Array;
        v.arr = std::make_shared<Array>();
        ws();
        if (peek() == ']') { get(); return v; }
        while (true) {
            v.arr->push_back(parse_value());
            ws();
            char c = get();
            if (c == ']') break;
            if (c != ',') err("expected ',' or ']'");
        }
        return v;
    }

    Value parse_object() {
        get();  // consume '{'
        Value v;
        v.type = Type::Object;
        v.obj = std::make_shared<Object>();
        ws();
        if (peek() == '}') { get(); return v; }
        while (true) {
            ws();
            std::string key = parse_string();
            ws();
            if (get() != ':') err("expected ':'");
            (*v.obj)[key] = parse_value();
            ws();
            char c = get();
            if (c == '}') break;
            if (c != ',') err("expected ',' or '}'");
        }
        return v;
    }
};

}  // namespace

Value parse(const std::string& text) {
    Parser p(text);
    Value v = p.parse_value();
    p.ws();
    if (p.i != text.size()) throw ParseError("trailing data after JSON document");
    return v;
}

}  // namespace argus::json
