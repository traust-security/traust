// Parser-only fixtures; these functions are not executed.
#include <string>
#include <string_view>

void consume(std::string_view value);

void copy_initialize_view() {
    // ruleid: traust-cpp-memory-safety-view-from-temporary-string
    std::string_view view = std::string("hello");
    consume(view);
}

void list_initialize_view() {
    // ruleid: traust-cpp-memory-safety-view-from-temporary-string
    std::string_view view{std::string("hello")};
    consume(view);
}

void copy_initialize_view_from_list() {
    // ruleid: traust-cpp-memory-safety-view-from-temporary-string
    std::string_view view = std::string{"hello"};
    consume(view);
}

void list_initialize_view_from_list() {
    // ruleid: traust-cpp-memory-safety-view-from-temporary-string
    std::string_view view{std::string{"hello"}};
    consume(view);
}

void view_named_owner() {
    std::string owner("hello");
    // ok: traust-cpp-memory-safety-view-from-temporary-string
    std::string_view view = owner;
    consume(view);
}

void use_during_call() {
    // ok: traust-cpp-memory-safety-view-from-temporary-string
    consume(std::string("hello"));
}

void view_static_literal() {
    // ok: traust-cpp-memory-safety-view-from-temporary-string
    std::string_view view = "hello";
    consume(view);
}
