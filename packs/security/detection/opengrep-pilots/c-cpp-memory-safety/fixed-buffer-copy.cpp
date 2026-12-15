// Parser-only fixtures; these functions are not executed.
#include <cstring>

void move_too_much(const unsigned char (&source)[12]) {
    unsigned char destination[8];
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    std::memmove(destination, source, 12);
}

void move_at_capacity(const unsigned char (&source)[12]) {
    unsigned char destination[8];
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    std::memmove(destination, source, 8);
}

void move_to_other_array(const unsigned char (&source)[12]) {
    unsigned char small[8];
    unsigned char destination[16];
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    std::memmove(destination, source, 12);
}

void move_with_shadowing_callback(const unsigned char (&source)[12],
                                  void (*memmove)(void *, const void *, std::size_t)) {
    unsigned char destination[8];
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    memmove(destination, source, 12);
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    std :: memmove(destination, source, 12);
}

void copy_with_auto_alias(const char (&source)[12]) {
    auto memcpy = std::memcpy;
    char destination[8];
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    memcpy(destination, source, 12);
    auto copy = std::memcpy;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    copy(destination, source, 12);
}

void move_with_pointer_alias(const char (&source)[12]) {
    char destination[8];
    void *(*move)(void *, const void *, std::size_t) = std::memmove;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    move(destination, source, 12);
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    move(destination, source, 8);
    void *(*memmove)(void *, const void *, std::size_t) = std::memmove;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    memmove(destination, source, 12);
}

void copy_with_explicit_addresses(const char (&source)[12]) {
    char destination[8];
    auto copy = &std::memcpy;
    void *(*move)(void *, const void *, std::size_t) = &std::memmove;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    copy(destination, source, 12);
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    copy(destination, source, 8);
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    move(destination, source, 12);
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    move(destination, source, 8);
    void *(*copy_typed)(void *, const void *, std::size_t) = &std::memcpy;
    auto move_deduced = &std::memmove;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    auto copied = copy_typed(destination, source, 12);
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    auto moved = move_deduced(destination, source, 12);
}

static void *keep_destination(void *destination) {
    return destination;
}

void initialize_with_copy_result(const char (&source)[12], std::size_t count) {
    char destination[8];
    auto copy = std::memcpy;
    int unrelated = 0;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    auto result = copy(destination, source, 12);
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    auto nested = keep_destination(copy(destination, source, 12));
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    auto bounded = copy(destination, source, 8);
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    auto dynamic = copy(destination, source, count);
    char other_destination[16];
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    auto other = copy(other_destination, source, 12);
}

static void *skip_copy(void *destination, const void *, std::size_t) {
    return destination;
}

void copy_with_rebound_alias(const char (&source)[12], bool skip) {
    char destination[8];
    auto copy = std::memcpy;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    copy(destination, source, 12);
    if (skip) { copy = skip_copy; }
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    copy(destination, source, 12);
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    std::memcpy(destination, source, 12);
}

void copy_with_restored_alias(const char (&source)[12]) {
    char destination[8];
    auto copy = std::memmove;
    copy = skip_copy;
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    copy(destination, source, 12);
    copy = std::memmove;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    copy(destination, source, 12);
}

void initialize_with_benign_rebind(const char (&source)[12]) {
    char destination[8];
    void *(*copy)(void *, const void *, std::size_t) = &std::memcpy;
    const auto *unrelated = source;
    copy = skip_copy;
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    auto result = copy(destination, source, 12);
}

void copy_with_conditional_restore(const char (&source)[12], bool restore) {
    char destination[8];
    auto copy = std::memcpy;
    copy = skip_copy;
    if (restore) { copy = std::memmove; }
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    copy(destination, source, 12);
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    auto result = copy(destination, source, 12);
}

using Copier = void *(*)(void *, const void *, std::size_t);

static void restore_copy(Copier *copy) {
    *copy = std::memcpy;
}

void copy_with_indirect_restore(const char (&source)[12]) {
    char destination[8];
    auto copy = std::memcpy;
    copy = skip_copy;
    restore_copy(&copy);
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    copy(destination, source, 12);
}

static void *forward_copy(void *destination, const void *source, std::size_t count) {
    return std::memcpy(destination, source, count);
}

static void *copy_then_return_destination(void *destination, const void *source, std::size_t count) {
    std::memmove(destination, source, count);
    return destination;
}

void copy_with_forwarding_wrappers(const char (&source)[12]) {
    char destination[8];
    auto copy = std::memcpy;
    copy = forward_copy;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    copy(destination, source, 12);
    copy = copy_then_return_destination;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    auto result = copy(destination, source, 12);
}

void initialize_with_forwarding_wrapper(const char (&source)[12]) {
    char destination[8];
    auto copy = std::memcpy;
    copy = forward_copy;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    auto result = copy(destination, source, 12);
}

void copy_with_unknown_wrapper(const char (&source)[12], Copier wrapper) {
    char destination[8];
    auto copy = std::memcpy;
    copy = wrapper;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    copy(destination, source, 12);
}

void copy_with_shadowed_wrapper(const char (&source)[12]) {
    char destination[8];
    auto copy = std::memcpy;
    void *(*skip_copy)(void *, const void *, std::size_t) = std::memmove;
    copy = skip_copy;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    copy(destination, source, 12);
}

void copy_with_wrapper_parameter(const char (&source)[12], Copier skip_copy) {
    char destination[8];
    auto copy = std::memcpy;
    copy = skip_copy;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    auto result = copy(destination, source, 12);
}

void copy_with_wrapper_shadow_in_block(const char (&source)[12]) {
    auto skip_copy = std::memmove;
    {
        char destination[8];
        auto copy = std::memcpy;
        copy = skip_copy;
        // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
        copy(destination, source, 12);
    }
}

void copy_with_benign_standard_name(const char (&source)[12]) {
    char destination[8];
    auto memcpy = std::memcpy;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    memcpy(destination, source, 12);
    memcpy = skip_copy;
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    memcpy(destination, source, 12);
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    std::memcpy(destination, source, 12);
}

void *return_copy_result(const char (&source)[12]) {
    char destination[8];
    void *(*copy)(void *, const void *, std::size_t) = std::memcpy;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    return copy(destination, source, 12);
}

void *return_bounded_copy_result(const char (&source)[12]) {
    char destination[8];
    auto copy = &std::memcpy;
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    return copy(destination, source, 8);
}

void *return_benign_result(const char (&source)[12]) {
    char destination[8];
    auto memmove = std::memmove;
    memmove = skip_copy;
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    return memmove(destination, source, 12);
}

static void *overloaded_copy(void *destination) {
    return destination;
}

static void *overloaded_copy(void *destination, const void *source, std::size_t count) {
    return std::memcpy(destination, source, count);
}

void copy_with_forwarding_overload(const char (&source)[12]) {
    char destination[8];
    void *(*copy)(void *, const void *, std::size_t) = &std::memcpy;
    copy = overloaded_copy;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    copy(destination, source, 12);
}

static bool copied(void *result) {
    return result != nullptr;
}

bool return_wrapped_copy(const char (&source)[12]) {
    char destination[8];
    auto copy = &std::memcpy;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    return copied(copy(destination, source, 12));
}

bool return_wrapped_bounded_copy(const char (&source)[12]) {
    char destination[8];
    auto copy = &std::memcpy;
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    return copied(copy(destination, source, 8));
}

bool return_wrapped_noop(const char (&source)[12]) {
    char destination[8];
    auto copy = &std::memcpy;
    int copycat = 0;
    // This is documentation about copy, not a use.
    copy = skip_copy;
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    return copied(copy(destination, source, 12));
}

static bool accepted(bool result) {
    return result;
}

bool return_nested_copy(const char (&source)[12]) {
    char destination[8];
    auto copy = &std::memcpy;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    return accepted(copied(copy(destination, source, 12)));
}

bool return_nested_noop(const char (&source)[12]) {
    char destination[8];
    auto copy = &std::memcpy;
    int copy_count = 0;
    /* The copy alias is local. */
    copy = skip_copy;
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    return accepted(copied(copy(destination, source, 12)));
}

void remember_copy_alias(Copier *alias);
bool restore_remembered_alias();
bool copied_with_default(void *result, bool restored = restore_remembered_alias());

bool return_copy_with_escaped_alias(const char (&source)[12]) {
    char destination[8];
    auto copy = &std::memcpy;
    remember_copy_alias(&copy);
    copy = skip_copy;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    return copied_with_default(copy(destination, source, 12));
}

bool return_copy_after_escape_and_restore(const char (&source)[12]) {
    char destination[8];
    auto copy /* comment in declaration */ = &std::memcpy;
    remember_copy_alias(&copy);
    copy = std::memcpy;
    copy = skip_copy;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    return copied_with_default(copy(destination, source, 12));
}
