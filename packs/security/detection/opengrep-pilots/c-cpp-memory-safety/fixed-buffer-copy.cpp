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
    copy = skip_copy;
    int unrelated = 0;
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    copy(destination, source, 12);
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    auto result = copy(destination, source, 12);
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    std::memcpy(destination, source, 12);
}

void copy_with_restored_alias(const char (&source)[12]) {
    char destination[8];
    auto copy = std::memmove;
    copy = skip_copy;
    copy = std::memmove;
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    copy(destination, source, 12);
}
