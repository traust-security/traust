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
