/* Parser-only fixtures; these functions are not executed. */
#include <string.h>

void copy_too_much(const char source[12]) {
    char destination[8];
    // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
    memcpy(destination, source, 12);
}

void copy_at_capacity(const char source[12]) {
    char destination[8];
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    memcpy(destination, source, 8);
}

void copy_unknown_size(const char source[12], size_t count) {
    char destination[8];
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    memcpy(destination, source, count);
}

void copy_wider_elements(const int source[12]) {
    int destination[8];
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    memcpy(destination, source, sizeof destination);
}

typedef void (*copy_callback)(char *, const char *, size_t);

void call_copy_callback(const char source[12], copy_callback memcpy) {
    char destination[8];
    // ok: traust-c-cpp-memory-safety-fixed-buffer-copy
    memcpy(destination, source, 12);
}

void copy_after_inner_declaration(const char source[12], copy_callback memcpy) {
    char destination[8];
    {
        extern void *memcpy(void *, const void *, size_t);
        // ruleid: traust-c-cpp-memory-safety-fixed-buffer-copy
        memcpy(destination, source, 12);
    }
}
