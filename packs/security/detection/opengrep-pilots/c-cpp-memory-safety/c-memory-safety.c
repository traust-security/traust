/* Parser-only fixtures; these functions are not executed. */
#include <stdio.h>
#include <stdlib.h>

int read_word(void) {
    char word[8];
    // ruleid: traust-c-memory-safety-unbounded-scanf-array
    return scanf("%s", word);
}

int read_bounded_word(void) {
    char word[8];
    // ok: traust-c-memory-safety-unbounded-scanf-array
    return scanf("%7s", word);
}

int read_letters(const char *line) {
    char word[8];
    // ruleid: traust-c-memory-safety-unbounded-scanf-array
    return sscanf(line, " %[a-z]", word);
}

int read_bounded_letters(const char *line) {
    char word[8];
    // ok: traust-c-memory-safety-unbounded-scanf-array
    return sscanf(line, " %7[a-z]", word);
}

int read_labeled_word(const char *line) {
    char word[8];
    // ruleid: traust-c-memory-safety-unbounded-scanf-array
    return sscanf(line, "label: %s!", word);
}

int read_without_percent(const char *line) {
    char word[8];
    // ruleid: traust-c-memory-safety-unbounded-scanf-array
    return sscanf(line, "%[^%]", word);
}

int read_bounded_without_percent(const char *line) {
    char word[8];
    // ok: traust-c-memory-safety-unbounded-scanf-array
    return sscanf(line, "%7[^%]", word);
}

int read_literal_percent_text(void) {
    char word[8];
    // ok: traust-c-memory-safety-unbounded-scanf-array
    return scanf("%%s", word);
}

int read_with_suppressed_conversion(const char *line) {
    char word[8];
    // ok: traust-c-memory-safety-unbounded-scanf-array
    return sscanf(line, "%*d %s", word);
}

int call_input_callback(const char *line, int (*sscanf)(const char *, const char *, char *)) {
    char word[8];
    // ok: traust-c-memory-safety-unbounded-scanf-array
    return sscanf(line, "%s", word);
}

int read_stream_word(FILE *stream) {
    char word[8];
    // ruleid: traust-c-memory-safety-unbounded-scanf-array
    return fscanf(stream, "%s", word);
}

int read_escaped_percent(void) {
    char word[8];
    // ok: traust-c-memory-safety-unbounded-scanf-array
    return scanf("%%%7s", word);
}

int read_caller_buffer(char *word) {
    // ok: traust-c-memory-safety-unbounded-scanf-array
    return scanf("%s", word);
}

int read_after_free(int *value) {
    // ruleid: traust-c-memory-safety-adjacent-deref-after-free
    free(value);
    return *value;
}

void write_after_free(int *value) {
    // ruleid: traust-c-memory-safety-adjacent-deref-after-free
    free(value);
    *value = 0;
}

int read_replacement(int *value, int *replacement) {
    // ok: traust-c-memory-safety-adjacent-deref-after-free
    free(value);
    value = replacement;
    return *value;
}

int read_or_release(int *value, int release) {
    if (release) {
        // ok: traust-c-memory-safety-adjacent-deref-after-free
        free(value);
        return 0;
    }
    return *value;
}

int read_other_pointer(int *old, int *value) {
    // ok: traust-c-memory-safety-adjacent-deref-after-free
    free(old);
    return *value;
}

int read_after_callback(int *value, void (*free)(void *)) {
    // ok: traust-c-memory-safety-adjacent-deref-after-free
    free(value);
    return *value;
}

static void preserve_storage(void *value) {
    (void)value;
}

int read_after_local_callback(int *value) {
    void (*free)(void *) = preserve_storage;
    // ok: traust-c-memory-safety-adjacent-deref-after-free
    free(value);
    return *value;
}
