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

int read_with_escaped_text(const char *line) {
    char word[8];
    // ruleid: traust-c-memory-safety-unbounded-scanf-array
    return sscanf(line, "\t\"%s\"\\\n", word);
}

int read_to_newline(const char *line) {
    char word[8];
    // ruleid: traust-c-memory-safety-unbounded-scanf-array
    return sscanf(line, "%[^\n]", word);
}

int read_quotes_or_backslash(const char *line) {
    char word[8];
    // ruleid: traust-c-memory-safety-unbounded-scanf-array
    return sscanf(line, "%[\"\\]", word);
}

int read_numeric_escape(const char *line) {
    char word[8];
    // ok: traust-c-memory-safety-unbounded-scanf-array
    return sscanf(line, "\045*d%s", word);
}

int read_after_escaped_nul(const char *line) {
    char word[8];
    // ok: traust-c-memory-safety-unbounded-scanf-array
    return sscanf(line, "\x00%s", word);
}

int read_numeric_scanset(const char *line) {
    char word[8];
    // ok: traust-c-memory-safety-unbounded-scanf-array
    return sscanf(line, "%[^\x0a]", word);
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

int read_after_input_declaration(const char *line, int (*sscanf)(const char *, const char *, char *)) {
    char word[8];
    {
        extern int sscanf(const char *, const char *, ...);
        // ruleid: traust-c-memory-safety-unbounded-scanf-array
        return sscanf(line, "%s", word);
    }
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

int read_after_local_callback_with_extra(int *value, int extra) {
    (void)extra;
    void (*free)(void *) = preserve_storage;
    // ok: traust-c-memory-safety-adjacent-deref-after-free
    free(value);
    return *value;
}

int read_after_shadowing_local_callback(int *value, void (*preserve_storage)(void *)) {
    void (*free)(void *) = preserve_storage;
    // ruleid: traust-c-memory-safety-adjacent-deref-after-free
    free(value);
    return *value;
}

int read_after_local_shadow(int *value) {
    void (*preserve_storage)(void *) = free;
    void (*free)(void *) = preserve_storage;
    // ruleid: traust-c-memory-safety-adjacent-deref-after-free
    free(value);
    return *value;
}

int read_after_callback_shadow_in_block(int *value) {
    {
        void (*preserve_storage)(void *) = free;
        void (*free)(void *) = preserve_storage;
        // ruleid: traust-c-memory-safety-adjacent-deref-after-free
        free(value);
        return *value;
    }
}

int read_after_free_alias(int *value) {
    void (*release)(void *) = free;
    void (*free)(void *) = release;
    // ruleid: traust-c-memory-safety-adjacent-deref-after-free
    free(value);
    return *value;
}

int read_after_unknown_callback(int *value, void (*release)(void *)) {
    void (*free)(void *) = release;
    // ruleid: traust-c-memory-safety-adjacent-deref-after-free
    free(value);
    return *value;
}

int read_after_inner_declaration(int *value, void (*free)(void *)) {
    {
        extern void free(void *);
        // ruleid: traust-c-memory-safety-adjacent-deref-after-free
        free(value);
        return *value;
    }
}
