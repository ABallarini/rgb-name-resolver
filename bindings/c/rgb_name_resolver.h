#ifndef RGB_NAME_RESOLVER_H
#define RGB_NAME_RESOLVER_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Resolve a BIP 353 name, BIP 321 URI or raw RGB invoice.
 *
 * input: NUL-terminated UTF-8 string.
 * options_json: NUL-terminated JSON object, or NULL/"" for defaults.
 *
 * Returns a NUL-terminated JSON string, or NULL on allocation failure.
 * The caller owns the returned string and must release it with
 * rgb_name_resolver_string_free.
 */
char *rgb_name_resolver_resolve(const char *input, const char *options_json);

/* Free a string returned by rgb_name_resolver_resolve. NULL is a no-op. */
void rgb_name_resolver_string_free(char *value);

/* Static NUL-terminated crate version. Do not free. */
const char *rgb_name_resolver_version(void);

#ifdef __cplusplus
}
#endif

#endif
