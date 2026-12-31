#include "rgb_name_resolver.h"

#include <stdio.h>
#include <string.h>

int main(void) {
    char *result = rgb_name_resolver_resolve("bitcoin:?lno=lno1x", NULL);
    if (result == NULL) {
        fprintf(stderr, "resolve returned NULL\n");
        return 1;
    }
    if (strstr(result, "\"ok\":true") == NULL) {
        fprintf(stderr, "unexpected result: %s\n", result);
        rgb_name_resolver_string_free(result);
        return 1;
    }
    printf("%s\n", result);
    rgb_name_resolver_string_free(result);
    return 0;
}
