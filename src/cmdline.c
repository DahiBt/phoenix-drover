#include "cmdline.h"

#include <string.h>

static int is_ws(char c) {
    return c == ' ' || c == '\t';
}

static const char *flag_name(const char *tok, size_t n, int *has_inline_value, int *takes_value) {
    static const char *with_value[] = {
        "--proxy-server",
        "--proxy-bypass-list",
        "--proxy-pac-url",
        NULL
    };
    static const char *bare[] = {
        "--no-proxy-server",
        NULL
    };
    const char **p;
    *has_inline_value = 0;
    *takes_value = 0;
    for (p = with_value; *p; p++) {
        size_t ln = strlen(*p);
        if (n >= ln && memcmp(tok, *p, ln) == 0 && (n == ln || tok[ln] == '=')) {
            *takes_value = 1;
            *has_inline_value = (n > ln && tok[ln] == '=');
            return *p;
        }
    }
    for (p = bare; *p; p++) {
        size_t ln = strlen(*p);
        if (n == ln && memcmp(tok, *p, ln) == 0) {
            return *p;
        }
    }
    return NULL;
}

/* Advance past one Windows-ish token starting at i. Quotes group the token.
   Returns the index just after the token. */
static size_t skip_token(const char *s, size_t i, size_t n) {
    int quote = 0;
    if (i < n && s[i] == '"') {
        quote = 1;
        i++;
    }
    while (i < n) {
        if (!quote && is_ws(s[i])) {
            break;
        }
        if (s[i] == '"') {
            quote = !quote;
            i++;
            if (!quote) {
                break;
            }
            continue;
        }
        i++;
    }
    return i;
}

static size_t token_len(const char *s, size_t i, size_t n) {
    return skip_token(s, i, n) - i;
}

int cmdline_strip_proxy(const char *in, char *out, size_t out_cap) {
    size_t n;
    size_t i = 0;
    size_t w = 0;
    int quote = 0;
    int at_token = 1;
    if (in == NULL || out == NULL || out_cap == 0) {
        return -1;
    }
    n = strlen(in);
    while (i < n) {
        if (!quote && is_ws(in[i])) {
            if (w + 1 >= out_cap) {
                return -1;
            }
            out[w++] = in[i];
            i++;
            at_token = 1;
            continue;
        }
        if (at_token && !quote) {
            size_t tlen = token_len(in, i, n);
            int inline_value = 0;
            int takes_value = 0;
            if (flag_name(in + i, tlen, &inline_value, &takes_value) != NULL) {
                i = skip_token(in, i, n);
                while (i < n && is_ws(in[i])) {
                    i++;
                }
                if (takes_value && !inline_value && i < n) {
                    size_t vlen = token_len(in, i, n);
                    /* Another switch is not a value. `--proxy-server --foo`
                       drops only the proxy switch. */
                    if (!(vlen >= 2 && in[i] == '-' && in[i + 1] == '-')) {
                        i = skip_token(in, i, n);
                    }
                }
                at_token = 1;
                continue;
            }
        }
        if (in[i] == '"') {
            quote = !quote;
        }
        if (w + 1 >= out_cap) {
            return -1;
        }
        out[w++] = in[i];
        i++;
        at_token = 0;
    }
    /* Trim a space left where a removed flag was the last token, and collapse
       a double space created by removing a middle flag. Keep this local: walk
       the copy once. */
    {
        char tmp[8];
        size_t r = 0;
        size_t k = 0;
        int sp = 1;
        (void)tmp;
        while (k < w) {
            if (out[k] == ' ' || out[k] == '\t') {
                if (!sp && r + 1 < out_cap) {
                    out[r++] = ' ';
                    sp = 1;
                }
                k++;
                continue;
            }
            sp = 0;
            out[r++] = out[k++];
        }
        if (r > 0 && out[r - 1] == ' ') {
            r--;
        }
        out[r] = '\0';
    }
    return 0;
}
