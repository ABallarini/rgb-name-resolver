# Bindings

The C ABI lives in `crates/rgb-name-resolver-ffi`; the C header and smoke test
are in `bindings/c`, and the Python wrapper uses `ctypes` in
`bindings/python`.

## Build

```sh
cargo build -p rgb-name-resolver-ffi --release
```

The library is `target/release/librgb_name_resolver_ffi.so` on Linux, with the
platform equivalent on macOS/Windows.

## C

```sh
gcc bindings/c/test.c -I bindings/c \
  -L target/release -lrgb_name_resolver_ffi \
  -Wl,-rpath,"$PWD/target/release" -o /tmp/rgb-name-resolver-c-test
/tmp/rgb-name-resolver-c-test
```

The API is declared in `bindings/c/rgb_name_resolver.h`. The returned JSON
string is owned by the caller and released with
`rgb_name_resolver_string_free`.

## Python

```sh
RGB_NAME_RESOLVER_LIB="$PWD/target/release/librgb_name_resolver_ffi.so" \
PYTHONPATH=bindings/python \
python3 -m unittest discover -s bindings/python/tests
```

`resolve(input, options)` returns the resolution dictionary or raises
`ResolverError`. Options include `network`, `require_rgb`, `require_dnssec`,
`min_life_seconds`, `resolver`, `timeout_ms`, `max_txt_bytes`,
`ttl_cap_seconds`, `margin_seconds` and `doh_endpoint`.
