# Disabling Thin LTO Toolchain Features

This document explains why the `thin_lto` and `internal_thin_lto` toolchain
features are not disabled for the `selsan` and `tcmalloc_selsan` libraries.

The `BUILD` file of the `selsan` library works around a thin LTO crash
(in `src/third_party/tcmalloc/dist/tcmalloc/selsan/BUILD`, line 28) by
disabling the `thin_lto` toolchain feature. Note that a feature is disabled
by prefixing its name with `-`.

The `thin_lto` toolchain feature is enabled by setting the
`//bazel/config:dtlto` (distributed thin LTO) configuration parameter
to `True`. In contrast, setting the `//bazel/config:thin_lto` parameter
to `True` enables the `internal_thin_lto` toolchain feature.

Since both `thin_lto` and `internal_thin_lto` cause `-flto=thin` to be
added to the compilation command line, we would need to disable both
toolchain features for:
- the `selsan` library (defined in `src/third_party/tcmalloc/dist/tcmalloc/selsan/BUILD`);
- the `tcmalloc_selsan` library (defined in `src/third_party/tcmalloc/BUILD.bazel`).

However, none of these libraries is a direct or indirect dependency of any
target in the build tree of Percona Server for MongoDB. Disabling these
toolchain features is therefore unnecessary and would only introduce potential
merge conflicts and other maintenance friction.
