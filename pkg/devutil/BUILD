load("//tools:defs.bzl", "go_library", "go_test")

package(default_applicable_licenses = ["//:license"])

licenses(["notice"])

go_library(
    name = "devutil",
    srcs = [
        "context.go",
        "devutil.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/devutil",
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/context",
        "//pkg/errors/linuxerr",
        "//pkg/fspath",
        "//pkg/fsutil",
        "//pkg/lisafs",
        "//pkg/unet",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "devutil_test",
    srcs = [
        "devutil_test.go",
        "directfs_test.go",
    ],
    embed = [":devutil"],
    deps = [
        "//pkg/atomicbitops",
        "//pkg/context",
        "//pkg/lisafs",
        "//pkg/unet",
        "//runsc/config",
        "//runsc/gofer/fs",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
