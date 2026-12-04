#!/usr/bin/env bash
# Lantern.xcframework: the C API and the C++ library under it, one static
# library per Apple platform (iOS, the iOS simulator, macOS), as c/README.md's
# recipe builds it. From a Mac with Xcode, at the repository's root:
#
#     c/tools/xcframework.sh [OUTPUT_DIRECTORY]      # default: build/xcframework
#
# The CI runs it (c.yml, "xcframework") and keeps the result for a run; the
# check at the end reads what the framework holds, so a platform that went
# missing fails here, not in an app.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
out=${1:-$root/build/xcframework}
work=$out/work
deployment=${LANTERN_IOS_DEPLOYMENT_TARGET:-16.0}
rm -rf "$out"
mkdir -p "$work"

# sdk, CMake's system name, the architectures, and the folder the framework
# makes for the slice (a device has no x86_64)
platforms=(
  "iphoneos iOS arm64 ios-arm64"
  "iphonesimulator iOS arm64;x86_64 ios-arm64_x86_64-simulator"
  "macosx Darwin arm64;x86_64 macos-arm64_x86_64"
)

args=()
for entry in "${platforms[@]}"; do
  IFS=" " read -r sdk system archs _ <<<"$entry"
  build=$work/$sdk
  # No transports of the C++ library's own (libcurl, mbedTLS): an app brings
  # its URLSession, through the C API's callbacks
  cmake -S "$root/c" -B "$build" -G Xcode \
    -DCMAKE_SYSTEM_NAME="$system" -DCMAKE_OSX_SYSROOT="$sdk" \
    -DCMAKE_OSX_ARCHITECTURES="$archs" -DCMAKE_OSX_DEPLOYMENT_TARGET="$deployment" \
    -DLANTERN_C_SHARED=OFF -DLANTERN_C_BUILD_TESTS=OFF -DLANTERN_C_BUILD_EXAMPLES=OFF \
    -DLANTERN_CURL=OFF -DLANTERN_MBEDTLS=OFF
  cmake --build "$build" --config Release --target lantern_c_objects lantern
  # The C API's archive and the C++ library's, merged into one. Xcode makes
  # an archive of the C API's object library (lantern_c_static, made of those
  # objects, is not one of its targets); the C++ one holds monocypher's too.
  c_archive=$(find "$build" -name liblantern_c_objects.a -path '*Release*' | head -n 1)
  cpp_archive=$(find "$build" -name liblantern.a -path '*Release*' | head -n 1)
  [ -n "$c_archive" ] && [ -n "$cpp_archive" ] || { echo "error: $sdk: no liblantern_c_objects.a or liblantern.a under $build" >&2; exit 1; }
  libtool -static -o "$build/liblantern.a" "$c_archive" "$cpp_archive"
  args+=(-library "$build/liblantern.a" -headers "$root/c/include")
done

xcodebuild -create-xcframework "${args[@]}" -output "$out/Lantern.xcframework"

# What it holds: the three slices, each with the headers
for entry in "${platforms[@]}"; do
  read -r _ _ _ slice <<<"$entry"
  [ -f "$out/Lantern.xcframework/$slice/Headers/lantern/lantern.h" ] \
    || { echo "error: Lantern.xcframework has no slice $slice with the headers" >&2; exit 1; }
done
rm -rf "$work"
echo "OK: $out/Lantern.xcframework"
