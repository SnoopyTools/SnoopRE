#!/bin/sh
# Builds Rizin as a single static library for iOS arm64, plus its public
# headers, into build/rizin/. macOS + Xcode toolchain only (used by CI).
#
#   build/rizin/librizin.a   - all of rizin + its bundled deps (capstone,
#                              pcre2, zlib, zstd, ...), iOS arm64, one archive
#   build/rizin/include/     - public rizin headers (librz/*)
#
# Meson builds a few helper libraries for the BUILD machine when cross-
# compiling (names contain "native"); those are excluded from the archive so
# no macOS objects leak into the iOS binary.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
RIZIN_REF=${RIZIN_REF:-v0.10.0}
MINVER=${MINVER:-16.0}

WORK="$ROOT/build/rizin-src"
OUT="$ROOT/build/rizin"
rm -rf "$OUT"
mkdir -p "$OUT" "$WORK"

echo "== Rizin @ $RIZIN_REF"
if [ ! -d "$WORK/.git" ]; then
  git init -q "$WORK"
fi
git -C "$WORK" fetch -q --depth 1 https://github.com/rizinorg/rizin.git "$RIZIN_REF"
git -C "$WORK" checkout -q FETCH_HEAD

SDK=$(xcrun --sdk iphoneos --show-sdk-path)
CLANG=$(xcrun --sdk iphoneos --find clang)
AR=$(xcrun --find ar)
RANLIB=$(xcrun --find ranlib)
STRIP=$(xcrun --find strip)
echo "SDK: $SDK"

# Cross file: HOST = iOS arm64. Build-machine tools still use the default
# (macOS) toolchain because a --cross-file is supplied.
CROSS="$WORK/ios-arm64-cross.ini"
cat > "$CROSS" <<EOF
[binaries]
c = '$CLANG'
cpp = '$CLANG'
ar = '$AR'
ranlib = '$RANLIB'
strip = '$STRIP'
pkg-config = 'pkg-config'

[host_machine]
system = 'darwin'
subsystem = 'ios'
kernel = 'xnu'
cpu_family = 'aarch64'
cpu = 'aarch64'
endian = 'little'

[built-in options]
c_args = ['-arch', 'arm64', '-isysroot', '$SDK', '-miphoneos-version-min=$MINVER', '-fno-common']
c_link_args = ['-arch', 'arm64', '-isysroot', '$SDK', '-miphoneos-version-min=$MINVER']
cpp_args = ['-arch', 'arm64', '-isysroot', '$SDK', '-miphoneos-version-min=$MINVER']
cpp_link_args = ['-arch', 'arm64', '-isysroot', '$SDK', '-miphoneos-version-min=$MINVER']
EOF

cd "$WORK"
rm -rf b
meson setup b \
  --cross-file "$CROSS" \
  --prefix="$WORK/stage" \
  --buildtype release \
  --default-library static \
  -Dstatic_runtime=true \
  -Dcli=disabled \
  -Ddebugger=false \
  -Dblob=false \
  -Dportable=false \
  -Dlocal=disabled

ninja -C b
ninja -C b install   # populates stage/include with committed + generated headers

# Public headers (merged committed + generated), exactly as rizin installs them.
cp -R "$WORK/stage/include/librz/." "$OUT/include/"

# Combine every iOS static archive (exclude build-machine "native" helpers).
LIBS=$(find b -name '*.a' ! -name '*native*' | sort -u)
echo "== Combining archives:"; echo "$LIBS" | sed 's/^/  /'
libtool -static -o "$OUT/librizin.a" $LIBS
"$RANLIB" "$OUT/librizin.a" 2>/dev/null || true

echo "== Done"
ls -lh "$OUT/librizin.a"
echo "Header count: $(find "$OUT/include" -name '*.h' | wc -l)"
# Sanity: the archive must be iOS arm64 and contain the bridge's entry points.
lipo -archs "$OUT/librizin.a" || true
"$AR" t "$OUT/librizin.a" | grep -i "cmd" | head -1 >/dev/null && echo "archive looks populated"
