# SnoopRE

On-device reverse-engineering toolkit for iOS, powered by **[Rizin](https://github.com/rizinorg/rizin)**.
Open a Mach-O, dylib, ELF, or firmware dump of your own and browse it: binary
info, functions, strings, symbols, imports, sections, disassembly, and a
basic-block (control-flow) view — plus a full rizin command console.

Static analysis only, so it needs **no JIT** and runs on an ordinary sideload.
(Live debugging would need the debugger entitlement and isn't included.)

## How it works

Rizin is compiled as a single static library for iOS arm64 and linked into the
app. A tiny C bridge (`Sources/RizinBridge.c`) exposes three calls — open a
file, run a command, free — and the SwiftUI app drives everything through
rizin's JSON command output (`aflj`, `izj`, `isj`, `pdfj`, `agfj`, …), the same
approach Cutter uses.

## Layout

- `core/build-rizin.sh` — CI script: cross-compiles Rizin (Meson) to one
  `librizin.a` + headers under `build/rizin/`.
- `Sources/RizinBridge.{h,c}` — the C bridge over `librz`.
- `Sources/Core.swift` — Swift wrapper (`cmd`, typed `json`).
- `Sources/Models.swift` — decoders for rizin's JSON.
- `Sources/AppModel.swift` — open/analyse flow and loaded data.
- `Sources/*View*.swift` — the UI (Info / Functions / Strings / Symbols / Console,
  and a function disassembly + blocks view).

## Build

GitHub Actions (macOS): builds Rizin, generates the Xcode project with XcodeGen,
archives an unsigned IPA, and publishes it to Releases (`build-<run#>`). To move
to a different Rizin version, change `RIZIN_REF` in `core/build-rizin.sh`.

## Notes

- Imported files are copied into the app (Files → On My iPhone → SnoopRE → Binaries).
- Data files (type libraries, FLIRT signatures, magic) aren't bundled yet, so
  type inference and library-function naming are limited; core analysis,
  disassembly and bin parsing work without them.
- Analyses only files you own.
