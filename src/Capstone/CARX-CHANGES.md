# CarX changes to Capstone 5.0.9

Upstream: [capstone-engine/capstone 0225758](https://github.com/capstone-engine/capstone/tree/022575848782a4801fd150fdbc927effcbca0864).
The runtime ships this build as `BepInEx/core/CarX.Capstone.dll`, the decoder
UnityDoorstop uses for native API discovery.

- `arch/X86/X86Mapping.c`: `X86_immediate_size` sets `*enc_size` to 0 before
  searching, so a lookup miss no longer leaves the caller's encoded-immediate
  size uninitialized.
- `capstone-version.rc`: Windows version resource naming the source revision.
- `msvc-provenance.cmake`, included at the end of `CMakeLists.txt`: adds that
  resource and the MSVC protections `/GS`, `/guard:cf`, `/DYNAMICBASE`,
  `/NXCOMPAT`, `/HIGHENTROPYVA` and `/CETCOMPAT`. It only supports the MSVC
  Windows shared-library build.

No architecture, instruction data, syntax or allocator feature is removed.
Build with `tools/build-capstone.ps1`.
