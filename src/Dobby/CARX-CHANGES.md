# CarX changes to Dobby 1.0.5

Upstream: [BepInEx/Dobby 888d971](https://github.com/BepInEx/Dobby/tree/888d971214900374edbca6206fad6ded8a2c1311).
The runtime ships this build as `BepInEx/core/dobby.dll`.

Dobby's own source is unchanged. Build files only:

- `dobby-version.rc`: Windows version resource naming the source revision.
- `msvc-provenance.cmake`, included at the end of `CMakeLists.txt`: adds that
  resource and the MSVC protections `/GS`, `/guard:cf`, `/DYNAMICBASE`,
  `/NXCOMPAT` and `/HIGHENTROPYVA`. It only supports the MSVC Windows build.

The build keeps the official Windows release's feature set, exports and static
CRT startup. Build with `tools/build-dobby.ps1`.
