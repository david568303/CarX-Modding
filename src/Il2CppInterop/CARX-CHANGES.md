# CarX changes to Il2CppInterop 1.5.3

Upstream: [BepInEx/Il2CppInterop dbda1cb](https://github.com/BepInEx/Il2CppInterop/tree/dbda1cb353b0f4253345dc45136d170b9e50a5a0).
The runtime ships `Il2CppInterop.Common.dll` built from this source as
`BepInEx/core/Il2CppInterop.Common.dll`; the other Il2CppInterop DLLs come
from the official BepInEx 6.0.0-be.791 build.

- `global.json`: `rollForward` is `latestMajor` instead of `latestFeature`, so
  an installed later .NET SDK can build it. This selects the SDK only; no C#
  or project file is changed.

Build with `tools/build-il2cpp-common.ps1`.
