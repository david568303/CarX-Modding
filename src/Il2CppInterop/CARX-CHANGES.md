# CarX changes to Il2CppInterop 1.6.0

Upstream base: release [v1.6.0](https://github.com/BepInEx/Il2CppInterop/releases/tag/v1.6.0),
commit [BepInEx/Il2CppInterop d4535df](https://github.com/BepInEx/Il2CppInterop/tree/d4535df0840963916a6bd2df2d935453e035b9eb).
Upstream `master` after v1.6.0 is not used: it changes interfaces that the
official BepInEx 6.0.0-be.791 build depends on.

The runtime ships `Il2CppInterop.Runtime.dll` and `Il2CppInterop.Common.dll`
(both 1.6.0) built from this source, as `BepInEx/core/Il2CppInterop.Runtime.dll`
and `BepInEx/core/Il2CppInterop.Common.dll`. `Il2CppInterop.Generator.dll` and
`Il2CppInterop.HarmonySupport.dll` stay the official BepInEx 6.0.0-be.791 files
(Il2CppInterop 1.5.3, unchanged upstream source
[dbda1cb](https://github.com/BepInEx/Il2CppInterop/tree/dbda1cb353b0f4253345dc45136d170b9e50a5a0),
also in this repository's history at commit
`1117c78ae1543b9f90d7eabf3c90e1af92c8d930` under `src/Il2CppInterop`). The
Generator and HarmonySupport projects in this directory are not built or shipped.

Build with `tools/build-il2cppinterop.ps1`. It builds
`Il2CppInterop.Runtime/Il2CppInterop.Runtime.csproj`, which also builds
`Il2CppInterop.Common`.

## Later upstream fixes, cherry-picked unchanged

- [06f1b3e](https://github.com/BepInEx/Il2CppInterop/commit/06f1b3efdc5d0928727813ade594e60911404f5e)
  (#301), "Fixed Infinite Loop in MetadataCache::GetTypeInfoFromTypeDefinitionIndex Hook":
  `Il2CppInterop.Runtime/Injection/Hooks/MetadataCache_GetTypeInfoFromTypeDefinitionIndex_Hook.cs`.
- [0d422e3](https://github.com/BepInEx/Il2CppInterop/commit/0d422e3339dc68af78ed8c34361f551bf91717b7)
  (#290), "Hook the right Class::GetDefaultFieldValue on non-Windows clang builds":
  `Il2CppInterop.Runtime/Injection/Hooks/Class_GetFieldDefaultValue_Hook.cs`.

## CarX changes

Modified by the CarX-Modding project in December 2026.

1. `Il2CppInterop.Runtime/Injection/Hooks/MetadataCache_GetTypeInfoFromTypeDefinitionIndex_Hook.cs`:
   on Unity 6000.3 MSVC builds (seen on 6000.3.28f1) `Image::GetType` calls a
   helper that turns a type definition pointer into an index before it jumps
   to `GetTypeInfoFromTypeDefinitionIndex`, so its call targets are
   `[helper, target, helper, target]`. That exact shape now returns the target;
   before, the helper was hooked with an `(int index)` detour, which truncated
   the pointer and crashed class injection with "Internal CLR error
   0x80131506". Every other layout is handled as upstream.
2. `Il2CppInterop.Runtime/Injection/Hooks/GenericMethod_GetMethod_Unity6_Hook.cs`
   and `Il2CppInterop.Runtime/Injection/InjectorHelpers.cs`: on Windows, when
   the function that reaches `GenericMethod::GetMethod` passes the address of
   an `Il2CppGenericMethod` on its stack (`lea rcx, [rsp+...]`), the callee is
   the one-parameter `GetMethod(const Il2CppGenericMethod*)`. Unity 6000+
   games then use the one-parameter `GenericMethod_GetMethod_Hook` instead of
   the three-parameter Unity 6 hook. Without that shape nothing changes.
3. `Il2CppInterop.Runtime/MemoryUtils.cs` and
   `Il2CppInterop.Runtime/Il2CppInterop.Runtime.csproj`: the
   `TerraFX.Interop.Windows` package reference is removed. `VirtualQuery`,
   `MEMORY_BASIC_INFORMATION` and the page constants are declared by hand
   (kernel32 P/Invoke, winnt.h layout), so the runtime needs no extra DLL in
   `BepInEx/core`. The region scan itself is unchanged.
4. `global.json`: `rollForward` is `latestMajor` instead of `latestFeature`,
   so an installed later .NET SDK can build it. This selects the SDK only.

This file is also new. No other file differs from upstream v1.6.0 with the
two cherry-picks above. The assemblies keep version 1.6.0.0; their
informational version is `1.6.0+d4535df0840963916a6bd2df2d935453e035b9eb.carx`
to mark the modified build.
