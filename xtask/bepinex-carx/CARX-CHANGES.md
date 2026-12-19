# CarX changes to BepInEx 6.0.0-be.793

Upstream base: bleeding-edge build
[6.0.0-be.793](https://builds.bepinex.dev/projects/bepinex_be/793/BepInEx-Unity.IL2CPP-win-x64-6.0.0-be.793%2Bdbc82f0.zip),
commit [BepInEx/BepInEx dbc82f0](https://github.com/BepInEx/BepInEx/tree/dbc82f05b8ea34833de5b6a723eb60dd8398e0b1).
Every file in this directory except `BepInEx.Core/Bootstrap/BaseChainloader.cs`
and this file is unchanged upstream source.

The runtime ships `BepInEx/core/BepInEx.Core.dll` (netstandard2.0) built from
this source. Every other BepInEx file, including `BepInEx.Core.xml`, is the
official be.793 file. Build with `tools/build-bepinex-core.ps1`. It builds only
`BepInEx.Core/BepInEx.Core.csproj`. The assembly keeps version 6.0.0.0, like
the official be.793 `BepInEx.Core.dll`; its informational version is
`6.0.0-be.793+dbc82f05b8ea34833de5b6a723eb60dd8398e0b1.carx` to mark the
modified build.

## CarX changes

Modified by the CarX-Modding project in December 2026.

1. `BepInEx.Core/Bootstrap/BaseChainloader.cs`: Harmony patches of a plugin
   that fails to load are reverted.

   Upstream, when a plugin's `Load` throws, the chainloader logs
   `Error loading [plugin]: ...`, marks the plugin invalid and removes it from
   `Plugins`, but leaves the Harmony patches the plugin applied before it
   threw. They keep running code of a plugin that never finished loading; on
   this game a plugin that threw a `TypeLoadException` in `Load` left an IL2CPP
   method patch behind that then threw `MissingMethodException` several times a
   second.

   Now, just before the plugin's module constructor and `LoadPlugin` run, the
   chainloader records the owner IDs of all applied Harmony patches
   (`Harmony.GetAllPatchedMethods`, `Harmony.GetPatchInfo(...).Owners`). If the
   module constructor or `LoadPlugin` (which calls the plugin's `Load`) throws,
   it logs the unchanged `Error loading` line and then calls
   `Harmony.UnpatchID` for every owner ID that did not exist before, and logs
   `Reverted N Harmony patch(es) from [plugin] after it failed to load`.
   Owner IDs that already had patches before the plugin's code ran (for example
   an ID shared with plugins that loaded earlier) are never unpatched, so
   patches the failed plugin added under such an ID stay. Nothing changes when
   the plugin loads, when it applied no patches under a new ID, or when only a
   `PluginLoaded` event handler throws after `Load` returned. The cleanup
   catches every exception: a failure is logged as a warning and loading
   continues with the next plugin, as before.

   The preloader's patcher paths (`AssemblyPatcher` in
   `BepInEx.Preloader.Core`, which stays the official file) are unchanged.
   Upstream does not disable a patcher when one of its steps throws: a patcher
   whose initializer, patch method or finalizer throws still runs its other
   steps, so reverting its Harmony patches would break a patcher that
   upstream keeps running. Patchers change assemblies with Mono.Cecil before
   they load; they do not normally apply Harmony patches.

This file is also new.
