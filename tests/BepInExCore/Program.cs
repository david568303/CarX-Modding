// Exercises the CarX change in src/BepInEx/BepInEx.Core/Bootstrap/BaseChainloader.cs
// (see src/BepInEx/CARX-CHANGES.md): Harmony patches applied by a plugin whose Load
// throws are reverted, while owners that existed before the plugin loaded keep theirs.
using System.Reflection;
using System.Runtime.CompilerServices;
using BepInEx;
using BepInEx.Bootstrap;
using BepInEx.Logging;
using HarmonyLib;

var failures = new List<string>();
void Check(bool condition, string what)
{
    Console.WriteLine((condition ? "PASS " : "FAIL ") + what);
    if (!condition) failures.Add(what);
}

var root = Path.Combine(Path.GetTempPath(), "carx-bepinex-core-test-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
try
{
    Paths.SetExecutablePath(Path.Combine(root, "Game.exe"), Path.Combine(root, "BepInEx"));
    var log = new LogCapture();
    BepInEx.Logging.Logger.Listeners.Add(log);
    var core = typeof(BaseChainloader<>).Assembly;
    Console.WriteLine($"BepInEx.Core {core.GetName().Version} {core.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion}");

    // Owners that exist before any plugin loads.
    new Harmony("test.preexisting").Patch(Hooks.Method(nameof(Targets.A)), prefix: Hooks.Patch(nameof(Hooks.PreexistingA)));
    new Harmony("test.shared").Patch(Hooks.Method(nameof(Targets.B)), prefix: Hooks.Patch(nameof(Hooks.SharedB1)));

    var chainloader = new TestChainloader();
    chainloader.Loads["test.failing"] = () =>
    {
        var harmony = new Harmony("plugin.failing");
        harmony.Patch(Hooks.Method(nameof(Targets.A)), prefix: Hooks.Patch(nameof(Hooks.FailingA)));
        harmony.Patch(Hooks.Method(nameof(Targets.C)), postfix: Hooks.Patch(nameof(Hooks.FailingC)));
        new Harmony("plugin.failing.second").Patch(Hooks.Method(nameof(Targets.D)), prefix: Hooks.Patch(nameof(Hooks.FailingD)));
        new Harmony("test.shared").Patch(Hooks.Method(nameof(Targets.B)), prefix: Hooks.Patch(nameof(Hooks.SharedB2)));
        throw new TypeLoadException("simulated failure after patching");
    };
    chainloader.Loads["test.good"] = () =>
        new Harmony("plugin.good").Patch(Hooks.Method(nameof(Targets.E)), prefix: Hooks.Patch(nameof(Hooks.GoodE)));
    chainloader.Loads["test.nopatch"] = () => throw new InvalidOperationException("simulated failure without patches");
    chainloader.Loads["test.event"] = () =>
        new Harmony("plugin.event").Patch(Hooks.Method(nameof(Targets.F)), prefix: Hooks.Patch(nameof(Hooks.EventF)));
    chainloader.PluginLoaded += plugin =>
    {
        if (plugin.Metadata.GUID == "test.event") throw new InvalidOperationException("simulated PluginLoaded handler failure");
    };

    var loaded = chainloader.Load(new[]
    {
        TestChainloader.Info("test.failing", "Failing Plugin"),
        TestChainloader.Info("test.good", "Good Plugin"),
        TestChainloader.Info("test.nopatch", "No Patch Plugin"),
        TestChainloader.Info("test.event", "Event Plugin"),
    });

    Check(!chainloader.Plugins.ContainsKey("test.failing") && chainloader.Plugins.ContainsKey("test.good"), "only the good plugin stays in Plugins");
    Check(loaded.Any(p => p.Metadata.GUID == "test.good") && loaded.All(p => p.Metadata.GUID != "test.failing"), "LoadPlugins returns the good plugin, not the failed one");
    Check(log.Lines.Any(l => l.StartsWith("[Error] Error loading [Failing Plugin 1.0.0]: System.TypeLoadException: simulated failure after patching", StringComparison.Ordinal)),
        "the original error line is logged for the failed plugin");
    Check(log.Lines.Contains("[Warning] Reverted 3 Harmony patch(es) from [Failing Plugin 1.0.0] after it failed to load"),
        "the revert line counts the failed plugin's 3 patches under new owners");
    var errorIndex = log.Lines.FindIndex(l => l.StartsWith("[Error] Error loading [Failing Plugin", StringComparison.Ordinal));
    var revertIndex = log.Lines.FindIndex(l => l.StartsWith("[Warning] Reverted 3", StringComparison.Ordinal));
    Check(errorIndex >= 0 && revertIndex == errorIndex + 1, "the revert line follows the error line");
    Check(log.Lines.Count(l => l.Contains("Reverted", StringComparison.Ordinal)) == 1, "no other plugin logs a revert");
    Check(log.Lines.Any(l => l.StartsWith("[Error] Error loading [No Patch Plugin 1.0.0]", StringComparison.Ordinal)), "a failing plugin without patches still logs its error");
    Check(log.Lines.Any(l => l.StartsWith("[Error] Error loading [Event Plugin 1.0.0]", StringComparison.Ordinal)), "a PluginLoaded handler failure still logs the upstream error");
    Check(!log.Lines.Any(l => l.Contains("could not be reverted", StringComparison.Ordinal) || l.StartsWith("[Warning] Could not", StringComparison.Ordinal)), "no cleanup warnings");

    var owners = Harmony.GetAllPatchedMethods().SelectMany(m => Harmony.GetPatchInfo(m).Owners).Distinct().OrderBy(o => o, StringComparer.Ordinal).ToArray();
    Console.WriteLine("Owners after loading: " + string.Join(", ", owners));
    Check(!owners.Contains("plugin.failing") && !owners.Contains("plugin.failing.second"), "the failed plugin's new owners are gone");
    Check(owners.Contains("test.preexisting") && owners.Contains("test.shared") && owners.Contains("plugin.good") && owners.Contains("plugin.event"),
        "pre-existing, shared, loaded-plugin and PluginLoaded-failure owners are kept");
    Check(Harmony.GetPatchInfo(Hooks.Method(nameof(Targets.B))).Prefixes.Count(p => p.owner == "test.shared") == 2,
        "the shared owner keeps both patches, including the one the failed plugin added");
    Check(Harmony.GetPatchInfo(Hooks.Method(nameof(Targets.C))) is not { } c || c.Postfixes.Count == 0, "the failed plugin's postfix on C is gone");

    Hooks.Reset();
    Check(Targets.A(1) == 2 && Hooks.Calls == "PreexistingA;", "A runs only the pre-existing prefix");
    Hooks.Reset();
    Check(Targets.B(1) == 2 && Hooks.Calls.Contains("SharedB1;") && Hooks.Calls.Contains("SharedB2;"), "B runs both shared-owner prefixes");
    Hooks.Reset();
    Check(Targets.C(1) == 2 && Targets.D(1) == 2 && Hooks.Calls.Length == 0, "C and D run without the failed plugin's patches");
    Hooks.Reset();
    Check(Targets.E(1) == 2 && Targets.F(1) == 2 && Hooks.Calls == "GoodE;EventF;", "patches of loaded plugins still run");
}
catch (Exception e)
{
    failures.Add("unexpected exception: " + e);
    Console.WriteLine(e);
}
finally
{
    try { Directory.Delete(root, true); } catch { }
}

Console.WriteLine(failures.Count == 0 ? "All BepInEx.Core checks passed." : $"{failures.Count} BepInEx.Core check(s) failed.");
return failures.Count == 0 ? 0 : 1;

sealed class LogCapture : ILogListener
{
    public List<string> Lines { get; } = new();
    public LogLevel LogLevelFilter => LogLevel.All;
    public void LogEvent(object sender, LogEventArgs eventArgs)
    {
        var line = $"[{eventArgs.Level}] {eventArgs.Data}";
        lock (Lines) Lines.Add(line);
        Console.WriteLine("  log " + line.Split('\n')[0].TrimEnd('\r'));
    }
    public void Dispose() { }
}

sealed class TestChainloader : BaseChainloader<object>
{
    public Dictionary<string, Action> Loads { get; } = new();

    protected override IList<PluginInfo> ModifyLoadOrder(IList<PluginInfo> plugins) => plugins;

    public override object LoadPlugin(PluginInfo pluginInfo, Assembly pluginAssembly)
    {
        Loads[pluginInfo.Metadata.GUID]();
        return new object();
    }

    // The chainloader's own LoadPlugins(IList<PluginInfo>) is private; Execute would discover plugins on disk.
    public IList<PluginInfo> Load(IList<PluginInfo> plugins) =>
        (IList<PluginInfo>) typeof(BaseChainloader<object>)
            .GetMethod("LoadPlugins", BindingFlags.Instance | BindingFlags.NonPublic, null, new[] { typeof(IList<PluginInfo>) }, null)!
            .Invoke(this, new object[] { plugins })!;

    public static PluginInfo Info(string guid, string name)
    {
        var info = new PluginInfo();
        void Set(string property, object value) =>
            typeof(PluginInfo).GetProperty(property)!.GetSetMethod(true)!.Invoke(info, new[] { value });
        Set(nameof(PluginInfo.Metadata), new BepInPlugin(guid, name, "1.0.0"));
        Set(nameof(PluginInfo.Location), typeof(TestChainloader).Assembly.Location);
        Set(nameof(PluginInfo.TypeName), typeof(TestChainloader).FullName!);
        Set(nameof(PluginInfo.Dependencies), Array.Empty<BepInDependency>());
        Set(nameof(PluginInfo.Processes), Array.Empty<BepInProcess>());
        Set(nameof(PluginInfo.Incompatibilities), Array.Empty<BepInIncompatibility>());
        return info;
    }
}

static class Targets
{
    [MethodImpl(MethodImplOptions.NoInlining)] public static int A(int x) => x + 1;
    [MethodImpl(MethodImplOptions.NoInlining)] public static int B(int x) => x + 1;
    [MethodImpl(MethodImplOptions.NoInlining)] public static int C(int x) => x + 1;
    [MethodImpl(MethodImplOptions.NoInlining)] public static int D(int x) => x + 1;
    [MethodImpl(MethodImplOptions.NoInlining)] public static int E(int x) => x + 1;
    [MethodImpl(MethodImplOptions.NoInlining)] public static int F(int x) => x + 1;
}

static class Hooks
{
    public static string Calls = "";
    public static void Reset() => Calls = "";
    public static MethodInfo Method(string name) => typeof(Targets).GetMethod(name)!;
    public static HarmonyMethod Patch(string name) => new(typeof(Hooks).GetMethod(name));
    public static void PreexistingA() => Calls += "PreexistingA;";
    public static void FailingA() => Calls += "FailingA;";
    public static void SharedB1() => Calls += "SharedB1;";
    public static void SharedB2() => Calls += "SharedB2;";
    public static void FailingC() => Calls += "FailingC;";
    public static void FailingD() => Calls += "FailingD;";
    public static void GoodE() => Calls += "GoodE;";
    public static void EventF() => Calls += "EventF;";
}
