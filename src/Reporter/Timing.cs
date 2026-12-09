using System.Diagnostics;

namespace RealityDismo.Csfd;

// Wall-clock durations may overlap (parallel requests and nested scopes); do not sum them.
public static class Timing
{
    public static bool Enabled { get; } = Environment.GetEnvironmentVariable("CRAWLER_DIAGNOSTICS") == "1";
    static long nextId;
    public static Scope Start(string operation) => new(operation);
    public sealed class Scope : IDisposable
    {
        readonly long id=Interlocked.Increment(ref nextId);
        readonly string operation;
        readonly Stopwatch total=Stopwatch.StartNew();
        readonly Stopwatch phase=Stopwatch.StartNew();
        public Scope(string operation)
        {
            this.operation=operation;
            if (Enabled) Console.WriteLine($"[timing {id}] start {operation}");
        }
        public void Mark(string phaseName)
        {
            if (Enabled) Console.WriteLine($"[timing {id}] {operation}: {phaseName}; phase_ms={phase.Elapsed.TotalMilliseconds:F0}; total_ms={total.Elapsed.TotalMilliseconds:F0}");
            phase.Restart();
        }
        public void Dispose() { if (Enabled) Console.WriteLine($"[timing {id}] end {operation}; elapsed_ms={total.Elapsed.TotalMilliseconds:F0}"); }
    }
}
