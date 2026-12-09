using System.Net;
using System.Text;
using RealityDismo.Csfd;

namespace Reports;

public sealed class ReportSummary(int partition, int total)
{
    public int Successful { get; private set; }
    public int Failed { get; private set; }
    public bool FailureLimitExceeded => (long)Failed * 10 > total;
    private readonly Dictionary<string, Failure> failures = new(StringComparer.Ordinal);
    private sealed record Failure(string Url, string Error, string Excerpt) { public int Count { get; set; } = 1; }
    public void Add(string url, FetchResult result)
    {
        if (result.Error is null) { Successful++; return; }
        Failed++;
        var kind = result.Error.Split(':', 2)[0];
        var key = $"{(result.Status is int status ? $"HTTP {status}" : "No HTTP status")} / {kind}";
        if (failures.TryGetValue(key, out var existing)) { existing.Count++; return; }
        var body = result.Body;
        var excerpt = body is { Length: > 0 }
            ? Encoding.UTF8.GetString(body, 0, Math.Min(body.Length, 2000))
            : "No response body was received.";
        failures[key] = new Failure(url, result.Error, excerpt);
    }
    private static string Escape(string value) => WebUtility.HtmlEncode(value).Replace("|", "&#124;");
    public string Render(DateTimeOffset start, DateTimeOffset end, long download, long upload)
    {
        var text = new StringBuilder($"# HTML reports: partition {partition}\n\n");
        text.AppendLine("These counts describe completed URL attempts, including failed requests.\n");
        text.AppendLine("| Metric | Value |\n|---|---:|");
        text.AppendLine($"| Assigned URLs | {total} |\n| Processed | {Successful + Failed} |\n| Successful | {Successful} |\n| Failed | {Failed} |");
        text.AppendLine($"| Started (UTC) | {start.UtcDateTime:O} |\n| Finished (UTC) | {end.UtcDateTime:O} |\n| Duration | {end-start} |");
        text.AppendLine($"| Download bytes | {download} |\n| Upload bytes | {upload} |\n");
        text.AppendLine("Traffic counters cover the HTTP transport used for requests, including redirects and challenge requests; they exclude Git transfers.\n");
        text.AppendLine("## Errors\n");
        if (failures.Count == 0) text.AppendLine("No failed requests.");
        else
        {
            var sorted = failures.OrderByDescending(x => x.Value.Count).ThenBy(x => x.Key, StringComparer.Ordinal).ToArray();
            text.AppendLine("| HTTP status / error category | Count |\n|---|---:|");
            foreach(var pair in sorted) text.AppendLine($"| {Escape(pair.Key)} | {pair.Value.Count} |");
            var top = sorted[0];
            text.AppendLine($"\n## Most frequent error\n\n{Escape(top.Key)} — {top.Value.Count} requests.\n");
            text.AppendLine($"Example URL: <code>{Escape(top.Value.Url)}</code>\n");
            text.AppendLine($"[Stored response and metadata](pages/{Report.Filename(top.Value.Url)})\n");
            text.AppendLine($"Error: <code>{Escape(top.Value.Error)}</code>\n");
            text.AppendLine($"Response excerpt (at most 2,000 bytes, displayed as text):\n\n<pre>{WebUtility.HtmlEncode(top.Value.Excerpt)}</pre>");
        }
        return text.ToString();
    }
}
