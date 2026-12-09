using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace RealityDismo.Csfd;

public sealed record FetchResult(byte[]? Body, int? Status, string ContentType, string? Error);

// Anubis protocol adapted from bartholomej/node-csfd-api (MIT); see THIRD-PARTY-NOTICES.md.
public static class Anubis
{
    public const string PassPath = "/.within.website/x/cmd/anubis/api/pass-challenge";
    public static bool IsChallenge(string html) =>
        Regex.IsMatch(html, "<script\\b[^>]*\\bid\\s*=\\s*[\"']anubis_challenge[\"']", RegexOptions.IgnoreCase)
        || html.Contains("/.within.website/x/cmd/anubis/", StringComparison.Ordinal)
        || Regex.IsMatch(WebUtility.HtmlDecode(html), @"<title\b[^>]*>\s*Making sure you're not a bot!\s*</title>", RegexOptions.IgnoreCase);

    public static (string Hash, long Nonce) Solve(string data, int difficulty, CancellationToken ct)
    {
        if (difficulty is < 0 or > 64) throw new InvalidDataException("Invalid Anubis difficulty");
        var watch = Stopwatch.StartNew();
        var prefix = Encoding.UTF8.GetBytes(data);
        var input = new byte[prefix.Length + 20]; prefix.CopyTo(input, 0);
        Span<byte> digest = stackalloc byte[32];
        for (long nonce = 0; ; nonce++)
        {
            if ((nonce & 1023) == 0)
            {
                ct.ThrowIfCancellationRequested();
                if (watch.Elapsed >= TimeSpan.FromSeconds(10)) throw new InvalidDataException("Anubis proof-of-work exceeded 10 seconds");
            }
            var digits = Encoding.ASCII.GetBytes(nonce.ToString(CultureInfo.InvariantCulture), input.AsSpan(prefix.Length));
            SHA256.HashData(input.AsSpan(0, prefix.Length + digits), digest);
            var valid = true;
            for (var i = 0; i < difficulty / 2; i++) if (digest[i] != 0) { valid = false; break; }
            if (valid && (difficulty % 2 == 0 || (digest[difficulty / 2] >> 4) == 0))
                return (Convert.ToHexString(digest).ToLowerInvariant(), nonce);
        }
    }

    public static async Task<Uri> PassUri(string html, Uri target, string? refresh, CancellationToken ct)
    {
        var script = Regex.Matches(html, @"<script\b(?<attrs>[^>]*)>(?<json>[\s\S]*?)</script>", RegexOptions.IgnoreCase)
            .Cast<Match>().FirstOrDefault(m => Regex.IsMatch(m.Groups["attrs"].Value, "\\bid\\s*=\\s*[\"']anubis_challenge[\"']", RegexOptions.IgnoreCase));
        if (script is null) throw new InvalidDataException("Anubis challenge JSON missing");
        using var document = JsonDocument.Parse(script.Groups["json"].Value);
        var rules = document.RootElement.GetProperty("rules");
        var challenge = document.RootElement.GetProperty("challenge");
        var algorithm = rules.GetProperty("algorithm").GetString();
        var id = challenge.GetProperty("id").GetString() ?? throw new InvalidDataException("Missing challenge id");
        var data = challenge.GetProperty("randomData").GetString() ?? throw new InvalidDataException("Missing random data");
        var endpoint = new Uri(target, PassPath);
        static string E(string value) => Uri.EscapeDataString(value);
        if (algorithm is "fast" or "slow")
        {
            var watch = Stopwatch.StartNew();
            var proof = await Task.Run(() => Solve(data, rules.GetProperty("difficulty").GetInt32(), ct), ct);
            return new Uri(endpoint + $"?id={E(id)}&response={proof.Hash}&nonce={proof.Nonce}&redir={E(target.AbsoluteUri)}&elapsedTime={watch.ElapsedMilliseconds}");
        }
        if (algorithm != "metarefresh") throw new InvalidDataException("Unsupported Anubis algorithm: " + algorithm);
        if (refresh is null)
        {
            var meta = Regex.Match(html, "<meta[^>]+http-equiv=[\"']?refresh[\"']?[^>]*content=[\"'](?<value>[^\"']+)", RegexOptions.IgnoreCase);
            if (meta.Success) refresh = WebUtility.HtmlDecode(meta.Groups["value"].Value);
        }
        var directive = Regex.Match(refresh ?? "", @"^\s*(\d+)\s*;\s*url=(.+)$", RegexOptions.IgnoreCase);
        var seconds = directive.Success ? int.Parse(directive.Groups[1].Value, CultureInfo.InvariantCulture) : 2;
        if (seconds > 10) throw new InvalidDataException("Anubis refresh exceeds 10 seconds");
        var pass = directive.Success ? new Uri(target, directive.Groups[2].Value.Trim().Trim('\"', '\''))
            : new Uri(endpoint + $"?id={E(id)}&challenge={E(data)}&redir={E(target.AbsoluteUri)}");
        if (pass.GetLeftPart(UriPartial.Authority) != target.GetLeftPart(UriPartial.Authority) || pass.AbsolutePath != PassPath)
            throw new InvalidDataException("Unexpected Anubis refresh target");
        await Task.Delay(TimeSpan.FromSeconds(seconds), ct);
        return pass;
    }
}

public sealed class CrawlFetcher : IDisposable
{
    // Concurrent requests rent different cookie sessions; each verification exchange owns its session.
    sealed class Session : IDisposable
    {
        public readonly HttpClient Client;
        public Session(Func<HttpMessageHandler>? handler, CrawlStatisticsFeature? statistics)
        {
            Client = new HttpClient(handler?.Invoke() ?? CrawlTransport.CreateHandler(statistics))
            { Timeout = Timeout.InfiniteTimeSpan };
            Client.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36");
            Client.DefaultRequestHeaders.Accept.ParseAdd("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");
            Client.DefaultRequestHeaders.AcceptLanguage.ParseAdd("cs-CZ,cs;q=0.9,en;q=0.7");
            Client.DefaultRequestHeaders.TryAddWithoutValidation("Sec-Ch-Ua", "\"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"");
            Client.DefaultRequestHeaders.TryAddWithoutValidation("Sec-Ch-Ua-Mobile", "?0");
            Client.DefaultRequestHeaders.TryAddWithoutValidation("Sec-Ch-Ua-Platform", "\"Windows\"");
            Client.DefaultRequestHeaders.TryAddWithoutValidation("Sec-Fetch-Dest", "document");
            Client.DefaultRequestHeaders.TryAddWithoutValidation("Sec-Fetch-Mode", "navigate");
            Client.DefaultRequestHeaders.TryAddWithoutValidation("Sec-Fetch-Site", "none");
            Client.DefaultRequestHeaders.TryAddWithoutValidation("Sec-Fetch-User", "?1");
            Client.DefaultRequestHeaders.TryAddWithoutValidation("Upgrade-Insecure-Requests", "1");
        }
        public void Dispose() { Client.Dispose(); }
    }
    readonly ConcurrentDictionary<string, ConcurrentBag<Session>> sessions = new();
    // Shared by all cookie sessions in this worker; no delay between request starts.
    const int MaxConcurrentHttpPerHost = 2;
    readonly ConcurrentDictionary<string, SemaphoreSlim> httpSlots = new(StringComparer.OrdinalIgnoreCase);
    readonly Func<HttpMessageHandler>? handler;
    readonly TimeSpan timeout;
    readonly CrawlStatisticsFeature? statistics;
    public CrawlFetcher(Func<HttpMessageHandler>? handler = null, TimeSpan? timeout = null, CrawlStatisticsFeature? statistics = null)
    { this.statistics = statistics; this.handler = handler; this.timeout = timeout ?? TimeSpan.FromSeconds(60); }

    public async Task<FetchResult> Fetch(string url, CancellationToken cancellation = default)
    {
        var target = new Uri(url);
        var pool = sessions.GetOrAdd(target.GetLeftPart(UriPartial.Authority), _ => new ConcurrentBag<Session>());
        if (!pool.TryTake(out var session)) session = new Session(handler, statistics);
        using var timing=Timing.Start($"crawl host={target.Host}");
        timing.Mark("independent cookie session acquired");
        byte[]? body = null; int? status = null; string contentType = "";
        var challenging = false;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(timeout); var ct = deadline.Token;
            async Task<(Uri Uri, string? Refresh)> Read(Uri uri, bool followRedirects = true)
            {
                using var httpTiming=Timing.Start($"crawl HTTP host={uri.Host}");
                for(var redirects=0; ; redirects++)
                {
                    var slots = httpSlots.GetOrAdd(uri.IdnHost,
                        _ => new SemaphoreSlim(MaxConcurrentHttpPerHost, MaxConcurrentHttpPerHost));
                    await slots.WaitAsync(ct);
                    try
                    {
                        using var response = await session.Client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct);
                        body = await response.Content.ReadAsByteArrayAsync(ct);
                        status = (int)response.StatusCode;
                        contentType = response.Content.Headers.ContentType?.MediaType ?? "";
                        httpTiming.Mark($"body read; status={status}; bytes={body.Length}; redirect={redirects}");
                        if(followRedirects && status is 301 or 302 or 303 or 307 or 308 && response.Headers.Location is { } location)
                        {
                            if(redirects>=10) throw new HttpRequestException("Too many redirects");
                            uri = new Uri(uri,location); continue;
                        }
                        return (response.RequestMessage?.RequestUri ?? uri,
                            response.Headers.TryGetValues("Refresh", out var values) ? values.FirstOrDefault() : null);
                    }
                    finally { slots.Release(); }
                }
            }
            var received = await Read(target);
            var html = Encoding.UTF8.GetString(body!);
            if (Anubis.IsChallenge(html))
            {
                challenging = true;
                if (Timing.Enabled) Console.WriteLine($"Anubis verification: {target.Host}");
                Uri pass;
                using(var proofTiming=Timing.Start("Anubis proof and refresh delay"))
                    pass = await Anubis.PassUri(html, received.Uri, received.Refresh, ct);
                // CookieContainer stores the verification cookie and the auth cookie (including instance suffixes).
                // Keep the exchange redirect manual: fetch the original target exactly once afterwards.
                await Read(pass, followRedirects:false);
                if(status is not (>=200 and <400))
                    return new(body, status, contentType, "antibot: Anubis verification rejected");
                await Read(target);
                if (Anubis.IsChallenge(Encoding.UTF8.GetString(body!)))
                    return new(body, status, contentType, "antibot: Anubis challenge remains after verification");
            }
            return new(body, status, contentType, status is < 200 or >= 300 ? "HTTP " + status
                : body!.Length == 0 ? "Successful HTTP response has an empty body" : null);
        }
        catch (OperationCanceledException) when (!cancellation.IsCancellationRequested)
        { return new(body, status, contentType, challenging ? "antibot: verification timed out" : "timeout"); }
        catch (HttpRequestException e) { return new(body, status, contentType, "network: " + e.Message + " " + e.GetBaseException().Message); }
        catch (Exception e) when (e is InvalidDataException or JsonException or KeyNotFoundException or FormatException or InvalidOperationException)
        { return new(body, status, contentType, "antibot: " + e.Message); }
        finally { pool.Add(session); }
    }
    public void Dispose()
    {
        foreach(var pool in sessions.Values) foreach(var session in pool) session.Dispose();
        foreach(var slots in httpSlots.Values) slots.Dispose();
    }
}