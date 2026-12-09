using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Xml;
using RealityDismo.Csfd;

namespace Reports;

public record PartitionConfig(int Repository, int Partitions, string SourceCommit, string SitemapDigest);
public record PageMetadata(string Url, DateTimeOffset AttemptedAt, int? Status, string ContentType,
    bool Success, string? Error, int BodyBytes, int Partition);
public static class Report
{
    public static int Partition(string url, int count) =>
        (int)(new BigInteger(SHA256.HashData(Encoding.UTF8.GetBytes(url)), isUnsigned:true, isBigEndian:true) % count);
    public static string Filename(string url) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(url))).ToLowerInvariant()+".html";
    public static string Comment(PageMetadata metadata) =>
        "<!-- report-metadata: " + JsonSerializer.Serialize(metadata, JsonOptions)
            .Replace("-", "\\u002d", StringComparison.Ordinal) + " -->\n";
    public static readonly JsonSerializerOptions JsonOptions = new() { PropertyNamingPolicy=JsonNamingPolicy.CamelCase, PropertyNameCaseInsensitive=true };

    public static IEnumerable<string> SelectUrls(string directory, int partition, int count)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var file in Directory.EnumerateFiles(directory,"*.xml").Order(StringComparer.Ordinal))
        {
            using var reader = XmlReader.Create(file, new XmlReaderSettings { DtdProcessing=DtdProcessing.Prohibit, XmlResolver=null });
            while (reader.Read())
            {
                if(reader.NodeType != XmlNodeType.Element || reader.LocalName != "url") continue;
                using var subtree=reader.ReadSubtree();
                while(subtree.Read())
                {
                    if(subtree.NodeType != XmlNodeType.Element || subtree.LocalName != "loc") continue;
                    var url=subtree.ReadElementContentAsString().Trim();
                    if (!Uri.TryCreate(url,UriKind.Absolute,out var uri) || uri.Scheme is not ("http" or "https"))
                        throw new InvalidDataException("Invalid sitemap URL");
                    if(Partition(url,count)==partition && seen.Add(url)) yield return url;
                }
            }
        }
    }
    public static async Task Save(string directory, string url, FetchResult result, int partition)
    {
        var metadata=new PageMetadata(url,DateTimeOffset.UtcNow,result.Status,result.ContentType,
            result.Error is null,result.Error,result.Body?.Length ?? 0,partition);
        await using var output=File.Create(Path.Combine(directory,Filename(url)));
        await output.WriteAsync(Encoding.UTF8.GetBytes(Comment(metadata)));
        if(result.Body is not null) await output.WriteAsync(result.Body);
    }
    public static async Task<int> Main(string[] args)
    {
        var directory=args.Length>0 ? Path.GetFullPath(args[0]) : Directory.GetCurrentDirectory();
        var config=JsonSerializer.Deserialize<PartitionConfig>(File.ReadAllText(Path.Combine(directory,"report-config.json")),JsonOptions)!;
        if(config.Partitions<1 || config.Repository<1 || config.Repository>config.Partitions) throw new InvalidDataException("Invalid partition configuration");
        var urls=SelectUrls(Path.Combine(directory,"sitemap"),config.Repository-1,config.Partitions).ToArray();
        Console.WriteLine($"Partition {config.Repository}/{config.Partitions}: {urls.Length} unique URLs selected");
        if(args.Contains("--list-only")) return 0;
        var pages=Path.Combine(directory,"pages"); Directory.CreateDirectory(pages);
        var statistics=new CrawlStatisticsFeature();
        using var fetcher=new CrawlFetcher(statistics:statistics);
        using var stop=new CancellationTokenSource();
        Console.CancelKeyPress += (_,e)=> { e.Cancel=true; stop.Cancel(); };
        var successful=0; var failed=0; var last=DateTimeOffset.UtcNow;
        var started=last; var summary=new ReportSummary(config.Repository,urls.Length);
        foreach(var url in urls)
        {
            stop.Token.ThrowIfCancellationRequested();
            // Exactly one logical attempt at a time; redirects and Anubis are part of this attempt.
            var result=await fetcher.Fetch(url,stop.Token);
            await Save(pages,url,result,config.Repository);
            summary.Add(url,result);
            if(result.Error is null) successful++; else failed++;
            if(summary.FailureLimitExceeded)
            {
                Log();
                Console.Error.WriteLine($"Failure limit exceeded: failed={failed}; assigned={urls.Length}; more than 10% of all assigned URLs failed. Stopping without publishing results.");
                return 1;
            }
            if(DateTimeOffset.UtcNow-last>=TimeSpan.FromMinutes(1))
            {
                Log(); last=DateTimeOffset.UtcNow;
            }
        }
        Log();
        await File.WriteAllTextAsync(Path.Combine(directory,"README.md"),
            summary.Render(started,DateTimeOffset.UtcNow,statistics.DownloadBytes,statistics.UploadBytes));
        return 0;
        void Log() => Console.WriteLine($"Report totals: completed={successful+failed}/{urls.Length}; successful={successful}; failed={failed}; download_bytes={statistics.DownloadBytes}; upload_bytes={statistics.UploadBytes}");
    }
}
