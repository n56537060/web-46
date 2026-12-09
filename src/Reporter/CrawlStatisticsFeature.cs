namespace RealityDismo.Csfd;
public sealed class CrawlStatisticsFeature
{
    long downloadBytes,uploadBytes;
    public long DownloadBytes => Interlocked.Read(ref downloadBytes);
    public long UploadBytes => Interlocked.Read(ref uploadBytes);
    public void Downloaded(int count) => Interlocked.Add(ref downloadBytes,count);
    public void Uploaded(int count) => Interlocked.Add(ref uploadBytes,count);
}
