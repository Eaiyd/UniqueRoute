namespace UniqueRoute.Models;

public sealed class TargetExeEntry
{
    public string FilePath { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;
    public bool IncludeChildren { get; set; } = true;

    public string FileName => string.IsNullOrWhiteSpace(FilePath)
        ? string.Empty
        : Path.GetFileName(FilePath);

    public string DisplayPath => FilePath;
}
