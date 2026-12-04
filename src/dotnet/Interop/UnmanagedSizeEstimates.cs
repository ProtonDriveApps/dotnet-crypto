namespace Proton.Cryptography.Interop;

/// <summary>
/// Estimates, in bytes, of the unmanaged memory kept alive by each category of safe handle, reported to the garbage collector.
/// </summary>
internal static class UnmanagedSizeEstimates
{
    public const long Key = 8 * 1024;

    public const long StreamBuffer = 256 * 1024;

    public const long SmallObject = 1024;
}
