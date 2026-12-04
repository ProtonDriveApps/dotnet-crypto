namespace Proton.Cryptography.Interop;

/// <summary>
/// A safe handle for which zero is the only invalid value. It can report an estimate of the unmanaged memory kept alive
/// by the handle to the garbage collector, which is added at construction and removed once when the handle is disposed or finalized.
/// </summary>
public abstract class SafeHandleZeroIsInvalid : SafeHandle
{
    private long _reportedMemoryPressure;

    protected SafeHandleZeroIsInvalid(bool ownsHandle)
        : this(ownsHandle, 0)
    {
    }

    /// <param name="ownsHandle">Whether the handle releases the native handle when it is disposed or finalized.</param>
    /// <param name="estimatedUnmanagedSize">The number of bytes of unmanaged memory to report to the garbage collector, if above zero.</param>
    protected SafeHandleZeroIsInvalid(bool ownsHandle, long estimatedUnmanagedSize)
        : base(nint.Zero, ownsHandle)
    {
        if (estimatedUnmanagedSize <= 0)
        {
            return;
        }

        GC.AddMemoryPressure(estimatedUnmanagedSize);
        _reportedMemoryPressure = estimatedUnmanagedSize;
    }

    public override bool IsInvalid => handle == nint.Zero;

    protected override void Dispose(bool disposing)
    {
        var reportedMemoryPressure = Interlocked.Exchange(ref _reportedMemoryPressure, 0);

        if (reportedMemoryPressure > 0)
        {
            GC.RemoveMemoryPressure(reportedMemoryPressure);
        }

        base.Dispose(disposing);
    }
}
