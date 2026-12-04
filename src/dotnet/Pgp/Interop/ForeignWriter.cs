using System.Runtime.CompilerServices;
using Proton.Cryptography.Interop;

namespace Proton.Cryptography.Pgp.Interop;

internal readonly partial struct ForeignWriter(nint foreignHandle) : IDisposable
{
    private ForeignWriterSafeHandle ForeignHandle { get => field ?? throw new InvalidOperationException("Invalid handle"); } = new(foreignHandle);

    public int Write(ReadOnlySpan<byte> buffer, params ReadOnlySpan<ExceptionRecordingStream?> outputStreams)
    {
        using var error = ForeignFunctions.Write(ForeignHandle, MemoryMarshal.GetReference(buffer), (nuint)buffer.Length, out var numberOfBytesWritten);
        error.ThrowPgpOrStreamExceptionIfAny(outputStreams);

        return (int)numberOfBytesWritten;
    }

    public void WriteEnd(params ReadOnlySpan<ExceptionRecordingStream?> outputStreams)
    {
        using var error = ForeignFunctions.Close(ForeignHandle);
        error.ThrowPgpOrStreamExceptionIfAny(outputStreams);
    }

    public void Dispose()
    {
        ForeignHandle.Dispose();
    }

    private static partial class ForeignFunctions
    {
        [LibraryImport(Constants.ForeignLibraryName, EntryPoint = "pgp_message_writer_write")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        public static partial InteropError Write(ForeignWriterSafeHandle writerHandle, in byte buffer, nuint bufferLength, out nint numberOfBytesWritten);

        [LibraryImport(Constants.ForeignLibraryName, EntryPoint = "pgp_message_writer_close")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        public static partial InteropError Close(ForeignWriterSafeHandle writerHandle);

        [LibraryImport(Constants.ForeignLibraryName, EntryPoint = "pgp_message_writer_destroy")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        public static partial void ReleaseHandle(nint writerHandle);
    }

    private sealed class ForeignWriterSafeHandle() : SafeHandleZeroIsInvalid(ownsHandle: true, UnmanagedSizeEstimates.StreamBuffer)
    {
        public ForeignWriterSafeHandle(nint handle)
            : this()
        {
            SetHandle(handle);
        }

        protected override bool ReleaseHandle()
        {
            ForeignFunctions.ReleaseHandle(handle);

            return true;
        }
    }
}
