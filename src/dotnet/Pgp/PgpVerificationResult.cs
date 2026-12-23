using System.Runtime.CompilerServices;
using Proton.Cryptography.Interop;
using Proton.Cryptography.Pgp.Interop;

namespace Proton.Cryptography.Pgp;

public readonly partial struct PgpVerificationResult : IDisposable
{
    internal PgpVerificationResult(nint foreignHandle)
    {
        ForeignHandle = new ForeignVerificationResultSafeHandle(foreignHandle);
    }

    public PgpVerificationStatus Status => GetStatusAndErrorMessage().Status;

    /// <summary>
    /// Gets the library's explanation of why <see cref="Status"/> is not <see cref="PgpVerificationStatus.Ok"/>.
    /// It is <see langword="null"/> when the status is <see cref="PgpVerificationStatus.Ok"/>, and may also be
    /// <see langword="null"/> if no message is available.
    /// </summary>
    /// <remarks>
    /// The wording is not a stable contract and must not be parsed. The text may include signature and key identifiers
    /// and timestamps.
    /// </remarks>
    public string? ErrorMessage => GetStatusAndErrorMessage().ErrorMessage;

    private ForeignVerificationResultSafeHandle ForeignHandle => field ?? throw new InvalidOperationException("Invalid handle");

    private (PgpVerificationStatus Status, string? ErrorMessage) GetStatusAndErrorMessage()
    {
        using var error = ForeignFunctions.GetVerificationStatus(ForeignHandle, out var status);

        if (status == PgpVerificationStatus.Ok)
        {
            error.ThrowPgpOrStreamExceptionIfAny();

            return (status, null);
        }

        return (status, error.TryGetMessage(out var message) ? message : null);
    }

    public PgpSignatureDetails GetSignatureDetails()
    {
        throw new NotImplementedException();
    }

    public string[] GetAllSignatures()
    {
        throw new NotImplementedException();
    }

    public void Dispose()
    {
        ForeignHandle.Dispose();
    }

    private static partial class ForeignFunctions
    {
        [LibraryImport(Constants.ForeignLibraryName, EntryPoint = "pgp_verification_result_error")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        public static partial InteropError GetVerificationStatus(
            ForeignVerificationResultSafeHandle verificationResultHandle,
            out PgpVerificationStatus status);

        [LibraryImport(Constants.ForeignLibraryName, EntryPoint = "pgp_verification_result_destroy")]
        [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
        public static partial void ReleaseHandle(nint handle);
    }

    private sealed class ForeignVerificationResultSafeHandle : SafeHandleZeroIsInvalid
    {
        public ForeignVerificationResultSafeHandle(nint handle)
            : base(ownsHandle: true, UnmanagedSizeEstimates.SmallObject)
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
