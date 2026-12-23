namespace Proton.Cryptography.Tests.Pgp;

internal static class PgpVerificationResultAssertions
{
    public static void AssertStatusAndErrorMessage(this PgpVerificationResult verificationResult, PgpVerificationStatus expectedStatus)
    {
        verificationResult.Status.Should().Be(expectedStatus);

        var errorMessage = verificationResult.ErrorMessage;

        if (expectedStatus == PgpVerificationStatus.Ok)
        {
            errorMessage.Should().BeNull();
        }
        else
        {
            errorMessage.Should().NotBeNullOrEmpty();
        }
    }
}
