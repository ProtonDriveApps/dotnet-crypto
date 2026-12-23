namespace Proton.Cryptography.Tests.Pgp;

public class PgpVerifierTest
{
    [Theory]
    [MemberData(nameof(VerificationTestData.PlainMessagesWithInlineSignatures), MemberType = typeof(VerificationTestData))]
    public void Verify_ReturnsExpectedVerificationStatusAndErrorMessage_WhenSignatureIsInlineInStream(
        Func<byte[]> message,
        PgpVerificationContext? verificationContext,
        PgpVerificationStatus expectedStatus)
    {
        // Arrange
        using var inputStream = new MemoryStream(message.Invoke(), writable: false);

        // Act
        using var verificationResult = PgpVerifier.Verify(inputStream, PgpSamples.UnlockedPrivateKey, PgpEncoding.AsciiArmor, verificationContext);

        // Assert
        verificationResult.AssertStatusAndErrorMessage(expectedStatus);
    }

    [Theory]
    [MemberData(nameof(VerificationTestData.PlainMessagesWithInlineSignatures), MemberType = typeof(VerificationTestData))]
    public void Verify_ReturnsExpectedVerificationStatusAndErrorMessage_WhenSignatureIsInline(
        Func<byte[]> message,
        PgpVerificationContext? verificationContext,
        PgpVerificationStatus expectedStatus)
    {
        // Act
        using var verificationResult = PgpVerifier.Verify(message.Invoke(), PgpSamples.UnlockedPrivateKey, PgpEncoding.AsciiArmor, verificationContext);

        // Assert
        verificationResult.AssertStatusAndErrorMessage(expectedStatus);
    }

    [Theory]
    [MemberData(nameof(VerificationTestData.DetachedPlainSignatures), MemberType = typeof(VerificationTestData))]
    public void Verify_ReturnsExpectedVerificationStatusAndErrorMessage_WhenSignatureIsDetached(
        Func<byte[]> signature,
        PgpEncoding encoding,
        PgpVerificationStatus expectedStatus)
    {
        // Act
        using var verificationResult = PgpVerifier.Verify(PgpSamples.PlainText, signature.Invoke(), PgpSamples.PublicKey, encoding);

        // Assert
        verificationResult.AssertStatusAndErrorMessage(expectedStatus);
    }

    [Theory]
    [MemberData(nameof(VerificationTestData.DetachedMalformedSignatures), MemberType = typeof(VerificationTestData))]
    public void Verify_ReturnsExpectedVerificationStatusAndErrorMessage_WhenDetachedSignatureIsMalformed(
        Func<byte[]> signature,
        PgpEncoding encoding,
        PgpVerificationStatus expectedStatus)
    {
        // Act
        using var verificationResult = PgpVerifier.Verify(PgpSamples.PlainText, signature.Invoke(), PgpSamples.PublicKey, encoding);

        // Assert
        verificationResult.AssertStatusAndErrorMessage(expectedStatus);
    }

    [Theory]
    [MemberData(nameof(VerificationTestData.DetachedMalformedSignatures), MemberType = typeof(VerificationTestData))]
    public void Verify_ReturnsExpectedVerificationStatusAndErrorMessage_WhenDetachedSignatureIsMalformedAndDataIsInStream(
        Func<byte[]> signature,
        PgpEncoding encoding,
        PgpVerificationStatus expectedStatus)
    {
        // Arrange
        using var inputStream = new MemoryStream(PgpSamples.PlainText, writable: false);

        // Act
        using var verificationResult = PgpVerifier.Verify(inputStream, signature.Invoke(), PgpSamples.PublicKey, encoding);

        // Assert
        verificationResult.AssertStatusAndErrorMessage(expectedStatus);
    }
}
