namespace Proton.Cryptography.Tests.Pgp;

public class PgpDecrypterTest
{
    [Theory]
    [InlineData(PgpProfile.Proton)]
    [InlineData(PgpProfile.ProtonAead)]
    public void DecryptSessionKey_DecryptsSessionKey(PgpProfile profile)
    {
        // Arrange
        var (privateKey, keyPacket) = profile == PgpProfile.Proton
            ? (PgpSamples.UnlockedPrivateKey, PgpSamples.KeyPacket)
            : (PgpSamples.UnlockedPrivateKeyV6, PgpSamples.KeyPacketV6);

        // Act
        var sessionKey = PgpDecrypter.DecryptSessionKey(keyPacket, privateKey);

        // Assert
        sessionKey.Should().NotBeNull();
    }

    [Theory]
    [InlineData(PgpProfile.Proton)]
    [InlineData(PgpProfile.ProtonAead)]
    public void DecryptSessionKey_DecryptsSessionKeyWithExtensionMethod(PgpProfile profile)
    {
        // Arrange
        var privateKey = profile == PgpProfile.Proton ? PgpSamples.UnlockedPrivateKey : PgpSamples.UnlockedPrivateKeyV6;
        var keyPacket = profile == PgpProfile.Proton ? PgpSamples.KeyPacket : PgpSamples.KeyPacketV6;

        // Act
        var sessionKey = privateKey.DecryptSessionKey(keyPacket);

        // Assert
        sessionKey.Should().NotBeNull();
    }

    [Fact]
    public void Decrypt_DecryptsMessage_WithPrivateKey()
    {
        // Act
        var output = PgpDecrypter.Decrypt(PgpSamples.KeyBasedArmoredEncryptedUnsignedMessage, PgpSamples.UnlockedPrivateKey, PgpEncoding.AsciiArmor);

        // Assert
        output.Should().Equal(PgpSamples.PlainText);
    }

    [Fact]
    public void Decrypt_DecryptsMessage_WithPrivateKeyV6()
    {
        // Act
        var output = PgpDecrypter.Decrypt(PgpSamples.KeyBasedArmoredEncryptedUnsignedAeadMessage, PgpSamples.UnlockedPrivateKeyV6, PgpEncoding.AsciiArmor);

        // Assert
        output.Should().Equal(PgpSamples.PlainText);
    }

    [Fact]
    public void Decrypt_DecryptsMessage_WithPassword()
    {
        // Act
        var output = PgpDecrypter.Decrypt(PgpSamples.PasswordBasedArmoredEncryptedUnsignedMessage, PgpSamples.Password, PgpEncoding.AsciiArmor);

        // Assert
        output.Should().Equal(PgpSamples.PlainText);
    }

    [Fact]
    public void Decrypt_DecryptsDataPacket_WithSessionKey()
    {
        // Act
        var output = PgpDecrypter.Decrypt(PgpSamples.LongDataPacket, PgpSamples.SessionKey);

        // Assert
        output.Should().Equal(PgpSamples.LongPlainText);
    }

    [Theory]
    [MemberData(nameof(VerificationTestData.EncryptedMessagesWithInlineSignatures), MemberType = typeof(VerificationTestData))]
    public void Decrypt_ReturnsExpectedVerificationStatusAndErrorMessage_WhenSignatureIsInline(
        Func<byte[]> armoredInput,
        PgpVerificationContext? verificationContext,
        PgpVerificationStatus expectedStatus)
    {
        // Act
        PgpDecrypter.DecryptAndVerify(
            armoredInput.Invoke(),
            PgpSamples.UnlockedPrivateKey,
            PgpSamples.PublicKey,
            out var verificationResult,
            PgpEncoding.AsciiArmor,
            verificationContext);

        // Assert
        verificationResult.AssertStatusAndErrorMessage(expectedStatus);
    }

    [Theory]
    [MemberData(nameof(VerificationTestData.DetachedSignatures), MemberType = typeof(VerificationTestData))]
    public void Decrypt_ReturnsExpectedVerificationStatusAndErrorMessage_WhenSignatureIsDetached(
        Func<byte[]> signatureInput,
        PgpEncoding signatureEncoding,
        EncryptionState signatureEncryptionState,
        PgpVerificationStatus expectedStatus)
    {
        // Act
        PgpDecrypter.DecryptAndVerify(
            PgpSamples.KeyBasedArmoredEncryptedUnsignedMessage,
            PgpSamples.UnlockedPrivateKey,
            signatureInput.Invoke(),
            PgpSamples.PublicKey,
            out var verificationResult,
            PgpEncoding.AsciiArmor,
            signatureEncoding,
            signatureEncryptionState);

        // Assert
        verificationResult.AssertStatusAndErrorMessage(expectedStatus);
    }
}
