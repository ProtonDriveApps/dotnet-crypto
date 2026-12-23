namespace Proton.Cryptography.Pgp;

public enum PgpVerificationStatus
{
    Ok = 0,
    NoSignature = 1,
    NoUsableKey = 2,
    Rejected = 3,
    BadContext = 4,
    MalformedOrIncomplete = 5,
}
