using Application.Services;

namespace Application.Tests;

public sealed class SensitiveDataRedactorTests
{
    [Fact]
    public void Redact_RemovesBearerTokens_SyntheticStripeKeys_AndPasswords()
    {
        var raw = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig; " +
                  "Stripe=sk_test_FAKE_FOR_CLASSROOM_ONLY; Password=SuperSecretPgPass123;";

        var redacted = SensitiveDataRedactor.Redact(raw);

        Assert.DoesNotContain("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("sk_test_FAKE_FOR_CLASSROOM_ONLY", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("SuperSecretPgPass123", redacted, StringComparison.Ordinal);
        Assert.Contains("Bearer [REDACTED_BEARER_TOKEN]", redacted, StringComparison.Ordinal);
        Assert.Contains("sk_test_[REDACTED_SECRET]", redacted, StringComparison.Ordinal);
        Assert.Contains("Password=[REDACTED]", redacted, StringComparison.Ordinal);
    }
}
