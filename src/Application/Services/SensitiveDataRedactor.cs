using System.Text.RegularExpressions;

namespace Application.Services;

public static partial class SensitiveDataRedactor
{
    [GeneratedRegex(@"Bearer\s+[A-Za-z0-9\-_\.]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BearerTokenRegex();

    [GeneratedRegex(@"sk_test_[A-Za-z0-9_]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SyntheticStripeSecretRegex();

    [GeneratedRegex(@"(Password|Pwd|Secret|ApiKey)\s*=\s*[^;""'\s]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ConnectionSecretRegex();

    public static string Redact(string? input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        var sanitized = BearerTokenRegex().Replace(input, "Bearer [REDACTED_BEARER_TOKEN]");
        sanitized = SyntheticStripeSecretRegex().Replace(sanitized, "sk_test_[REDACTED_SECRET]");
        sanitized = ConnectionSecretRegex().Replace(sanitized, "$1=[REDACTED]");
        return sanitized;
    }
}
