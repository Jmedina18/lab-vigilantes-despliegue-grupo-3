using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SyntheticData;

public static class SyntheticLabDefaults
{
    public const string FakeStripeSecret = "sk_test_FAKE_FOR_CLASSROOM_ONLY";
    public const string SyntheticJwtIssuer = "https://demo.vigilantes.local";
    public const string SyntheticJwtValidAudience = "vigilantes-control-api";
    public const string SyntheticJwtInvalidAudience = "untrusted-external-client";
    public const string SyntheticSigningSecret = "SYNTHETIC_JWT_SIGNING_KEY_32_CHARS_MIN_FOR_LAB_ONLY";
    public const string GiftCardPurchaseScope = "giftcards.purchase";

    public static string CreateSyntheticJwt(string issuer, string audience, bool expired = false, bool invalidSignature = false)
    {
        var headerJson = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
        var exp = expired
            ? DateTimeOffset.UtcNow.AddHours(-2).ToUnixTimeSeconds()
            : DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds();
        var payloadJson = $"{{\"sub\":\"demo-presenter\",\"iss\":\"{issuer}\",\"aud\":\"{audience}\",\"exp\":{exp},\"role\":\"Presenter\"}}";

        var headerB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson));
        var payloadB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));
        var signingInput = $"{headerB64}.{payloadB64}";

        var keyBytes = Encoding.UTF8.GetBytes(invalidSignature ? "WRONG_SIGNING_KEY_FOR_NEGATIVE_TEST" : SyntheticSigningSecret);
        var signatureBytes = HMACSHA256.HashData(keyBytes, Encoding.UTF8.GetBytes(signingInput));
        var sigB64 = Base64UrlEncode(signatureBytes);

        return $"{signingInput}.{sigB64}";
    }

    public static (bool IsValid, string FailureReason) ValidateSyntheticJwt(
        string token,
        bool validateIssuer,
        bool validateAudience,
        bool validateLifetime)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            return (false, "MissingToken");
        }

        var parts = token.Split('.');
        if (parts.Length != 3)
        {
            return (false, "MalformedJwt");
        }

        var signingInput = $"{parts[0]}.{parts[1]}";
        var expectedSig = Base64UrlEncode(
            HMACSHA256.HashData(Encoding.UTF8.GetBytes(SyntheticSigningSecret), Encoding.UTF8.GetBytes(signingInput)));

        if (!string.Equals(parts[2], expectedSig, StringComparison.Ordinal))
        {
            return (false, "InvalidSignature");
        }

        var payloadJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[1]));

        if (validateIssuer && !payloadJson.Contains($"\"iss\":\"{SyntheticJwtIssuer}\"", StringComparison.Ordinal))
        {
            return (false, "InvalidIssuer");
        }

        if (validateAudience && !payloadJson.Contains($"\"aud\":\"{SyntheticJwtValidAudience}\"", StringComparison.Ordinal))
        {
            return (false, "InvalidAudience");
        }

        if (validateLifetime && payloadJson.Contains("\"exp\":", StringComparison.Ordinal))
        {
            var expIndex = payloadJson.IndexOf("\"exp\":", StringComparison.Ordinal) + 6;
            var endIdx = payloadJson.IndexOfAny([',', '}'], expIndex);
            if (endIdx > expIndex &&
                long.TryParse(payloadJson[expIndex..endIdx], out var expUnix) &&
                expUnix < DateTimeOffset.UtcNow.ToUnixTimeSeconds())
            {
                return (false, "TokenExpired");
            }
        }

        return (true, "Valid");
    }

    public static bool HasSyntheticClaim(string token, string claimName, string expectedValue)
    {
        var parts = token.Split('.');
        if (parts.Length != 3)
        {
            return false;
        }

        try
        {
            using var payload = JsonDocument.Parse(Base64UrlDecode(parts[1]));
            if (!payload.RootElement.TryGetProperty(claimName, out var claim) || claim.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            return claim.GetString()?
                .Split(' ', StringSplitOptions.RemoveEmptyEntries)
                .Contains(expectedValue, StringComparer.Ordinal) == true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static string Base64UrlEncode(byte[] input) =>
        Convert.ToBase64String(input).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string input)
    {
        var padded = input.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }

        return Convert.FromBase64String(padded);
    }
}
