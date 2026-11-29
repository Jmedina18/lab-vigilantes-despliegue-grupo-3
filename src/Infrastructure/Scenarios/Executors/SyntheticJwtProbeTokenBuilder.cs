using System.Security.Cryptography;
using System.Text;

namespace Infrastructure.Scenarios.Executors;

public static class SyntheticJwtProbeTokenBuilder
{
    public const string Issuer = "https://demo.vigilantes.local";
    public const string ValidAudience = "vigilantes-control-api";
    public const string UntrustedAudience = "untrusted-external-client";
    public const string GiftCardSubject = "demo-customer-1042";
    public const string GiftCardRole = "Customer";
    public const string GiftCardScope = "catalog.read";
    public const string RequiredGiftCardScope = "giftcards.purchase";
    private const string SigningSecret = "SYNTHETIC_JWT_SIGNING_KEY_32_CHARS_MIN_FOR_LAB_ONLY";

    public static string CreateUntrustedAudienceJwt()
    {
        const string headerJson = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
        var exp = DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds();
        var payloadJson = $"{{\"sub\":\"demo-presenter\",\"iss\":\"{Issuer}\",\"aud\":\"{UntrustedAudience}\",\"exp\":{exp},\"role\":\"Presenter\"}}";

        var headerB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson));
        var payloadB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));
        var signingInput = $"{headerB64}.{payloadB64}";
        var sigBytes = HMACSHA256.HashData(Encoding.UTF8.GetBytes(SigningSecret), Encoding.UTF8.GetBytes(signingInput));
        return $"{signingInput}.{Base64UrlEncode(sigBytes)}";
    }

    public static string CreateLowPrivilegeGiftCardJwt() =>
        CreateGiftCardJwt(GiftCardScope);

    public static string CreateAuthorizedGiftCardJwt() =>
        CreateGiftCardJwt(RequiredGiftCardScope);

    private static string CreateGiftCardJwt(string scope)
    {
        const string headerJson = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
        var exp = DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds();
        var payloadJson = $"{{\"sub\":\"{GiftCardSubject}\",\"iss\":\"{Issuer}\",\"aud\":\"{ValidAudience}\",\"exp\":{exp},\"role\":\"{GiftCardRole}\",\"scope\":\"{scope}\"}}";

        var headerB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson));
        var payloadB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));
        var signingInput = $"{headerB64}.{payloadB64}";
        var sigBytes = HMACSHA256.HashData(Encoding.UTF8.GetBytes(SigningSecret), Encoding.UTF8.GetBytes(signingInput));
        return $"{signingInput}.{Base64UrlEncode(sigBytes)}";
    }

    private static string Base64UrlEncode(byte[] input) =>
        Convert.ToBase64String(input).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
