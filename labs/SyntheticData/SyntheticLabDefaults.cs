namespace SyntheticData;

public static class SyntheticLabDefaults
{
    public const string FakeStripeSecret = "sk_test_FAKE_FOR_CLASSROOM_ONLY";
    public const string SyntheticJwtIssuer = "https://demo.vigilantes.local";
    public const string SyntheticJwtValidAudience = "vigilantes-control-api";
    public const string SyntheticJwtInvalidAudience = "untrusted-external-client";
}
