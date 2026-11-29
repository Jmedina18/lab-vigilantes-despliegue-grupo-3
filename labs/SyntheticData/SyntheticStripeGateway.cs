namespace SyntheticData;

public static class SyntheticStripeGateway
{
    public static SyntheticGiftCardPurchase PurchaseGiftCard(
        decimal amount,
        string currency,
        string recipient)
    {
        if (amount is <= 0 or > 500)
        {
            throw new ArgumentOutOfRangeException(nameof(amount), "El monto sintético debe estar entre 0.01 y 500.");
        }

        return new SyntheticGiftCardPurchase(
            Status: "Gift card purchased",
            PaymentProvider: "StripeSandboxEmulator",
            PaymentIntentId: $"pi_demo_{Guid.NewGuid():N}",
            GiftCardReference: $"gc_demo_{Guid.NewGuid():N}",
            Amount: amount,
            Currency: currency.ToUpperInvariant(),
            Recipient: recipient);
    }
}

public sealed record SyntheticGiftCardPurchase(
    string Status,
    string PaymentProvider,
    string PaymentIntentId,
    string GiftCardReference,
    decimal Amount,
    string Currency,
    string Recipient);
