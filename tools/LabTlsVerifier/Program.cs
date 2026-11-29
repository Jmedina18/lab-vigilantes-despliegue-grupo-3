using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

if (args.Length != 2 || !Uri.TryCreate(args[0], UriKind.Absolute, out var target))
{
    Console.Error.WriteLine("Uso: LabTlsVerifier <https-url> <ca.crt>");
    return 2;
}

var caPath = Path.GetFullPath(args[1]);
if (!File.Exists(caPath))
{
    Console.Error.WriteLine($"CA no encontrada: {caPath}");
    return 2;
}

using var ca = X509CertificateLoader.LoadCertificateFromFile(caPath);
var certificateValidated = false;
string? validationError = null;

using var handler = new HttpClientHandler
{
    ServerCertificateCustomValidationCallback = (_, certificate, _, sslErrors) =>
    {
        if (certificate is null)
        {
            validationError = "El servidor no entregó un certificado.";
            return false;
        }

        if ((sslErrors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
        {
            validationError = $"El certificado no es válido para {target.Host}.";
            return false;
        }

        using var leaf = certificate as X509Certificate2 ?? new X509Certificate2(certificate);
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(ca);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;

        certificateValidated = chain.Build(leaf);
        if (!certificateValidated)
        {
            validationError = string.Join(
                "; ",
                chain.ChainStatus.Select(status => status.StatusInformation.Trim()));
        }

        return certificateValidated;
    }
};

using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
try
{
    using var response = await client.GetAsync(target);
    if (!certificateValidated || !response.IsSuccessStatusCode)
    {
        Console.Error.WriteLine(
            $"TLS FAIL: certificado={certificateValidated}, HTTP={(int)response.StatusCode}, detalle={validationError}");
        return 1;
    }

    Console.WriteLine($"TLS PASS: {target} -> HTTP {(int)response.StatusCode}; cadena firmada por '{ca.Subject}'.");
    return 0;
}
catch (Exception ex)
{
    Console.Error.WriteLine($"TLS FAIL: {validationError ?? ex.Message}");
    return 1;
}
