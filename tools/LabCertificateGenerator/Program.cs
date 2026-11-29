using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

if (args.Length != 2)
{
    Console.Error.WriteLine("Uso: LabCertificateGenerator <directorio-salida> <password-pfx>");
    return 2;
}

var outputDirectory = Path.GetFullPath(args[0]);
var pfxPassword = args[1];
Directory.CreateDirectory(outputDirectory);

using var caKey = RSA.Create(4096);
var caRequest = new CertificateRequest(
    "CN=Vigilantes del Despliegue Local Lab CA, O=UNITEC Grupo 3",
    caKey,
    HashAlgorithmName.SHA256,
    RSASignaturePadding.Pkcs1);
caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
caRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caRequest.PublicKey, false));
caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
    X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
    true));

using var ca = caRequest.CreateSelfSigned(
    DateTimeOffset.UtcNow.AddDays(-1),
    DateTimeOffset.UtcNow.AddYears(3));

using var serverKey = RSA.Create(3072);
var serverRequest = new CertificateRequest(
    "CN=localhost, O=UNITEC Grupo 3",
    serverKey,
    HashAlgorithmName.SHA256,
    RSASignaturePadding.Pkcs1);
serverRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
serverRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
    X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
    true));
serverRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
    new OidCollection { new("1.3.6.1.5.5.7.3.1") },
    true));
var san = new SubjectAlternativeNameBuilder();
san.AddDnsName("localhost");
san.AddIpAddress(IPAddress.Loopback);
serverRequest.CertificateExtensions.Add(san.Build());

var serial = RandomNumberGenerator.GetBytes(16);
using var publicServer = serverRequest.Create(
    ca,
    DateTimeOffset.UtcNow.AddDays(-1),
    DateTimeOffset.UtcNow.AddYears(1),
    serial);
using var server = publicServer.CopyWithPrivateKey(serverKey);

static string ToPem(string label, byte[] data) =>
    $"-----BEGIN {label}-----\n{Convert.ToBase64String(data, Base64FormattingOptions.InsertLineBreaks).Replace("\r\n", "\n", StringComparison.Ordinal)}\n-----END {label}-----\n";

await File.WriteAllTextAsync(Path.Combine(outputDirectory, "ca.crt"), ToPem("CERTIFICATE", ca.Export(X509ContentType.Cert)));
await File.WriteAllTextAsync(Path.Combine(outputDirectory, "server.crt"), ToPem("CERTIFICATE", server.Export(X509ContentType.Cert)));
await File.WriteAllTextAsync(Path.Combine(outputDirectory, "server.key"), ToPem("PRIVATE KEY", serverKey.ExportPkcs8PrivateKey()));
await File.WriteAllBytesAsync(Path.Combine(outputDirectory, "server.pfx"), server.Export(X509ContentType.Pfx, pfxPassword));

Console.WriteLine($"CA y certificado TLS local generados en: {outputDirectory}");
Console.WriteLine("SAN: localhost, 127.0.0.1");
return 0;
