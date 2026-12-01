// SharpSRTP
// Copyright (C) 2025 Lukas Volf
// 
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
// 
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
// 
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE 
// SOFTWARE.

using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.X509;
using SharpDTLS;
using System.Collections.Generic;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System;

namespace SharpSRTP.DTLS
{
    /// <summary>
    /// Self-signed certificates for DTLS(-SRTP), whose peers check them by fingerprint: credentials of a server and of a
    /// client, the key held as PKCS#8.
    /// </summary>
    public class DtlsCertificateUtils
    {
        public static TransportCertificate GenerateCertificate(
            string name,
            DateTime notBefore,
            DateTime notAfter,
            bool useRSA)
        {
            if (useRSA)
            {
                return GenerateRSACertificate(name, notBefore, notAfter);
            }
            else
            {
                return GenerateECDSACertificate(name, notBefore, notAfter);
            }
        }

        public static TransportCertificate GenerateRSACertificate(
            string name,
            DateTime notBefore,
            DateTime notAfter,
            int keyStrength = 2048,
            string signatureAlgorithm = "SHA256WITHRSA",
            int serialNumberLength = 20)
        {
            var randomGenerator = new CryptoApiRandomGenerator();
            var random = new SecureRandom(randomGenerator);

            var keyGenerationParameters = new KeyGenerationParameters(random, keyStrength);
            var keyPairGenerator = new RsaKeyPairGenerator();
            keyPairGenerator.Init(keyGenerationParameters);

            AsymmetricCipherKeyPair subjectKeyPair = keyPairGenerator.GenerateKeyPair();
            AsymmetricCipherKeyPair issuerKeyPair = subjectKeyPair;
            ISignatureFactory signatureFactory = new Asn1SignatureFactory(signatureAlgorithm, issuerKeyPair.Private, random);

            var certificateGenerator = new X509V3CertificateGenerator();
            certificateGenerator.SetNotBefore(notBefore);
            certificateGenerator.SetNotAfter(notAfter);

            var nameOids = new List<DerObjectIdentifier>
            {
                X509Name.CN
            };

            var nameValues = new Dictionary<DerObjectIdentifier, string>()
            {
                { X509Name.CN, name }
            };

            var subjectDN = new X509Name(nameOids, nameValues);
            var issuerDN = subjectDN;

            certificateGenerator.SetIssuerDN(issuerDN);
            certificateGenerator.SetSubjectDN(subjectDN);
            certificateGenerator.SetPublicKey(issuerKeyPair.Public);

            byte[] serial = new byte[serialNumberLength];
            random.NextBytes(serial);
            serial[0] = 1;
            certificateGenerator.SetSerialNumber(new Org.BouncyCastle.Math.BigInteger(serial));

            var x509Certificate = certificateGenerator.Generate(signatureFactory);
            return Conversions.ToCredentials(x509Certificate.GetEncoded(), issuerKeyPair.Private);
        }

        public static TransportCertificate GenerateECDSACertificate(
            string name,
            DateTime notBefore,
            DateTime notAfter,
            string curve = "secp256r1",
            string signatureAlgorithm = "SHA256WITHECDSA",
            int serialNumberLength = 20)
        {
#if !NETSTANDARD2_0
            // (of .NET Standard 2.0, no CertificateRequest)
            // Of .NET's ECDSA, of the platform's: the key made and the certificate signed of it, and the key given with the
            // certificate as it is, which NetTlsCrypto signs each handshake with - of BouncyCastle's, all of software, a
            // fifth of the CPU of a WebRTC connection set up was of its certificate, a tenth of its signature. Of no
            // CopyWithPrivateKey, which of Windows exports the key and imports it again, more than the rest together. Of a
            // curve or a signature .NET has no name for, BouncyCastle's below.
            var netCurve = curve switch
            {
                "secp256r1" or "prime256v1" or "P-256" => System.Security.Cryptography.ECCurve.NamedCurves.nistP256,
                "secp384r1" or "P-384" => System.Security.Cryptography.ECCurve.NamedCurves.nistP384,
                "secp521r1" or "P-521" => System.Security.Cryptography.ECCurve.NamedCurves.nistP521,
                _ => default(System.Security.Cryptography.ECCurve?),
            };
            var netHash = signatureAlgorithm.ToUpperInvariant() switch
            {
                "SHA256WITHECDSA" => System.Security.Cryptography.HashAlgorithmName.SHA256,
                "SHA384WITHECDSA" => System.Security.Cryptography.HashAlgorithmName.SHA384,
                "SHA512WITHECDSA" => System.Security.Cryptography.HashAlgorithmName.SHA512,
                _ => default(System.Security.Cryptography.HashAlgorithmName?),
            };
            if (netCurve != null && netHash != null)
            {
                // the certificate's for as long as it is: not disposed here
                var key = System.Security.Cryptography.ECDsa.Create(netCurve.Value);
                var request = new CertificateRequest(new X500DistinguishedName("CN=" + name), key, netHash.Value);
                byte[] serialNumber = new byte[serialNumberLength];
                using (var rng = System.Security.Cryptography.RandomNumberGenerator.Create())
                    rng.GetBytes(serialNumber);
                // positive, and of no leading zero byte taken off: of the length asked
                serialNumber[0] = 1;
                var certificate = request.Create(request.SubjectName, X509SignatureGenerator.CreateForECDsa(key),
                    new DateTimeOffset(DateTime.SpecifyKind(notBefore, DateTimeKind.Utc)), new DateTimeOffset(DateTime.SpecifyKind(notAfter, DateTimeKind.Utc)), serialNumber);
                return new TransportCertificate(certificate, key);
            }
#endif
            var randomGenerator = new CryptoApiRandomGenerator();
            var random = new SecureRandom(randomGenerator);

            // the curve's own arithmetic, where BouncyCastle has it: of BigInteger otherwise, of each signature of the key too
            var spec = Org.BouncyCastle.Crypto.EC.CustomNamedCurves.GetByName(curve) ?? ECNamedCurveTable.GetByName(curve);
            var curveOid = ECNamedCurveTable.GetOid(curve);
            var domainParams = new ECNamedDomainParameters(curveOid, spec.Curve, spec.G, spec.N, spec.H, spec.GetSeed());

            var keyPairGenerator = new ECKeyPairGenerator("EC");
            ECKeyGenerationParameters keyGenerationParameters = new ECKeyGenerationParameters(domainParams, random);
            keyPairGenerator.Init(keyGenerationParameters);

            AsymmetricCipherKeyPair subjectKeyPair = keyPairGenerator.GenerateKeyPair();
            AsymmetricCipherKeyPair issuerKeyPair = subjectKeyPair;
            ISignatureFactory signatureFactory = new Asn1SignatureFactory(signatureAlgorithm, issuerKeyPair.Private, random);

            var certificateGenerator = new X509V3CertificateGenerator();
            certificateGenerator.SetNotBefore(notBefore);
            certificateGenerator.SetNotAfter(notAfter);

            var nameOids = new List<DerObjectIdentifier>
            {
                X509Name.CN
            };

            var nameValues = new Dictionary<DerObjectIdentifier, string>()
            {
                { X509Name.CN, name }
            };

            var subjectDN = new X509Name(nameOids, nameValues);
            var issuerDN = subjectDN;

            certificateGenerator.SetIssuerDN(issuerDN);
            certificateGenerator.SetSubjectDN(subjectDN);
            certificateGenerator.SetPublicKey(issuerKeyPair.Public);

            byte[] serial = new byte[serialNumberLength];
            random.NextBytes(serial);
            serial[0] = 1;
            certificateGenerator.SetSerialNumber(new Org.BouncyCastle.Math.BigInteger(serial));

            var x509Certificate = certificateGenerator.Generate(signatureFactory);
            return Conversions.ToCredentials(x509Certificate.GetEncoded(), issuerKeyPair.Private);
        }

        /// <summary>The fingerprint of <paramref name="certificate"/> as SDP's a=fingerprint has it: hex pairs and colons.</summary>
        public static string Fingerprint(X509Certificate2 certificate, string algorithm = "SHA256")
            => Fingerprint((certificate ?? throw new ArgumentNullException(nameof(certificate))).RawData, algorithm);

        internal static string Fingerprint(byte[] der, string algorithm = "SHA256")
        {
            byte[] hash = DigestUtilities.CalculateDigest(algorithm, der);
            byte[] hexBytes = Hex.Encode(hash);
            string hex = Encoding.ASCII.GetString(hexBytes).ToUpperInvariant();

            StringBuilder fp = new StringBuilder();
            int i = 0;
            fp.Append(hex.Substring(i, 2));
            while ((i += 2) < hex.Length)
            {
                fp.Append(':');
                fp.Append(hex.Substring(i, 2));
            }
            return fp.ToString();
        }

        public static bool IsHashSupported(string algStr)
        {
            if (string.IsNullOrEmpty(algStr))
            {
                throw new ArgumentNullException(nameof(algStr));
            }

            IDigest digest = null;

            try
            {
                // It looks like currently there is no better way to check if a digest is supported by BouncyCastle.
                // This method has an unfortunate consequence of actually creating the digest, so the call is expensive.
                digest = DigestUtilities.GetDigest(algStr.ToUpperInvariant());
            }
            catch (Exception)
            {
                return false;
            }

            return digest != null;
        }
    }
}
