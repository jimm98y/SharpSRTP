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

#if NET8_0_OR_GREATER
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.Security.Cryptography;

namespace SharpSRTP.SRTP.Authentication
{
    /// <summary>
    /// HMAC-SHA1 of .NET's, of the operating system's (CNG, OpenSSL, CommonCrypto), as a MAC of BouncyCastle's: of the
    /// processor's SHA-1 instructions wherever it has them.
    /// </summary>
    /// <remarks>
    /// <para>
    /// BouncyCastle's <c>HMac(new Sha1Digest())</c> is of software on every processor; this is of twice its speed on
    /// ARM64. Of the key's pads kept from one packet to the next, not made again of each.
    /// </para>
    /// <para>
    /// Not thread safe, as BouncyCastle's MACs are not: of one thread at a time, as the context it is of.
    /// </para>
    /// </remarks>
    internal sealed class NetHmacSha1 : IMac, IDisposable
    {
        public const int MAC_SIZE = 20;

        private IncrementalHash _hmac;

        public string AlgorithmName => "HMAC/SHA-1";

        public int GetMacSize() => MAC_SIZE;

        public void Init(ICipherParameters parameters)
        {
            if (parameters is not KeyParameter key)
            {
                throw new ArgumentException($"Of a {nameof(KeyParameter)} alone, not of {parameters?.GetType().Name ?? "null"}.", nameof(parameters));
            }

            _hmac?.Dispose();
            _hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA1, key.GetKey());
        }

        public void Update(byte input)
        {
            ReadOnlySpan<byte> one = stackalloc byte[] { input };
            Keyed().AppendData(one);
        }

        public void BlockUpdate(byte[] input, int inOff, int inLen) => Keyed().AppendData(input, inOff, inLen);

        public void BlockUpdate(ReadOnlySpan<byte> input) => Keyed().AppendData(input);

        public int DoFinal(byte[] output, int outOff) => DoFinal(output.AsSpan(outOff, MAC_SIZE));

        public int DoFinal(Span<byte> output) => Keyed().GetHashAndReset(output);

        public void Reset()
        {
            // of no reset of its own: what has been added let go of, as of a tag taken
            Span<byte> discarded = stackalloc byte[MAC_SIZE];
            Keyed().GetHashAndReset(discarded);
        }

        private IncrementalHash Keyed() => _hmac ?? throw new InvalidOperationException("Not initialized: no key.");

        public void Dispose()
        {
            _hmac?.Dispose();
            _hmac = null;
        }
    }
}
#endif
