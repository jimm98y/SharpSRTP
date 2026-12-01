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
    /// Of every target. Of .NET Framework and .NET Standard, of <see cref="IncrementalHash"/>'s arrays, of no spans: a
    /// tag of 20 bytes allocated of each packet.
    /// </para>
    /// <para>
    /// Not thread safe, as BouncyCastle's MACs are not: of one thread at a time, as the context it is of.
    /// </para>
    /// </remarks>
    internal sealed class NetHmacSha1 : IMac, IDisposable
    {
        public const int MAC_SIZE = 20;

        private IncrementalHash _hmac;

        // of a byte added alone, and of a tag let go of a reset: of no allocation of each
        private readonly byte[] _one = new byte[1];
        private readonly byte[] _discarded = new byte[MAC_SIZE];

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
            _one[0] = input;
            Keyed().AppendData(_one, 0, 1);
        }

        public void BlockUpdate(byte[] input, int inOff, int inLen) => Keyed().AppendData(input, inOff, inLen);

        // of no reset of its own: what has been added let go of, as of a tag taken
        public void Reset() => DoFinal(_discarded, 0);

#if NET8_0_OR_GREATER
        public void BlockUpdate(ReadOnlySpan<byte> input) => Keyed().AppendData(input);

        public int DoFinal(byte[] output, int outOff) => DoFinal(output.AsSpan(outOff, MAC_SIZE));

        public int DoFinal(Span<byte> output) => Keyed().GetHashAndReset(output);
#else
        // of IncrementalHash of arrays alone
        public int DoFinal(byte[] output, int outOff)
        {
            Buffer.BlockCopy(Keyed().GetHashAndReset(), 0, output, outOff, MAC_SIZE);
            return MAC_SIZE;
        }
#endif

        private IncrementalHash Keyed() => _hmac ?? throw new InvalidOperationException("Not initialized: no key.");

        public void Dispose()
        {
            _hmac?.Dispose();
            _hmac = null;
        }
    }
}
