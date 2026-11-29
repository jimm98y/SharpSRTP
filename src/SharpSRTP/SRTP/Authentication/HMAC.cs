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

using Org.BouncyCastle.Crypto.Macs;
using System;
#if NET8_0_OR_GREATER
using ReadOnlyBytes = System.ReadOnlySpan<byte>;
#else
using ReadOnlyBytes = System.ArraySegment<byte>;
#endif

namespace SharpSRTP.SRTP.Authentication
{
    internal static class HMAC
    {
        [System.ThreadStatic]
        private static byte[] _tag;

#if NET8_0_OR_GREATER
        // What netstandard2.0 offers as well, so that a library built against it runs here too.
        public static byte[] GenerateAuthTag(HMac hmac, System.ArraySegment<byte> payload)
            => GenerateAuthTag(hmac, (ReadOnlyBytes)payload);

#endif
        /// <summary>The tag, of an array of its own.</summary>
        public static byte[] GenerateAuthTag(HMac hmac, ReadOnlyBytes payload)
            => (byte[])GenerateAuthTagOfThread(hmac, payload).Clone();

        // the tag of a buffer of the thread's own: to be used before the next call of the thread, not kept
        internal static byte[] GenerateAuthTagOfThread(HMac hmac, ReadOnlyBytes payload)
        {
#if NET8_0_OR_GREATER
            hmac.BlockUpdate(payload);
#else
            hmac.BlockUpdate(payload.Array, payload.Offset, payload.Count);
#endif

            byte[] output = _tag != null && _tag.Length == hmac.GetMacSize() ? _tag : (_tag = new byte[hmac.GetMacSize()]);
            hmac.DoFinal(output, 0);

            return output;
        }

#if NET8_0_OR_GREATER
        /// <summary>The tag, of an array of its own: of .NET's HMAC, as <see cref="GenerateAuthTagOfThread(System.Security.Cryptography.IncrementalHash, ReadOnlyBytes)"/>.</summary>
        public static byte[] GenerateAuthTag(System.Security.Cryptography.IncrementalHash hmac, ReadOnlyBytes payload)
            => (byte[])GenerateAuthTagOfThread(hmac, payload).Clone();

        // Of .NET's HMAC, of the operating system's: of the processor's SHA-1 instructions where it has them, of twice
        // the speed of BouncyCastle's of ARM64. Of the key's pads kept from one packet to the next, not of each.
        internal static byte[] GenerateAuthTagOfThread(System.Security.Cryptography.IncrementalHash hmac, ReadOnlyBytes payload)
        {
            hmac.AppendData(payload);

            byte[] output = _tag != null && _tag.Length == hmac.HashLengthInBytes ? _tag : (_tag = new byte[hmac.HashLengthInBytes]);
            hmac.GetHashAndReset(output);

            return output;
        }
#endif
    }
}
