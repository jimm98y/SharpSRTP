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

namespace SharpSRTP.SRTP.Encryption
{
    /// <summary>
    /// AES of .NET's, of the operating system's (CNG, OpenSSL, CommonCrypto), as a block cipher of BouncyCastle's: of
    /// the processor's AES instructions wherever it has them.
    /// </summary>
    /// <remarks>
    /// <para>
    /// BouncyCastle's <see cref="AesUtilities.CreateEngine"/> is of the processor's instructions only of x86 (AES-NI);
    /// elsewhere - ARM64 of all - it is of tables in software, of a tenth of the speed. This is in its place there.
    /// </para>
    /// <para>
    /// Of encryption alone, as SRTP's counter mode and its key derivation use the cipher forward only. Of many blocks
    /// at once <see cref="EncryptBlocks"/>, of one call: a call of each block pays the call each time, and is of no
    /// more than BouncyCastle's speed - so F8, of blocks each of the last, is left to BouncyCastle's.
    /// </para>
    /// <para>
    /// Of a transform kept of the key (<see cref="ICryptoTransform.TransformBlock"/>), not of
    /// <see cref="SymmetricAlgorithm.EncryptEcb(ReadOnlySpan{byte}, Span{byte}, PaddingMode)"/>: that one allocated of
    /// each call on .NET 10, 88 bytes, and of packets of a server that is the garbage of every packet. Of whole packets
    /// the transform is the faster of the two as well.
    /// </para>
    /// <para>
    /// Not thread safe, as BouncyCastle's engines are not: of one thread at a time, as the context it is of.
    /// </para>
    /// </remarks>
    internal sealed class NetAesEngine : IBlockCipher, IDisposable
    {
        public const int BLOCK_SIZE = 16;

        private Aes _aes;
        private ICryptoTransform _encryptor;

        // of a block of a span: the transform is of arrays, and its input and output are not to be the same
        private readonly byte[] _blockIn = new byte[BLOCK_SIZE];
        private readonly byte[] _blockOut = new byte[BLOCK_SIZE];

        /// <summary>
        /// Whether this is to be used of AES in place of BouncyCastle's: of a processor of no AES-NI, BouncyCastle's
        /// is of software - and of .NET Framework and .NET Standard always, as BouncyCastle's builds of them are of
        /// software on every processor.
        /// </summary>
#if NET8_0_OR_GREATER
        public static bool Preferred => !System.Runtime.Intrinsics.X86.Aes.IsSupported;
#else
        public static bool Preferred => true;
#endif

        public string AlgorithmName => "AES";

        public int GetBlockSize() => BLOCK_SIZE;

        public void Init(bool forEncryption, ICipherParameters parameters)
        {
            if (!forEncryption)
            {
                throw new NotSupportedException("Of encryption alone: SRTP uses AES forward only.");
            }

            if (parameters is not KeyParameter key)
            {
                throw new ArgumentException($"Of a {nameof(KeyParameter)} alone, not of {parameters?.GetType().Name ?? "null"}.", nameof(parameters));
            }

            if (_aes == null)
            {
                _aes = Aes.Create();
                _aes.Mode = CipherMode.ECB;
                _aes.Padding = PaddingMode.None;
            }

            _encryptor?.Dispose();
            _aes.Key = key.GetKey();
            _encryptor = _aes.CreateEncryptor();
        }

        public int ProcessBlock(byte[] inBuf, int inOff, byte[] outBuf, int outOff)
            => ProcessBlock(inBuf.AsSpan(inOff, BLOCK_SIZE), outBuf.AsSpan(outOff, BLOCK_SIZE));

        public int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            input.Slice(0, BLOCK_SIZE).CopyTo(_blockIn);
            Keyed().TransformBlock(_blockIn, 0, BLOCK_SIZE, _blockOut, 0);
            _blockOut.CopyTo(output);
            return BLOCK_SIZE;
        }

        // the counter blocks of a packet, and their keystream: of the engine's own, grown to the largest packet, as the
        // engine is of one thread at a time. Of two rented of each packet, the second missed the pool of the thread
        // now and then, and was a packet's allocation.
        private byte[] _counters = Array.Empty<byte>();
        private byte[] _keystream = Array.Empty<byte>();

        /// <summary>
        /// Of AES's counter mode (RFC 3711 4.1.1): <paramref name="input"/> of the keystream of the IV's first 14 bytes
        /// and the block's counter of each block, from 0, into <paramref name="output"/> - the two may be the same - of
        /// one call of the transform. The IV left of the last block's counter, as of a block at a time.
        /// </summary>
        public void EncryptCounterMode(ReadOnlySpan<byte> input, Span<byte> output, Span<byte> iv)
        {
            int payloadSize = input.Length;
            if (payloadSize == 0)
            {
                return;
            }

            int blocks = (payloadSize + BLOCK_SIZE - 1) / BLOCK_SIZE;
            int size = blocks * BLOCK_SIZE;
            if (_counters.Length < size)
            {
                _counters = new byte[Math.Max(size, 1504)];
                _keystream = new byte[_counters.Length];
            }

            for (int i = 0; i < blocks; i++)
            {
                Span<byte> block = _counters.AsSpan(i * BLOCK_SIZE, BLOCK_SIZE);
                iv.Slice(0, 14).CopyTo(block);
                System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(block.Slice(14, 2), (ushort)i);
            }

            System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(iv.Slice(14, 2), (ushort)(blocks - 1));

            Keyed().TransformBlock(_counters, 0, size, _keystream, 0);

            BinaryExtensions.Xor(input, _keystream.AsSpan(0, payloadSize), output);
        }

        private ICryptoTransform Keyed() => _encryptor ?? throw new InvalidOperationException("Not initialized: no key.");

        public void Dispose()
        {
            _encryptor?.Dispose();
            _encryptor = null;
            _aes?.Dispose();
            _aes = null;
        }
    }
}
