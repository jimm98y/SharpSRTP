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

using SharpSRTP.DTLSSRTP;
using SharpSRTP.SRTP;
using System;
using System.Linq;

namespace SharpSRTP.Tests
{
    /// <summary>
    /// AES-CM and HMAC-SHA1 of .NET's on .NET (of the processor's instructions), BouncyCastle's on .NET Framework: the
    /// same packets on the wire either way.
    /// </summary>
    [TestClass]
    public sealed class TestHardwareAesCm
    {
        /// <summary>
        /// RFC 3711's packets protected of the context itself, not of the test's own engine and HMAC: of whatever the
        /// context chose of each, the bytes the RFC's vectors give.
        /// </summary>
        [DataRow("8061eb7f8b1f6f186dc9803d67640028acb402802dc8", "8061eb7f8b1f6f186dc9803df7be778106050cb06813102c2ff82d9f51f2c52c")]
        [DataRow("8061eb808b1f6f186dc9803d68ee019e2c00", "8061eb808b1f6f186dc9803dbdf1992f8e54519542e68c831e6b8649")]
        [DataRow("8061eb818b1f6f186dc9803d67640028acb402802dc8", "8061eb818b1f6f186dc9803dcf37424ff6966861a616f9fe3bea89d3c51bc1f6")]
        [DataRow("8061eb828b1f6f186dc9803d68ee019e2c00", "8061eb828b1f6f186dc9803daa953548e0aa7f28a722ea4591f8fdf4")]
        [TestMethod]
        public void TheContextProtectsAsTheVectorsSay(string rtp, string expectedSrtp)
        {
            var protectionProfile = DtlsSrtpProtocol.DtlsProtectionProfiles[ExtendedSrtpProtectionProfile.SRTP_AES128_CM_HMAC_SHA1_80];
            var context = new SrtpContext(SrtpContextType.RTP, protectionProfile,
                Convert.FromHexString("503073e919570c4be07872a22f6f682e").AsArraySegment(),
                Convert.FromHexString("f635137879c3dbf0d3b422aee13b").AsArraySegment(), default);

            byte[] rtpBytes = Convert.FromHexString(rtp);
            byte[] buffer = new byte[context.CalculateRequiredSrtpPayloadLength(rtpBytes.Length)];
            Buffer.BlockCopy(rtpBytes, 0, buffer, 0, rtpBytes.Length);

            Assert.AreEqual(0, context.ProtectRtp(buffer, rtpBytes.Length, out int length));
            CollectionAssert.AreEqual(Convert.FromHexString(expectedSrtp), buffer.Take(length).ToArray());
        }

        /// <summary>
        /// Every AES-CM profile, of packets of every length about a block's, round the trip: protected and unprotected
        /// again of the other side's context, of the payload back as it was.
        /// </summary>
        [DataRow(SrtpCryptoSuites.AES_CM_128_HMAC_SHA1_80)]
        [DataRow(SrtpCryptoSuites.AES_CM_128_HMAC_SHA1_32)]
        [DataRow(SrtpCryptoSuites.AES_192_CM_HMAC_SHA1_80)]
        [DataRow(SrtpCryptoSuites.AES_256_CM_HMAC_SHA1_80)]
        [TestMethod]
        public void EachProfileRoundTripsPacketsOfEveryLength(string suite)
        {
            var keys = SrtpProtocol.CreateMasterKeys(suite);
            var sender = SrtpProtocol.CreateSrtpSessionContext(keys);
            var receiver = SrtpProtocol.CreateSrtpSessionContext(keys);
            var random = new Random(1);
            ushort sequence = 1;

            foreach (int payload in new[] { 0, 1, 15, 16, 17, 31, 32, 33, 1188, 1400 })
            {
                byte[] rtp = new byte[12 + payload];
                random.NextBytes(rtp);
                rtp[0] = 0x80;
                rtp[1] = 96;
                rtp[2] = (byte)(sequence >> 8);
                rtp[3] = (byte)sequence++;

                byte[] buffer = new byte[sender.EncodeRtpContext.CalculateRequiredSrtpPayloadLength(rtp.Length)];
                Buffer.BlockCopy(rtp, 0, buffer, 0, rtp.Length);
                Assert.AreEqual(0, sender.ProtectRtp(buffer, rtp.Length, out int protectedLength), $"protect, {payload} bytes");

                // of a block or more: of the keys random, a payload of a byte is as it was one time in 256
                if (payload >= 16)
                {
                    CollectionAssert.AreNotEqual(rtp.Skip(12).ToArray(), buffer.Skip(12).Take(payload).ToArray(), $"encrypted, {payload} bytes");
                }

                Assert.AreEqual(0, receiver.UnprotectRtp(buffer, protectedLength, out int length), $"unprotect, {payload} bytes");
                CollectionAssert.AreEqual(rtp, buffer.Take(length).ToArray(), $"the packet back, {payload} bytes");
            }
        }

        [TestMethod]
        public void APacketChangedOnTheWayIsRefused()
        {
            var keys = SrtpProtocol.CreateMasterKeys(SrtpCryptoSuites.AES_CM_128_HMAC_SHA1_80);
            var sender = SrtpProtocol.CreateSrtpSessionContext(keys);
            var receiver = SrtpProtocol.CreateSrtpSessionContext(keys);

            byte[] rtp = new byte[12 + 100];
            rtp[0] = 0x80;
            rtp[3] = 1;
            byte[] buffer = new byte[sender.EncodeRtpContext.CalculateRequiredSrtpPayloadLength(rtp.Length)];
            Buffer.BlockCopy(rtp, 0, buffer, 0, rtp.Length);
            Assert.AreEqual(0, sender.ProtectRtp(buffer, rtp.Length, out int protectedLength));

            buffer[50] ^= 1;

            Assert.AreNotEqual(0, receiver.UnprotectRtp(buffer, protectedLength, out _), "a tampered packet should fail authentication");
        }

        // of every target: .NET's AES and HMAC-SHA1 are SRTP's of .NET Framework and .NET Standard too
        [DataRow(16)]
        [DataRow(24)]
        [DataRow(32)]
        [TestMethod]
        public void TheEngineEncryptsAsBouncyCastlesDoes(int keyLength)
        {
            var random = new Random(keyLength);
            byte[] key = new byte[keyLength];
            random.NextBytes(key);

            var reference = new Org.BouncyCastle.Crypto.Engines.AesEngine();
            reference.Init(true, new Org.BouncyCastle.Crypto.Parameters.KeyParameter(key));
            using var engine = new SharpSRTP.SRTP.Encryption.NetAesEngine();
            engine.Init(true, new Org.BouncyCastle.Crypto.Parameters.KeyParameter(key));

            for (int i = 0; i < 20; i++)
            {
                byte[] block = new byte[16];
                random.NextBytes(block);

                byte[] expected = new byte[16];
                reference.ProcessBlock(block, 0, expected, 0);

                byte[] actual = new byte[16];
                engine.ProcessBlock(block, 0, actual, 0);
                CollectionAssert.AreEqual(expected, actual);

                // in place, as F8 and the IV of F8 use it
                engine.ProcessBlock(block, 0, block, 0);
                CollectionAssert.AreEqual(expected, block);
            }
        }

        [TestMethod]
        public void TheCounterModeOfOneCallIsTheCounterModeOfABlockAtATime()
        {
            var random = new Random(7);
            byte[] key = new byte[16];
            random.NextBytes(key);

            var reference = new Org.BouncyCastle.Crypto.Engines.AesEngine();
            reference.Init(true, new Org.BouncyCastle.Crypto.Parameters.KeyParameter(key));
            using var engine = new SharpSRTP.SRTP.Encryption.NetAesEngine();
            engine.Init(true, new Org.BouncyCastle.Crypto.Parameters.KeyParameter(key));

            foreach (int size in new[] { 0, 1, 15, 16, 17, 100, 1188, 1400, 4096 })
            {
                byte[] input = new byte[size];
                random.NextBytes(input);
                byte[] iv = new byte[16];
                random.NextBytes(iv);
                iv[14] = iv[15] = 0;

                byte[] expected = new byte[size];
                byte[] ivExpected = (byte[])iv.Clone();
                SharpSRTP.SRTP.Encryption.CTR.Encrypt(reference, input, expected, ivExpected);

                byte[] actual = new byte[size];
                byte[] ivActual = (byte[])iv.Clone();
                SharpSRTP.SRTP.Encryption.CTR.Encrypt(engine, input, actual, ivActual);

                CollectionAssert.AreEqual(expected, actual, $"{size} bytes");
                CollectionAssert.AreEqual(ivExpected, ivActual, $"the IV as it is left, {size} bytes");

                // in place, as the session keys are derived
                byte[] inPlace = (byte[])input.Clone();
                SharpSRTP.SRTP.Encryption.CTR.Encrypt(engine, inPlace, inPlace, (byte[])iv.Clone());
                CollectionAssert.AreEqual(expected, inPlace, $"in place, {size} bytes");
            }
        }

        [TestMethod]
        public void TheHmacIsBouncyCastlesHmac()
        {
            var random = new Random(3);
            byte[] key = new byte[20];
            random.NextBytes(key);

            var reference = new Org.BouncyCastle.Crypto.Macs.HMac(new Org.BouncyCastle.Crypto.Digests.Sha1Digest());
            reference.Init(new Org.BouncyCastle.Crypto.Parameters.KeyParameter(key));
            using var hmac = new SharpSRTP.SRTP.Authentication.NetHmacSha1();
            hmac.Init(new Org.BouncyCastle.Crypto.Parameters.KeyParameter(key));

            // one after another of the same, as the context uses it: of each tag reset for the next
            foreach (int size in new[] { 0, 1, 63, 64, 65, 1204, 1404 })
            {
                byte[] payload = new byte[size];
                random.NextBytes(payload);

                byte[] expected = new byte[20];
                reference.BlockUpdate(payload, 0, size);
                reference.DoFinal(expected, 0);
                byte[] actual = new byte[20];
                hmac.BlockUpdate(payload, 0, size);
                hmac.DoFinal(actual, 0);
                CollectionAssert.AreEqual(expected, actual, $"{size} bytes");
            }

            // a reset lets go of what was added
            hmac.BlockUpdate(new byte[] { 1, 2, 3 }, 0, 3);
            hmac.Reset();
            byte[] empty = new byte[20], emptyExpected = new byte[20];
            hmac.DoFinal(empty, 0);
            reference.DoFinal(emptyExpected, 0);
            CollectionAssert.AreEqual(emptyExpected, empty, "after a reset");
        }
    }
}
