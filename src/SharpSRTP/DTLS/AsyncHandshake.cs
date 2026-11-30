// SharpSRTP
// Copyright (C) 2026 Lukas Volf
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

using System;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;

namespace SharpSRTP.DTLS
{
    /// <summary>
    /// A <see cref="Org.BouncyCastle.Tls.DatagramTransport"/> that tells when a datagram has come, so a handshake of
    /// <see cref="DtlsClient.DoHandshakeAsync"/> or <see cref="DtlsServer.DoHandshakeAsync"/> waits for one of no thread:
    /// what has come is read of its Receive of a wait of 0, which is to return at once of nothing come.
    /// </summary>
    public interface IDatagramArrival
    {
        /// <summary>
        /// Completes once a datagram is queued to be received, at once of one queued already, or after
        /// <paramref name="waitMillis"/>: true of one queued.
        /// </summary>
        Task<bool> WaitForDatagramAsync(int waitMillis);
    }

    /// <summary>The handshake's loop of <see cref="IDatagramArrival"/>: of what has come read, and of none, awaited.</summary>
    internal static class AsyncHandshake
    {
        // How long one wait lasts, so timeouts and cancellation are noticed promptly: as the pump of DoHandshake.
        private const int WaitIntervalMilliseconds = 100;

        /// <param name="pump">One datagram read and handed to SharpDTLS, of no wait of 0: false of none.</param>
        /// <param name="done">Whether the handshake is over, finished or failed.</param>
        public static async Task RunAsync(Func<int, bool> pump, IDatagramArrival arrival, Func<bool> done, int timeoutMilliseconds, CancellationToken cancellationToken)
        {
            var stopwatch = Stopwatch.StartNew();
            while (true)
            {
                // what has come, of no wait: SharpDTLS retransmits of its own timer, of no read
                while (!done() && pump(0))
                {
                }

                if (done())
                {
                    return;
                }

                int remaining = timeoutMilliseconds - (int)stopwatch.ElapsedMilliseconds;
                if (remaining <= 0)
                {
                    throw new TimeoutException("DTLS handshake timed out.");
                }

                cancellationToken.ThrowIfCancellationRequested();
                await arrival.WaitForDatagramAsync(Math.Min(remaining, WaitIntervalMilliseconds)).ConfigureAwait(false);
            }
        }
    }
}
