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

using Org.BouncyCastle.Tls;
using System;
using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics;
using TlsConnectionBase = SharpDTLS.TlsConnectionBase;

namespace SharpSRTP.DTLS
{
    /// <summary>
    /// <see cref="IDtlsTransport"/> over a SharpDTLS connection. Like BouncyCastle's DtlsTransport it is pull-based:
    /// datagrams are only read from the underlying <see cref="DatagramTransport"/> inside <see cref="Receive"/>.
    /// </summary>
    internal sealed class SharpDtlsTransport : IDtlsTransport
    {
        // Worst-case record expansion: DTLS 1.2 header (13) + CBC IV (16) + HMAC-SHA384 (48) + padding (16).
        private const int MaxRecordOverhead = 93;

        private readonly TlsConnectionBase _connection;
        private readonly DatagramTransport _transport;
        private readonly Func<int, bool> _pump;
        private readonly ReceivedRecords _received;

        public SharpDtlsTransport(TlsConnectionBase connection, DatagramTransport transport, Func<int, bool> pump, ReceivedRecords received)
        {
            _connection = connection ?? throw new ArgumentNullException(nameof(connection));
            _transport = transport ?? throw new ArgumentNullException(nameof(transport));
            _pump = pump ?? throw new ArgumentNullException(nameof(pump));
            _received = received ?? throw new ArgumentNullException(nameof(received));
        }

        public int GetReceiveLimit() => _transport.GetReceiveLimit();

        public int GetSendLimit() => Math.Min(_connection.MaxApplicationDataSize, _transport.GetSendLimit() - MaxRecordOverhead);

        /// <remarks>
        /// Of a <paramref name="waitMillis"/> of 0 or less, no wait: of the datagrams the transport has already, as many read
        /// as it takes for a record, and -1 of none - for a caller that reads as datagrams come, on the thread they come of,
        /// not of a thread waiting on each connection. The transport's Receive is then called of a wait of 0, and is to
        /// return at once of nothing come.
        /// </remarks>
        public int Receive(byte[] buf, int off, int len, int waitMillis)
        {
            if (waitMillis <= 0)
            {
                while (true)
                {
                    if (_received.TryTake(buf, off, len, out int taken))
                    {
                        return taken;
                    }

                    if (_connection.IsClosed || !_pump(0))
                    {
                        return -1;
                    }
                }
            }

            var elapsed = Stopwatch.StartNew();
            while (true)
            {
                if (_received.TryTake(buf, off, len, out int length))
                {
                    return length;
                }

                int remaining = waitMillis - (int)elapsed.ElapsedMilliseconds;
                if (_connection.IsClosed || remaining <= 0)
                {
                    return -1;
                }

                _pump(remaining);
            }
        }

        public void Send(byte[] buf, int off, int len)
        {
            // SharpDTLS builds the record right away and keeps no reference: of the caller's bytes where they are, of no
            // copy of a part of an array, as of one of each packet of a data channel's
            _connection.SendApplicationData(new ReadOnlySpan<byte>(buf, off, len));
        }

        public void Close()
        {
            _connection.Close();
            _transport.Close();
        }
    }

    /// <summary>
    /// The application data a connection has received and <see cref="SharpDtlsTransport.Receive"/> has yet to hand over: each
    /// record of a buffer of <see cref="ArrayPool{T}.Shared"/>, not of an array of its own.
    /// </summary>
    /// <remarks>
    /// An array of each record was of every packet received - of a data channel's, at a gigabit, of a hundred thousand a
    /// second. A buffer is cleared of its plaintext before it goes back to the pool, as SharpDTLS clears its own: the pool's
    /// arrays go to whoever rents them next. Of what is used alone, not of the array's whole length.
    /// </remarks>
    internal sealed class ReceivedRecords
    {
        private readonly ConcurrentQueue<(byte[] Buffer, int Length)> _records = new ConcurrentQueue<(byte[], int)>();

        /// <summary>Queues a copy of <paramref name="data"/>: SharpDTLS's span is of its own buffer, and is let go of on return.</summary>
        public void Add(ReadOnlySpan<byte> data)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(Math.Max(data.Length, 1));
            data.CopyTo(buffer);
            _records.Enqueue((buffer, data.Length));
        }

        /// <summary>
        /// The next record into <paramref name="buf"/> at <paramref name="off"/>, of no more than <paramref name="len"/> bytes:
        /// of what does not fit, the rest dropped, as a datagram of more than a receive's buffer is.
        /// </summary>
        public bool TryTake(byte[] buf, int off, int len, out int length)
        {
            if (!_records.TryDequeue(out var record))
            {
                length = 0;
                return false;
            }

            length = Math.Min(len, record.Length);
            Buffer.BlockCopy(record.Buffer, 0, buf, off, length);
            Array.Clear(record.Buffer, 0, record.Length);
            ArrayPool<byte>.Shared.Return(record.Buffer);
            return true;
        }
    }
}
