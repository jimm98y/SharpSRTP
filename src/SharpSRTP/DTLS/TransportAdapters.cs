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
using SharpSRTP.UDP;
using System;
using System.Net;
using DatagramHandler = SharpDTLS.UDP.DatagramHandler;
using IClientTransport = SharpDTLS.UDP.IClientTransport;
using IServerTransport = SharpDTLS.UDP.IServerTransport;

namespace SharpSRTP.DTLS
{
    /// <summary>
    /// SharpDTLS client transport over a pull-based <see cref="DatagramTransport"/>: received datagrams are only
    /// delivered while somebody calls <see cref="Pump"/>, so no background thread competes for the socket.
    /// </summary>
    internal sealed class ClientTransportAdapter : IClientTransport
    {
        private readonly DatagramTransport _transport;
        private readonly DatagramReader _reader;

        public event DatagramHandler OnDataReceived;

        public ClientTransportAdapter(DatagramTransport transport)
        {
            _transport = transport ?? throw new ArgumentNullException(nameof(transport));
            _reader = new DatagramReader(transport);
        }

#if NETCOREAPP
        public void Send(ReadOnlySpan<byte> datagram) => _transport.Send(datagram);
#else
        public void Send(ReadOnlySpan<byte> datagram)
        {
            byte[] copy = datagram.ToArray();
            _transport.Send(copy, 0, copy.Length);
        }
#endif

        /// <summary>Waits up to <paramref name="waitMillis"/> for one datagram and delivers it; false on timeout.</summary>
        public bool Pump(int waitMillis)
        {
            if (!_reader.TryRead(waitMillis, out ReadOnlySpan<byte> datagram))
            {
                return false;
            }

            OnDataReceived?.Invoke(null, datagram);
            return true;
        }
    }

    /// <summary>
    /// Reads datagrams for SharpDTLS: a server-side <see cref="UdpTransport"/> queues them as arrays of their own, anything
    /// else is read into a buffer of the reader's own, the same of every datagram.
    /// </summary>
    /// <remarks>
    /// SharpDTLS is handed a span, and copies what of it it keeps past the call - a record of an epoch to come, a
    /// handshake message out of order, the datagram a handshake may have to answer again - so the buffer is the reader's
    /// again as it returns. A copy of each datagram was of every packet received, of a data channel's a hundred thousand a
    /// second.
    /// </remarks>
    internal sealed class DatagramReader
    {
        private readonly DatagramTransport _transport;
        private readonly UdpTransport _queue;
        private readonly byte[] _buffer;

        public DatagramReader(DatagramTransport transport)
        {
            _transport = transport;
            _queue = transport is UdpTransport udp && udp.RemoteEndpoint != null ? udp : null;
            _buffer = _queue == null ? new byte[transport.GetReceiveLimit()] : null;
        }

        /// <summary>
        /// Waits up to <paramref name="waitMillis"/> for one datagram; false on timeout. <paramref name="datagram"/> is good
        /// until the next read. Of a wait of 0, of a transport other than <see cref="UdpTransport"/>, what has come already
        /// alone: its Receive is called of a wait of 0.
        /// </summary>
        public bool TryRead(int waitMillis, out ReadOnlySpan<byte> datagram)
        {
            if (_queue != null)
            {
                bool taken = _queue.TryTakeFromReceiveQueue(out byte[] queued, Math.Max(1, waitMillis)) && queued.Length > 0;
                datagram = taken ? queued : default;
                return taken;
            }

            // UdpTransport sets Socket.ReceiveTimeout from the wait, where 0 would mean "forever".
            if (_transport is UdpTransport)
            {
                waitMillis = Math.Max(1, waitMillis);
            }

            int length = _transport.Receive(_buffer, 0, _buffer.Length, Math.Max(0, waitMillis));
            datagram = length > 0 ? new ReadOnlySpan<byte>(_buffer, 0, length) : default;
            return length > 0;
        }
    }

    /// <summary>
    /// SharpDTLS server transport for a single peer over its <see cref="DatagramTransport"/>; the server and its connection
    /// are referenced only from what <see cref="DtlsServer.DoHandshake"/> returns, so they go away with it.
    /// </summary>
    internal sealed class PeerServerTransport : IServerTransport
    {
        private readonly DatagramTransport _transport;
        private readonly DatagramReader _reader;

        public event DatagramHandler OnDataReceived;

        public PeerServerTransport(DatagramTransport transport, EndPoint endpoint)
        {
            _transport = transport;
            _reader = new DatagramReader(transport);
            Endpoint = endpoint;
        }

        public EndPoint Endpoint { get; }

#if NETCOREAPP
        public void Send(EndPoint endpoint, ReadOnlySpan<byte> datagram) => _transport.Send(datagram);
#else
        public void Send(EndPoint endpoint, ReadOnlySpan<byte> datagram)
        {
            byte[] copy = datagram.ToArray();
            _transport.Send(copy, 0, copy.Length);
        }
#endif

        /// <summary>Waits up to <paramref name="waitMillis"/> for one datagram and delivers it; false on timeout.</summary>
        public bool Pump(int waitMillis)
        {
            if (!_reader.TryRead(waitMillis, out ReadOnlySpan<byte> datagram))
            {
                return false;
            }

            OnDataReceived?.Invoke(Endpoint, datagram);
            return true;
        }

        /// <summary>
        /// The peer address of <paramref name="transport"/>, which its cookie is bound to; a placeholder when the transport
        /// does not tell (such a peer simply goes through the server's own cookie exchange).
        /// </summary>
        public static IPEndPoint EndpointOf(DatagramTransport transport, IDtlsRequest request)
        {
            if (transport is UdpTransport udp && udp.RemoteEndpoint != null && IPEndPointExtensions.TryParse(udp.RemoteEndpoint, out IPEndPoint endpoint))
            {
                return endpoint;
            }

            if (request?.RemoteEndpoint is IPEndPoint verified)
            {
                return new IPEndPoint(verified.Address, verified.Port);
            }

            return new IPEndPoint(IPAddress.IPv6None, 0);
        }
    }

    /// <summary>
    /// Transport of the server that only verifies cookies: its replies (HelloVerifyRequest, HelloRetryRequest, alerts) go
    /// through the <see cref="DatagramSender"/> of the datagram being verified.
    /// </summary>
    internal sealed class VerifierServerTransport : IServerTransport
    {
#pragma warning disable CS0067 // the verifier is handed datagrams directly, never through the transport
        public event DatagramHandler OnDataReceived;
#pragma warning restore CS0067

        public DatagramSender Sender { get; set; }

#if NETCOREAPP
        public void Send(EndPoint endpoint, ReadOnlySpan<byte> datagram) => Sender?.Send(datagram);
#else
        public void Send(EndPoint endpoint, ReadOnlySpan<byte> datagram)
        {
            byte[] copy = datagram.ToArray();
            Sender?.Send(copy, 0, copy.Length);
        }
#endif
    }
}
