using Org.BouncyCastle.Tls;
using SharpSRTP.DTLS;
using SharpSRTP.DTLSSRTP;
using SharpSRTP.SRTP;
using SharpSRTP.UDP;
using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace SharpSRTP.Tests
{
    /// <summary>
    /// DoHandshakeAsync: of a transport of IDatagramArrival, no thread waits on the handshake - its Receive is called of a
    /// wait of 0 alone; of a transport of none, DoHandshake of the pool's.
    /// </summary>
    [TestClass]
    public sealed class TestAsyncHandshake
    {
        private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

        // one end of an in-memory pair: what the other sends queued here, a waiter told of it
        private sealed class Pipe : DatagramTransport, IDatagramArrival
        {
            private readonly ConcurrentQueue<byte[]> _queue = new ConcurrentQueue<byte[]>();
            private TaskCompletionSource<bool> _waiter;
            public Pipe Peer;
            public int Waits;
            public volatile bool Closed;

            public void Deliver(byte[] datagram)
            {
                _queue.Enqueue(datagram);
                Interlocked.Exchange(ref _waiter, null)?.TrySetResult(true);
            }

            public Task<bool> WaitForDatagramAsync(int waitMillis)
            {
                if (!_queue.IsEmpty)
                    return Task.FromResult(true);
                var waiter = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                Volatile.Write(ref _waiter, waiter);
                if (!_queue.IsEmpty)
                    waiter.TrySetResult(true);
                return Task.WhenAny(waiter.Task, Task.Delay(waitMillis)).ContinueWith(t => t.Result == waiter.Task, TaskScheduler.Default);
            }

            public int GetReceiveLimit() => 1500;

            public int GetSendLimit() => 1200;

            public int Receive(byte[] buf, int off, int len, int waitMillis)
            {
                if (waitMillis > 0)
                    Interlocked.Increment(ref Waits);
                var deadline = DateTime.UtcNow.AddMilliseconds(waitMillis);
                while (true)
                {
                    if (_queue.TryDequeue(out var datagram))
                    {
                        int count = Math.Min(len, datagram.Length);
                        Buffer.BlockCopy(datagram, 0, buf, off, count);
                        return count;
                    }
                    if (waitMillis <= 0 || DateTime.UtcNow >= deadline)
                        return -1;
                    Thread.Sleep(1);
                }
            }

            public void Send(byte[] buf, int off, int len) => Send(buf.AsSpan(off, len));

            public void Send(ReadOnlySpan<byte> buffer)
            {
                if (!Closed)
                    Peer?.Deliver(buffer.ToArray());
            }

            public int Receive(Span<byte> buffer, int waitMillis)
            {
                byte[] bytes = new byte[buffer.Length];
                int count = Receive(bytes, 0, bytes.Length, waitMillis);
                if (count > 0)
                    bytes.AsSpan(0, count).CopyTo(buffer);
                return count;
            }

            public void Close() => Closed = true;
        }

        private static (Pipe Client, Pipe Server) Pair()
        {
            var client = new Pipe();
            var server = new Pipe();
            client.Peer = server;
            server.Peer = client;
            return (client, server);
        }

        [DataRow(0xFEFC)]
        [DataRow(0xFEFD)]
        [TestMethod]
        public async Task AwaitsItsDatagramsOfNoThreadWaiting(int version)
        {
            var client = new DtlsSrtpClient { MaximumVersion = (ushort)version };
            var server = new DtlsSrtpServer();
            SrtpSessionContext clientContext = null, serverContext = null;
            client.OnSessionStarted += (_, e) => clientContext = e.Context;
            server.OnSessionStarted += (_, e) => serverContext = e.Context;
            var (clientPipe, serverPipe) = Pair();

            var serverHandshake = server.DoHandshakeAsync(serverPipe);
            var clientHandshake = client.DoHandshakeAsync(clientPipe);
            var both = Task.WhenAll(serverHandshake, clientHandshake);
            Assert.AreSame(both, await Task.WhenAny(both, Task.Delay(Timeout)), "the handshakes timed out");
            Assert.AreEqual(0, clientPipe.Waits + serverPipe.Waits, "a receive that waited");
            Assert.IsNotNull(clientContext, "client session");
            Assert.IsNotNull(serverContext, "server session");

            // the transports as DoHandshake's: application data both ways
            IDtlsTransport clientTransport = clientHandshake.Result, serverTransport = serverHandshake.Result;
            clientTransport.Send(new byte[] { 1, 2, 3 }, 0, 3);
            byte[] buffer = new byte[1500];
            int length = serverTransport.Receive(buffer, 0, buffer.Length, (int)Timeout.TotalMilliseconds);
            CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, buffer.Take(length).ToArray());

            byte[] rtp = { 0x80, 0xE1, 0x00, 0x01, 0x03, 0xCB, 0x6B, 0xC8, 0x42, 0x18, 0xA6, 0xA3, 0x00, 0x10, 0x06, 0xC8 };
            byte[] packet = new byte[serverContext.CalculateRequiredSrtpPayloadLength(rtp.Length)];
            rtp.CopyTo(packet, 0);
            Assert.AreEqual(0, serverContext.ProtectRtp(packet, rtp.Length, out int protectedLength));
            Assert.AreEqual(0, clientContext.UnprotectRtp(packet, protectedLength, out int unprotected));
            CollectionAssert.AreEqual(rtp, packet.Take(unprotected).ToArray());
        }

        [TestMethod]
        public async Task OfATransportOfNoArrivalAsDoHandshake()
        {
            var client = new DtlsClient();
            var server = new DtlsServer();
            using var clientSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            using var serverSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            clientSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            serverSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            clientSocket.Connect(serverSocket.LocalEndPoint);
            serverSocket.Connect(clientSocket.LocalEndPoint);

            var both = Task.WhenAll(server.DoHandshakeAsync(new UdpTransport(serverSocket)), client.DoHandshakeAsync(new UdpTransport(clientSocket)));
            Assert.AreSame(both, await Task.WhenAny(both, Task.Delay(Timeout)), "the handshakes timed out");
            Assert.IsTrue(both.Result.All(t => t != null));
        }

        [TestMethod]
        public async Task OfNoPeerTimesOut()
        {
            var client = new DtlsClient { TimeoutMilliseconds = 500 };
            var (clientPipe, _) = Pair();
            clientPipe.Peer = null;
            await Assert.ThrowsExactlyAsync<TimeoutException>(() => client.DoHandshakeAsync(clientPipe));
            Assert.AreEqual(0, clientPipe.Waits);
        }

        [TestMethod]
        public async Task OfItsCancellationEnds()
        {
            var client = new DtlsClient();
            var (clientPipe, _) = Pair();
            clientPipe.Peer = null;
            using var cancellation = new CancellationTokenSource(300);
            await Assert.ThrowsAsync<OperationCanceledException>(() => client.DoHandshakeAsync(clientPipe, null, cancellation.Token));
        }
    }
}
