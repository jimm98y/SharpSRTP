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
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using TransportCertificate = SharpDTLS.TransportCertificate;
using DtlsVersion = SharpDTLS.DtlsVersion;
using IServerTransport = SharpDTLS.UDP.IServerTransport;
using SessionTicketKeys = SharpDTLS.SessionTicketKeys;
using TlsConnectionBase = SharpDTLS.TlsConnectionBase;
using TlsSessionCache = SharpDTLS.TlsSessionCache;

namespace SharpSRTP.DTLS
{
    /// <summary>
    /// The default DTLS server, implemented with SharpDTLS: DTLS 1.2 and 1.3. <see cref="BcDtlsServer"/> implements the
    /// same interface with BouncyCastle (DTLS 1.2 only).
    /// </summary>
    /// <remarks>
    /// As with BouncyCastle, every <see cref="DoHandshake"/> runs its own SharpDTLS server, referenced only from the
    /// <see cref="IDtlsTransport"/> it returns: dropping that releases the connection. Handshakes run in parallel, and
    /// session tickets and the DTLS 1.2 session cache are shared, so sessions resume across connections.
    /// </remarks>
    public class DtlsServer : IDtlsServerPeer
    {
        // How long one receive may block while the handshake is pumped, so timeouts are noticed promptly.
        private const int PumpIntervalMilliseconds = 100;

        private readonly object _syncRoot = new object();
        private readonly SessionTicketKeys _ticketKeys = new SessionTicketKeys();
        private readonly TlsSessionCache _sessionCache = new TlsSessionCache();
        private readonly VerifierServerTransport _verifierTransport = new VerifierServerTransport();
        private SharpDTLS.DtlsServer _verifier;

        public int TimeoutMilliseconds { get; set; } = 20000;

        public TransportCertificate Credentials { get; private set; }

        public bool ForceUseExtendedMasterSecret { get; set; } = true;

        /// <summary>Request and require a client certificate, as the BouncyCastle server does.</summary>
        public bool RequireClientCertificate { get; set; } = true;

        private ushort _minimumVersion = DtlsVersion.Dtls12;
        private ushort _maximumVersion = DtlsVersion.Dtls13;

        /// <summary>The oldest DTLS version accepted: DTLS 1.2 (the default) or DTLS 1.3; older versions are not allowed (RFC 8996).</summary>
        public ushort MinimumVersion { get => _minimumVersion; set => _minimumVersion = SecureDefaults.CheckVersion(value); }

        /// <summary>The newest DTLS version accepted: DTLS 1.3 (the default) or DTLS 1.2.</summary>
        public ushort MaximumVersion { get => _maximumVersion; set => _maximumVersion = SecureDefaults.CheckVersion(value); }

        /// <summary>
        /// Cipher suites in preference order, DTLS 1.3 and 1.2 in one list; by default only (EC)DHE with AES-GCM or
        /// ChaCha20-Poly1305.
        /// </summary>
        public IList<ushort> CipherSuites { get; set; } = new List<ushort>(SecureDefaults.CipherSuites);

        /// <summary>DTLS 1.3 key exchange groups in preference order; by default the X25519/ML-KEM-768 hybrid, X25519, P-256 and P-384.</summary>
        public IList<ushort> SupportedGroups { get; set; } = new List<ushort>(SecureDefaults.SupportedGroups);

        public event EventHandler<DtlsHandshakeCompletedEventArgs> OnHandshakeCompleted;
        public event EventHandler<DtlsAlertEventArgs> OnAlert;

        /// <param name="credentials">The certificate and key; null for a self-signed ECDSA one.</param>
        public DtlsServer(TransportCertificate credentials = null)
        {
            if (credentials == null)
            {
                // generate default self-signed certificate - SRTP_AEAD_AES_256_GCM requires ECDsa
                AutogenerateClientCertificate(false);
            }
            else
            {
                SetCertificate(credentials);
            }
        }

        /// <remarks>SharpDTLS picks the signature scheme from the key.</remarks>
        public virtual void SetCertificate(TransportCertificate credentials)
        {
            Credentials = credentials;
        }

        public virtual void AutogenerateClientCertificate(bool isRsa)
        {
            SetCertificate(DtlsCertificateUtils.GenerateCertificate(GetCertificateCommonName(), DateTime.UtcNow.AddDays(-1), DateTime.UtcNow.AddDays(30), isRsa));
        }

        protected virtual string GetCertificateCommonName()
        {
            return "DTLS";
        }

        /// <summary>Applies further settings to each SharpDTLS server, including the one verifying cookies.</summary>
        protected virtual void ConfigureServer(SharpDTLS.DtlsServer server)
        { }

        /// <summary>Called after <see cref="OnHandshakeCompleted"/>, before <see cref="DoHandshake"/> returns.</summary>
        protected virtual void OnHandshakeFinished(IDtlsSecurityParameters securityParameters, DatagramTransport datagramTransport)
        { }

        /// <remarks>
        /// The cookie is checked by a SharpDTLS server that never creates connections, set up with the settings of the
        /// first call; the server <see cref="DoHandshake"/> creates accepts it.
        /// </remarks>
        public virtual IDtlsRequest VerifyRequest(EndPoint remoteEndpoint, byte[] data, int offset, int length, DatagramSender sender)
        {
            if (remoteEndpoint is not IPEndPoint ip)
            {
                throw new ArgumentException("An IP endpoint is required.", nameof(remoteEndpoint));
            }

            // a copy: callers may reuse their instance for the next datagram
            var endpoint = new IPEndPoint(ip.Address, ip.Port);
            lock (_syncRoot)
            {
                _verifier ??= CreateServer(_verifierTransport);
                _verifierTransport.Sender = sender;
                try
                {
                    return _verifier.VerifyClientHello(endpoint, data.AsSpan(offset, length).ToArray()) ? new SharpDtlsRequest(endpoint) : null;
                }
                finally
                {
                    _verifierTransport.Sender = null;
                }
            }
        }

        public virtual IDtlsTransport DoHandshake(out string handshakeError, DatagramTransport datagramTransport, IDtlsRequest request = null)
        {
            if (datagramTransport == null)
            {
                throw new ArgumentNullException(nameof(datagramTransport));
            }

            var handshake = Begin(datagramTransport, request);
            try
            {
                var stopwatch = Stopwatch.StartNew();
                while (handshake.State.Connection == null && !handshake.State.Closed)
                {
                    int remaining = TimeoutMilliseconds - (int)stopwatch.ElapsedMilliseconds;
                    if (remaining <= 0)
                    {
                        throw new TimeoutException("DTLS handshake timed out.");
                    }

                    handshake.Transport.Pump(Math.Min(remaining, PumpIntervalMilliseconds));
                }

                handshakeError = null;
                return Complete(handshake, datagramTransport);
            }
            catch (Exception ex)
            {
                handshake.Server.Close(handshake.Transport.Endpoint);
                handshakeError = ex.Message;
                return null;
            }
        }

        /// <summary>
        /// As <see cref="DoHandshake"/>, of no thread waiting on it of a transport of <see cref="IDatagramArrival"/>: what has
        /// come read as it comes, and the datagrams awaited, not waited for - of a thread of each handshake, a server of 1000
        /// WebRTC connections made 2000 of them. Of a transport of none, <see cref="DoHandshake"/> of a thread of the pool.
        /// </summary>
        /// <returns>The transport of the connection; the handshake's failure thrown, of its message as DoHandshake's.</returns>
        public virtual async Task<IDtlsTransport> DoHandshakeAsync(DatagramTransport datagramTransport, IDtlsRequest request = null, CancellationToken cancellationToken = default)
        {
            if (datagramTransport == null)
            {
                throw new ArgumentNullException(nameof(datagramTransport));
            }

            if (datagramTransport is not IDatagramArrival arrival)
            {
                return await Task.Run(() => DoHandshake(out string error, datagramTransport, request) ?? throw new IOException(error), cancellationToken).ConfigureAwait(false);
            }

            var handshake = Begin(datagramTransport, request);
            try
            {
                var state = handshake.State;
                await AsyncHandshake.RunAsync(handshake.Transport.Pump, arrival, () => state.Connection != null || state.Closed, TimeoutMilliseconds, cancellationToken).ConfigureAwait(false);
                return Complete(handshake, datagramTransport);
            }
            catch
            {
                handshake.Server.Close(handshake.Transport.Endpoint);
                throw;
            }
        }

        // the SharpDTLS server of this handshake made, waiting on the ClientHello
        private Handshake Begin(DatagramTransport datagramTransport, IDtlsRequest request)
        {
            var transport = new PeerServerTransport(datagramTransport, PeerServerTransport.EndpointOf(datagramTransport, request));
            var handshake = new Handshake { Transport = transport, Server = CreateServer(transport), Received = new ReceivedRecords(), State = new HandshakeState() };
            handshake.Server.HandshakeFinished += (_, connection) => handshake.State.Connection = connection;
            handshake.Server.ConnectionClosed += (_, _) => handshake.State.Closed = true;
            handshake.Server.ApplicationDataReceived += (_, data) => handshake.Received.Add(data);
            handshake.Server.AlertReceived += (_, e) => OnAlert?.Invoke(this, Conversions.ToAlert(e.Description));
            return handshake;
        }

        // of the handshake over: its failure thrown, or its transport
        private IDtlsTransport Complete(Handshake handshake, DatagramTransport datagramTransport)
        {
            var connection = handshake.State.Connection;
            if (connection == null)
            {
                throw new InvalidOperationException("The DTLS handshake failed.");
            }

            if (ForceUseExtendedMasterSecret && !connection.IsExtendedMasterSecret)
            {
                throw new InvalidOperationException("The client did not negotiate the extended master secret.");
            }

            var securityParameters = new SharpDtlsSecurityParameters(connection);
            OnHandshakeCompleted?.Invoke(this, new DtlsHandshakeCompletedEventArgs(securityParameters));
            OnHandshakeFinished(securityParameters, datagramTransport);
            return new SharpDtlsTransport(connection, datagramTransport, handshake.Transport.Pump, handshake.Received);
        }

        private sealed class Handshake
        {
            public PeerServerTransport Transport;
            public SharpDTLS.DtlsServer Server;
            public ReceivedRecords Received;
            public HandshakeState State;
        }

        private SharpDTLS.DtlsServer CreateServer(IServerTransport transport)
        {
            var server = new SharpDTLS.DtlsServer(transport, Credentials)
            {
                MinimumVersion = MinimumVersion,
                MaximumVersion = MaximumVersion,
                CipherSuites = CipherSuites,
                SupportedGroups = SupportedGroups,
                Crypto = SecureDefaults.Crypto,
                RequireClientCertificate = RequireClientCertificate,
                // Accept any certificate, as the BouncyCastle server does: the caller validates the peer certificate (e.g. its fingerprint).
                ClientCertificateValidator = (certificate, chain) => true,
                // shared, so a session resumes on whichever server runs the next handshake
                TicketKeys = _ticketKeys,
                SessionCache = _sessionCache,
            };
            ConfigureServer(server);
            return server;
        }

        private sealed class HandshakeState
        {
            public volatile TlsConnectionBase Connection;
            public volatile bool Closed;
        }
    }
}
