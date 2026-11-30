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
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using TransportCertificate = SharpDTLS.TransportCertificate;
using DtlsVersion = SharpDTLS.DtlsVersion;

namespace SharpSRTP.DTLS
{
    /// <summary>
    /// The default DTLS client, implemented with SharpDTLS: DTLS 1.2 and 1.3. <see cref="BcDtlsClient"/> implements the
    /// same interface with BouncyCastle (DTLS 1.2 only).
    /// </summary>
    public class DtlsClient : IDtlsPeer
    {
        // How long one receive may block while the handshake is pumped, so timeouts are noticed promptly.
        private const int PumpIntervalMilliseconds = 100;

        private readonly object _syncRoot = new object();

        public bool AutogenerateCertificate { get; set; } = true;

        public int TimeoutMilliseconds { get; set; } = 20000;
        public TransportCertificate Credentials { get; private set; }

        public bool ForceUseExtendedMasterSecret { get; set; } = true;
        public X509Certificate2 PeerCertificate { get; private set; }

        private ushort _minimumVersion = DtlsVersion.Dtls12;
        private ushort _maximumVersion = DtlsVersion.Dtls13;

        /// <summary>The oldest DTLS version offered: DTLS 1.2 (the default) or DTLS 1.3; older versions are not allowed (RFC 8996).</summary>
        public ushort MinimumVersion { get => _minimumVersion; set => _minimumVersion = SecureDefaults.CheckVersion(value); }

        /// <summary>The newest DTLS version offered: DTLS 1.3 (the default) or DTLS 1.2.</summary>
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

        /// <param name="credentials">The certificate and key; null to generate one when the server asks for it.</param>
        public DtlsClient(TransportCertificate credentials = null)
        {
            SetCertificate(credentials);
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

        /// <summary>Applies further settings to the SharpDTLS client before the handshake begins.</summary>
        protected virtual void ConfigureClient(SharpDTLS.DtlsClient client)
        { }

        /// <summary>Called after <see cref="OnHandshakeCompleted"/>, before <see cref="DoHandshake"/> returns.</summary>
        protected virtual void OnHandshakeFinished(IDtlsSecurityParameters securityParameters, DatagramTransport datagramTransport)
        { }

        public virtual IDtlsTransport DoHandshake(out string handshakeError, DatagramTransport datagramTransport, IDtlsRequest request = null)
        {
            if (datagramTransport == null)
            {
                throw new ArgumentNullException(nameof(datagramTransport));
            }

            lock (_syncRoot)
            {
                Handshake handshake = null;
                try
                {
                    handshake = Begin(datagramTransport);
                    var stopwatch = Stopwatch.StartNew();
                    while (!handshake.State.Finished && handshake.State.Error == null)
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
                    handshake?.Client.Close();
                    handshakeError = ex.Message;
                    return null;
                }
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

            Handshake handshake;
            lock (_syncRoot)
            {
                handshake = Begin(datagramTransport);
            }

            try
            {
                var state = handshake.State;
                await AsyncHandshake.RunAsync(handshake.Transport.Pump, arrival, () => state.Finished || state.Error != null, TimeoutMilliseconds, cancellationToken).ConfigureAwait(false);
                return Complete(handshake, datagramTransport);
            }
            catch
            {
                handshake.Client.Close();
                throw;
            }
        }

        // the SharpDTLS client made and its ClientHello sent; of _syncRoot held
        private Handshake Begin(DatagramTransport datagramTransport)
        {
            // SharpDTLS needs the certificate before the ClientHello, while BouncyCastle creates it on CertificateRequest.
            if (Credentials == null && AutogenerateCertificate)
            {
                AutogenerateClientCertificate(false);
            }

            var transport = new ClientTransportAdapter(datagramTransport);
            var client = new SharpDTLS.DtlsClient(transport)
            {
                MinimumVersion = MinimumVersion,
                MaximumVersion = MaximumVersion,
                CipherSuites = CipherSuites,
                SupportedGroups = SupportedGroups,
                Crypto = SecureDefaults.Crypto,
                // Accept any certificate, as the BouncyCastle client does: the caller validates PeerCertificate (e.g. its fingerprint).
                ServerCertificateValidator = (certificate, chain) => true,
                ClientCredentials = Credentials,
            };

            var handshake = new Handshake { Client = client, Transport = transport, Received = new ReceivedRecords(), State = new HandshakeState() };
            client.HandshakeFinished += (_, _) => handshake.State.Finished = true;
            client.Failed += (_, ex) => handshake.State.Error ??= ex;
            client.ApplicationDataReceived += (_, data) => handshake.Received.Add(data);
            client.AlertReceived += (_, alert) => OnAlert?.Invoke(this, Conversions.ToAlert(alert));
            ConfigureClient(client);
            try
            {
                client.BeginHandshake();
            }
            catch
            {
                client.Close();
                throw;
            }
            return handshake;
        }

        // of the handshake over: its failure thrown, or its transport
        private IDtlsTransport Complete(Handshake handshake, DatagramTransport datagramTransport)
        {
            if (handshake.State.Error != null)
            {
                throw handshake.State.Error;
            }

            var connection = handshake.Client.Connection;
            if (ForceUseExtendedMasterSecret && !connection.IsExtendedMasterSecret)
            {
                throw new InvalidOperationException("The server did not negotiate the extended master secret.");
            }

            var securityParameters = new SharpDtlsSecurityParameters(connection);
            PeerCertificate = securityParameters.PeerCertificate;
            OnHandshakeCompleted?.Invoke(this, new DtlsHandshakeCompletedEventArgs(securityParameters));
            OnHandshakeFinished(securityParameters, datagramTransport);
            return new SharpDtlsTransport(connection, datagramTransport, handshake.Transport.Pump, handshake.Received);
        }

        private sealed class Handshake
        {
            public SharpDTLS.DtlsClient Client;
            public ClientTransportAdapter Transport;
            public ReceivedRecords Received;
            public HandshakeState State;
        }

        private sealed class HandshakeState
        {
            public volatile bool Finished;
            public volatile Exception Error;
        }
    }
}
