package org.bouncycastle.tls.test;

import java.util.Random;

import org.bouncycastle.tls.ContentType;
import org.bouncycastle.tls.DTLSClientProtocol;
import org.bouncycastle.tls.DTLSRequest;
import org.bouncycastle.tls.DTLSServerProtocol;
import org.bouncycastle.tls.DTLSTransport;
import org.bouncycastle.tls.DTLSVerifier;
import org.bouncycastle.tls.DatagramTransport;
import org.bouncycastle.tls.HandshakeType;
import org.bouncycastle.tls.TlsServer;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.tls.crypto.TlsCrypto;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;

import junit.framework.TestCase;

public class DTLSProtocolTest
    extends TestCase
{
    public void testClientServer() throws Exception
    {
        implTestClientServer(1500, FilteredDatagramTransport.ALWAYS_ALLOW);
    }

    public void testFragmentedClientHello() throws Exception
    {
        implTestFragmentedClientHello(false);
    }

    public void testFragmentedClientHelloLoss() throws Exception
    {
        implTestFragmentedClientHello(true);
    }

    private void implTestFragmentedClientHello(final boolean loseLastFragment) throws Exception
    {
        final int[] lastFragments = new int[2];
        implTestClientServer(150, new FilteredDatagramTransport.FilterPredicate()
        {
            public boolean allowPacket(byte[] buf, int off, int len)
            {
                int msgOff = off + 13;
                if (ContentType.handshake == TlsUtils.readUint8(buf, off) && 0 == TlsUtils.readUint16(buf, off + 3)
                    && HandshakeType.client_hello == TlsUtils.readUint8(buf, msgOff))
                {
                    int offset = TlsUtils.readUint24(buf, msgOff + 6);
                    int length = TlsUtils.readUint24(buf, msgOff + 9);
                    if (offset > 0 && offset + length == TlsUtils.readUint24(buf, msgOff + 1))
                    {
                        int seq = TlsUtils.readUint16(buf, msgOff + 4);
                        return ++lastFragments[seq] > 1 || !loseLastFragment;
                    }
                }
                return true;
            }
        });

        // Only the ClientHello carrying the cookie needs to be reassembled.
        assertTrue("initial ClientHello was not fragmented", lastFragments[0] > 0);
        assertTrue("missing final fragment of the second ClientHello", lastFragments[1] >= (loseLastFragment ? 2 : 1));
    }

    private void implTestClientServer(int mtu, FilteredDatagramTransport.FilterPredicate allowSending) throws Exception
    {
        MockDTLSClient client = new MockDTLSClient(null);
        client.setHandshakeTimeoutMillis(30000);
        MockDTLSServer server = new MockDTLSServer();

        DTLSClientProtocol clientProtocol = new DTLSClientProtocol();
        DTLSServerProtocol serverProtocol = new DTLSServerProtocol();

        MockDatagramAssociation network = new MockDatagramAssociation(mtu);

        ServerThread serverThread = new ServerThread(serverProtocol, server, network.getServer());
        serverThread.start();

        DatagramTransport clientTransport = network.getClient();

        clientTransport = new UnreliableDatagramTransport(clientTransport, new Random(), 0, 0);

        clientTransport = new FilteredDatagramTransport(clientTransport, FilteredDatagramTransport.ALWAYS_ALLOW,
            allowSending);

        clientTransport = new LoggingDatagramTransport(clientTransport, System.out);

        DTLSTransport dtlsClient = clientProtocol.connect(client, clientTransport);

        for (int i = 1; i <= 10; ++i)
        {
            byte[] data = new byte[i];
            Arrays.fill(data, (byte)i);
            dtlsClient.send(data, 0, data.length);
        }

        byte[] buf = new byte[dtlsClient.getReceiveLimit()];
        while (dtlsClient.receive(buf, 0, buf.length, 100) >= 0)
        {
        }

        dtlsClient.close();

        serverThread.shutdown();
    }

    static class ServerThread
        extends Thread
    {
        private final DTLSServerProtocol serverProtocol;
        private final TlsServer server;
        private final DatagramTransport serverTransport;
        private volatile boolean isShutdown = false;

        ServerThread(DTLSServerProtocol serverProtocol, TlsServer server, DatagramTransport serverTransport)
        {
            this.serverProtocol = serverProtocol;
            this.server = server;
            this.serverTransport = serverTransport;
        }

        public void run()
        {
            try
            {
                TlsCrypto serverCrypto = server.getCrypto();

                DTLSRequest request = null;

                // Use DTLSVerifier to require a HelloVerifyRequest cookie exchange before accepting
                {
                    DTLSVerifier verifier = new DTLSVerifier(serverCrypto);

                    // NOTE: Test value only - would typically be the client IP address
                    byte[] clientID = Strings.toUTF8ByteArray("MockDtlsClient");

                    int receiveLimit = serverTransport.getReceiveLimit();
                    int dummyOffset = serverCrypto.getSecureRandom().nextInt(16) + 1;
                    byte[] buf = new byte[dummyOffset + serverTransport.getReceiveLimit()];

                    do
                    {
                        if (isShutdown)
                            return;

                        int length = serverTransport.receive(buf, dummyOffset, receiveLimit, 100);
                        if (length > 0)
                        {
                            request = verifier.verifyRequest(clientID, buf, dummyOffset, length, serverTransport);
                        }
                    }
                    while (request == null);
                }

                // NOTE: A real server would handle each DTLSRequest in a new task/thread and continue accepting
                {
                    DTLSTransport dtlsTransport = serverProtocol.accept(server, serverTransport, request);
                    byte[] buf = new byte[dtlsTransport.getReceiveLimit()];
                    while (!isShutdown)
                    {
                        int length = dtlsTransport.receive(buf, 0, buf.length, 100);
                        if (length >= 0)
                        {
                            dtlsTransport.send(buf, 0, length);
                        }
                    }
                    dtlsTransport.close();
                }
            }
            catch (Exception e)
            {
                e.printStackTrace();
            }
        }

        void shutdown()
            throws InterruptedException
        {
            if (!isShutdown)
            {
                isShutdown = true;
                this.join();
            }
        }
    }
}
