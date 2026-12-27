package de.soderer.network.tls;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.UnknownHostException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;

import javax.net.ssl.X509TrustManager;

import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpsServer;

import de.soderer.network.TestTlsSupport;
import de.soderer.network.dns.DnsInformationCollector;
import de.soderer.network.trustmanager.TrustManagerUtilities;

@SuppressWarnings("static-method")
public class TlsInformationCollectorTest {
	private static final byte[] FATAL_ALERT = { 21, 3, 1, 0, 2, 2, 70 };

	/** Answers every connection with the same data, and then closes it or keeps it open */
	private static final class FixedAnswerServer implements AutoCloseable {
		private final ServerSocket serverSocket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());

		private FixedAnswerServer(final byte[] answer, final boolean keepOpen) throws IOException {
			final Thread thread = new Thread(() -> {
				while (!serverSocket.isClosed()) {
					try {
						final Socket socket = serverSocket.accept();
						final InputStream inputStream = socket.getInputStream();
						inputStream.read(new byte[5000]);
						socket.getOutputStream().write(answer);
						if (!keepOpen) {
							socket.close();
						}
					} catch (@SuppressWarnings("unused") final IOException e) {
						// Client or server was closed
					}
				}
			});
			thread.setDaemon(true);
			thread.start();
		}

		private String getAddress() {
			return "127.0.0.1:" + serverSocket.getLocalPort();
		}

		@Override
		public void close() throws IOException {
			serverSocket.close();
		}
	}

	private static TlsInformationCollector createCollector(final X509Certificate... trustedCertificates) throws Exception {
		return new TlsInformationCollector(Proxy.NO_PROXY, trustedCertificates.length == 0 ? TrustManagerUtilities.getDefaultTrustManager()
				: (X509TrustManager) TrustManagerUtilities.createTrustManagerForKeyStore(TestTlsSupport.writeTruststore(File.createTempFile("truststore", ".p12"), "changeit".toCharArray(), trustedCertificates), "changeit".toCharArray()));
	}

	private static TlsInformation collect(final File keystoreFile, final String host, final X509Certificate... trustedCertificates) throws Exception {
		final HttpsServer server = TestTlsSupport.startHttpsServer(keystoreFile, exchange -> TestTlsSupport.respond(exchange, 200, ""));
		try {
			return createCollector(trustedCertificates).collect("https://" + host + ":" + server.getAddress().getPort() + "/path?a=1");
		} finally {
			server.stop(0);
		}
	}

	@Test
	public void testTrustedServer() throws Exception {
		final TlsInformation information = collect(TestTlsSupport.getLocalhostKeystoreFile(), "localhost", TestTlsSupport.getLocalhostCertificate());
		assertEquals("localhost", information.host());
		assertTrue(information.port() > 0);
		assertNotNull(information.ipAddress());
		assertEquals("TLSv1.3", information.version());
		assertTrue(information.cipherSuite().startsWith("TLS_"));
		assertNull(information.applicationProtocol());
		assertNull(information.handshakeError());
		assertNull(information.trustError());
		assertEquals(Set.of(), information.problems());
		assertTrue(information.isSuccessful());
		assertTrue(information.durationMillis() >= 0);
		assertEquals(List.of("TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1"), List.copyOf(information.versionSupport().keySet()));
		assertEquals(List.of(TlsVersionSupport.ACCEPTED, TlsVersionSupport.ACCEPTED, TlsVersionSupport.REJECTED, TlsVersionSupport.REJECTED), List.copyOf(information.versionSupport().values()));

		assertEquals(1, information.certificates().size());
		final TlsCertificate certificate = information.certificates().get(0);
		assertEquals(TestTlsSupport.getLocalhostCertificate(), certificate.getCertificate());
		assertEquals("CN=localhost", certificate.getSubject());
		assertEquals("CN=localhost", certificate.getIssuer());
		assertEquals(List.of("localhost", "127.0.0.1"), certificate.getAlternativeNames());
		assertEquals("RSA", certificate.getKeyType());
		assertEquals(2048, certificate.getKeyBits());
		assertTrue(certificate.getSignatureAlgorithm().endsWith("withRSA"));
		assertTrue(certificate.getSerialNumber().matches("[0-9A-F]{2}(:[0-9A-F]{2})*"));
		assertTrue(certificate.getSha256Fingerprint().matches("[0-9A-F]{2}(:[0-9A-F]{2}){31}"));
		assertTrue(certificate.isSelfSigned());
		assertFalse(certificate.hasWeakKey());
		assertFalse(certificate.hasWeakSignature());
	}

	@Test
	public void testProblems() throws Exception {
		final TlsInformation selfSigned = collect(TestTlsSupport.getLocalhostKeystoreFile(), "127.0.0.1");
		assertEquals(Set.of(TlsProblem.SELF_SIGNED), selfSigned.problems());
		assertNotNull(selfSigned.trustError());
		assertFalse(selfSigned.isSuccessful());

		assertEquals(Set.of(TlsProblem.NO_ALTERNATIVE_NAMES, TlsProblem.SELF_SIGNED), collect(TestTlsSupport.getOtherKeystoreFile(), "localhost").problems());
	}

	@Test
	public void testProxy() throws Exception {
		// The test server is no proxy, so the CONNECT request fails
		try (FixedAnswerServer server = new FixedAnswerServer("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".getBytes(), false)) {
			final Proxy proxy = new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", server.serverSocket.getLocalPort()));
			assertThrows(IOException.class, () -> new TlsInformationCollector(proxy).collect("unknown.invalid"));
		}
	}

	@Test
	public void testNoConnection() throws Exception {
		assertThrows(UnknownHostException.class, () -> createCollector().collect("https://unknown.invalid"));
		assertThrows(IllegalArgumentException.class, () -> createCollector().collect("https://"));
		assertThrows(IllegalArgumentException.class, () -> createCollector().setTimeoutMillis(0));
		final int unusedPort;
		try (ServerSocket serverSocket = new ServerSocket(0)) {
			unusedPort = serverSocket.getLocalPort();
		}
		assertThrows(IOException.class, () -> new TlsInformationCollector(null).collect("127.0.0.1:" + unusedPort));
	}

	@Test
	public void testNoTlsServer() throws Exception {
		try (FixedAnswerServer server = new FixedAnswerServer("HTTP/1.1 400 Bad Request\r\n\r\n".getBytes(), false)) {
			final TlsInformation information = createCollector().collect(server.getAddress());
			assertNotNull(information.handshakeError());
			assertNull(information.version());
			assertTrue(information.certificates().isEmpty());
			assertFalse(information.isSuccessful());
			assertFalse(information.versionSupport().containsValue(TlsVersionSupport.ACCEPTED));
		}
		try (FixedAnswerServer server = new FixedAnswerServer(new byte[0], true)) {
			final TlsInformation information = createCollector().withTimeoutMillis(300).collect(server.getAddress());
			assertNotNull(information.handshakeError());
			assertEquals(Set.of(TlsVersionSupport.UNKNOWN), Set.copyOf(information.versionSupport().values()));
		}
	}

	@Test
	public void testOutdatedVersion() throws Exception {
		// Start of a server hello for TLS 1.0
		try (FixedAnswerServer server = new FixedAnswerServer(new byte[] { 22, 3, 1, 0, 80, 2, 0, 0, 76, 3, 1, 0 }, false)) {
			final TlsInformation information = createCollector().collect(server.getAddress());
			assertEquals(TlsVersionSupport.ACCEPTED, information.versionSupport().get("TLSv1"));
			assertEquals(TlsVersionSupport.REJECTED, information.versionSupport().get("TLSv1.1"));
			assertEquals(Set.of(TlsProblem.OUTDATED_VERSION_ACCEPTED), information.problems());
		}
	}

	private static int readServerVersion(final int... data) throws IOException {
		final byte[] bytes = new byte[data.length];
		for (int i = 0; i < data.length; i++) {
			bytes[i] = (byte) data[i];
		}
		return LegacyTlsProbe.readServerVersion(new DataInputStream(new ByteArrayInputStream(bytes)));
	}

	@Test
	public void testReadServerVersion() throws Exception {
		assertEquals(-1, LegacyTlsProbe.readServerVersion(new DataInputStream(new ByteArrayInputStream(FATAL_ALERT))));
		// Warning about the host name before the server hello
		assertEquals(0x0302, readServerVersion(21, 3, 2, 0, 2, 1, 112, 22, 3, 2, 0, 80, 2, 0, 0, 76, 3, 2));
		// Close notify
		assertEquals(-1, readServerVersion(21, 3, 1, 0, 2, 1, 0));
		// Other handshake message
		assertEquals(-1, readServerVersion(22, 3, 1, 0, 80, 1, 0, 0, 76, 3, 1));
		// Only warnings
		assertEquals(-1, readServerVersion(21, 3, 1, 0, 2, 1, 1, 21, 3, 1, 0, 2, 1, 1, 21, 3, 1, 0, 2, 1, 1, 21, 3, 1, 0, 2, 1, 1, 21, 3, 1, 0, 2, 1, 1));
		assertThrows(IOException.class, () -> readServerVersion(22, 3, 1, 0, 2, 1, 1));
		assertThrows(IOException.class, () -> readServerVersion(21, 3, 1, 0, 3, 1, 1, 1));
	}

	@Test
	public void testClientHello() {
		final byte[] clientHello = LegacyTlsProbe.createClientHello("www.example.com", 0x0303);
		assertEquals(clientHello.length - 5, (clientHello[3] & 0xFF) << 8 | clientHello[4] & 0xFF);
		assertTrue(new String(clientHello, java.nio.charset.StandardCharsets.ISO_8859_1).contains("www.example.com"));
		assertTrue(LegacyTlsProbe.createClientHello(null, 0x0301).length < clientHello.length);
	}

	@Test
	public void testFindProblems() throws Exception {
		final TestCertificates testCertificates = new TestCertificates();
		final TlsCertificate root = testCertificates.root;
		final TlsCertificate intermediate = testCertificates.intermediate;
		final TlsCertificate server = testCertificates.server;
		final X509Certificate[] noIssuers = {};
		final X509Certificate[] trustedIssuers = { root.getCertificate() };
		final Instant now = Instant.now();

		assertEquals(Set.of(), TlsInformationCollector.findProblems("www.example.com", List.of(), "error", noIssuers, now));
		assertEquals(Set.of(), TlsInformationCollector.findProblems("www.example.com", List.of(server, intermediate), null, trustedIssuers, now));
		assertEquals(Set.of(TlsProblem.HOST_NAME_MISMATCH), TlsInformationCollector.findProblems("example.org", List.of(server, intermediate), null, trustedIssuers, now));
		// Intermediate certificate is missing
		assertEquals(Set.of(TlsProblem.ISSUER_UNKNOWN), TlsInformationCollector.findProblems("www.example.com", List.of(server), "error", trustedIssuers, now));
		// Private authority
		assertEquals(Set.of(TlsProblem.ISSUER_UNKNOWN), TlsInformationCollector.findProblems("www.example.com", List.of(server, root, intermediate), "error", noIssuers, now));
		assertEquals(Set.of(TlsProblem.NOT_TRUSTED), TlsInformationCollector.findProblems("www.example.com", List.of(server, intermediate), "error", trustedIssuers, now));

		assertEquals(Set.of(TlsProblem.EXPIRED), TlsInformationCollector.findProblems("www.example.com", List.of(server, intermediate), "error", trustedIssuers, server.getValidUntil().plusSeconds(1)));
		// Only the intermediate authority is trusted
		assertEquals(Set.of(TlsProblem.EXPIRED), TlsInformationCollector.findProblems("www.example.com", List.of(server, intermediate), "error", new X509Certificate[] { intermediate.getCertificate() }, server.getValidUntil().plusSeconds(1)));
		assertEquals(Set.of(TlsProblem.NOT_YET_VALID, TlsProblem.CHAIN_CERTIFICATE_NOT_VALID),
				TlsInformationCollector.findProblems("www.example.com", List.of(server, intermediate), "error", trustedIssuers, now.minus(Duration.ofDays(100))));

		// Weak certificates
		assertEquals(Set.of(TlsProblem.WEAK_KEY, TlsProblem.WEAK_SIGNATURE), TlsInformationCollector.findProblems("weak.example.com", List.of(testCertificates.weak, intermediate), null, trustedIssuers, now));
	}

	@Test
	public void testCertificate() throws Exception {
		final TestCertificates testCertificates = new TestCertificates();
		assertEquals("EC", testCertificates.server.getKeyType());
		assertEquals(256, testCertificates.server.getKeyBits());
		assertFalse(testCertificates.server.hasWeakKey());
		assertFalse(testCertificates.server.isSelfSigned());
		assertTrue(testCertificates.root.isSelfSigned());
		assertEquals("Ed25519", testCertificates.root.getKeyType());
		assertEquals(0, testCertificates.root.getKeyBits());
		assertFalse(testCertificates.root.hasWeakKey());
		assertEquals(List.of(), testCertificates.root.getAlternativeNames());

		assertTrue(testCertificates.server.matchesHost("WWW.example.com"));
		assertTrue(testCertificates.server.matchesHost("a.wild.example.com"));
		assertFalse(testCertificates.server.matchesHost("a.b.wild.example.com"));
		assertFalse(testCertificates.server.matchesHost("wild.example.com"));
		assertFalse(testCertificates.server.matchesHost("localhost"));
		assertTrue(testCertificates.server.matchesHost("2001:db8::1"));
		assertFalse(testCertificates.server.matchesHost("2001:db8::2"));
		assertFalse(testCertificates.server.matchesHost("192.0.2.1"));
	}

	@Test
	public void testTlsProblem() {
		assertTrue(TlsProblem.EXPIRED.isError());
		assertFalse(TlsProblem.WEAK_KEY.isError());
	}

	@Test
	public void testGetPort() {
		assertEquals(8443, DnsInformationCollector.getPort("https://www.example.com:8443/path"));
		assertEquals(-1, DnsInformationCollector.getPort("www.example.com"));
	}
}
