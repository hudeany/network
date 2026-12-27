package de.soderer.network.tls;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.UnknownHostException;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;
import javax.security.auth.x500.X500Principal;

import de.soderer.network.NetworkUtilities;
import de.soderer.network.PunycodeCodec;
import de.soderer.network.dns.DnsInformationCollector;
import de.soderer.network.trustmanager.TrustManagerUtilities;

/**
 * Collects information about the TLS connection to a server: the negotiated connection, the certificates and their
 * check, and the TLS versions accepted by the server.
 *
 * <p>
 * The certificates are also returned if they are not valid. No application data is ever sent. Whether a certificate
 * was revoked is not checked.
 * </p>
 */
public class TlsInformationCollector {
	private static final String TLS_1_3 = "TLSv1.3";
	/** Protocol versions as in the TLS messages, newest first */
	private static final Map<String, Integer> LEGACY_VERSIONS = createLegacyVersions();
	private static final List<String> OUTDATED_VERSIONS = List.of("TLSv1.1", "TLSv1");

	private static final int DEFAULT_PORT = 443;
	private static final int DEFAULT_TIMEOUT_MILLIS = 5000;

	private final Proxy proxy;
	private final X509TrustManager trustManager;
	private int timeoutMillis = DEFAULT_TIMEOUT_MILLIS;

	/** Result of the handshake with the usual settings of the JDK */
	private record Handshake(String ipAddress, String version, String cipherSuite, String applicationProtocol, String error, List<X509Certificate> certificates, String authType) {
	}

	/**
	 * Accepts and stores all certificates. An extended trust manager, because the JDK would add checks of its own to a simple one.
	 */
	private static final class RecordingTrustManager extends X509ExtendedTrustManager {
		private List<X509Certificate> certificates = List.of();
		private String authType = "UNKNOWN";

		@Override
		public void checkServerTrusted(final X509Certificate[] chain, final String newAuthType) {
			certificates = List.of(chain);
			authType = newAuthType;
		}

		@Override
		public void checkServerTrusted(final X509Certificate[] chain, final String newAuthType, final Socket socket) {
			checkServerTrusted(chain, newAuthType);
		}

		@Override
		public void checkServerTrusted(final X509Certificate[] chain, final String newAuthType, final SSLEngine engine) {
			checkServerTrusted(chain, newAuthType);
		}

		@Override
		public void checkClientTrusted(final X509Certificate[] chain, final String newAuthType) throws CertificateException {
			throw new CertificateException("Only for clients");
		}

		@Override
		public void checkClientTrusted(final X509Certificate[] chain, final String newAuthType, final Socket socket) throws CertificateException {
			throw new CertificateException("Only for clients");
		}

		@Override
		public void checkClientTrusted(final X509Certificate[] chain, final String newAuthType, final SSLEngine engine) throws CertificateException {
			throw new CertificateException("Only for clients");
		}

		@Override
		public X509Certificate[] getAcceptedIssuers() {
			return new X509Certificate[0];
		}
	}

	/**
	 * Creates a collector which checks the certificates against the system's default truststore.
	 *
	 * @param proxy
	 *            the proxy, null for the system's default proxy
	 * @throws Exception
	 *             if the truststore cannot be read
	 */
	public TlsInformationCollector(final Proxy proxy) throws Exception {
		this(proxy, TrustManagerUtilities.getDefaultTrustManager());
	}

	/**
	 * Creates a collector.
	 *
	 * @param proxy
	 *            the proxy, null for the system's default proxy
	 * @param trustManager
	 *            checks the certificates
	 */
	public TlsInformationCollector(final Proxy proxy, final X509TrustManager trustManager) {
		this.proxy = proxy;
		this.trustManager = trustManager;
	}

	/**
	 * Sets the timeout for connecting and for every read access.
	 *
	 * @param timeoutMillis
	 *            the timeout in milliseconds, default 5000
	 */
	public void setTimeoutMillis(final int timeoutMillis) {
		if (timeoutMillis <= 0) {
			throw new IllegalArgumentException("Invalid timeout: " + timeoutMillis);
		}
		this.timeoutMillis = timeoutMillis;
	}

	/**
	 * Sets the timeout for connecting and for every read access.
	 *
	 * @param newTimeoutMillis
	 *            the timeout in milliseconds, default 5000
	 * @return this collector
	 */
	public TlsInformationCollector withTimeoutMillis(final int newTimeoutMillis) {
		setTimeoutMillis(newTimeoutMillis);
		return this;
	}

	/**
	 * Collects the information. This takes up to some seconds, so it should not be called in a GUI thread.
	 *
	 * @param urlOrHost
	 *            a URL, or only a host name or IP address, optionally with port (default 443)
	 * @return the information, also if the handshake failed or the certificates are not valid
	 * @throws IllegalArgumentException
	 *             if the text contains no valid host
	 * @throws IOException
	 *             if there is no connection to the server
	 * @throws GeneralSecurityException
	 *             if TLS is not available
	 * @throws InterruptedException
	 *             if the current thread is interrupted
	 */
	public TlsInformation collect(final String urlOrHost) throws IOException, GeneralSecurityException, InterruptedException {
		final long start = System.nanoTime();
		final String hostText = DnsInformationCollector.getHost(urlOrHost);
		final boolean isIpAddress = NetworkUtilities.isValidIpV4(hostText) || NetworkUtilities.isValidIpV6(hostText);
		final String host = isIpAddress ? hostText : PunycodeCodec.encodeDomainName(hostText);
		final int urlPort = DnsInformationCollector.getPort(urlOrHost);
		final int port = urlPort > 0 ? urlPort : DEFAULT_PORT;

		final Handshake handshake = executeHandshake(host, port, null);
		final Map<String, TlsVersionSupport> versionSupport = checkVersions(host, port, isIpAddress ? null : host, handshake.version());

		String trustError = null;
		if (!handshake.certificates().isEmpty()) {
			try {
				trustManager.checkServerTrusted(handshake.certificates().toArray(new X509Certificate[0]), handshake.authType());
			} catch (final CertificateException e) {
				trustError = getMessage(e);
			}
		}

		final List<TlsCertificate> certificates = handshake.certificates().stream().map(TlsCertificate::new).toList();
		final X509Certificate[] trustedIssuers = trustManager.getAcceptedIssuers();
		final Set<TlsProblem> problems = findProblems(host, certificates, trustError, trustedIssuers == null ? new X509Certificate[0] : trustedIssuers, Instant.now());
		if (OUTDATED_VERSIONS.stream().anyMatch(version -> versionSupport.get(version) == TlsVersionSupport.ACCEPTED)) {
			problems.add(TlsProblem.OUTDATED_VERSION_ACCEPTED);
		}
		return new TlsInformation(host, port, handshake.ipAddress(), handshake.version(), handshake.cipherSuite(), handshake.applicationProtocol(), handshake.error(), certificates, trustError,
				Collections.unmodifiableMap(versionSupport), Collections.unmodifiableSet(problems), (System.nanoTime() - start) / 1_000_000L);
	}

	/**
	 * Executes a handshake.
	 *
	 * @param version
	 *            the only version allowed, null for the versions activated in the JVM
	 */
	private Handshake executeHandshake(final String host, final int port, final String version) throws IOException, GeneralSecurityException {
		final RecordingTrustManager recordingTrustManager = new RecordingTrustManager();
		final SSLContext sslContext = SSLContext.getInstance("TLS");
		sslContext.init(null, new TrustManager[] { recordingTrustManager }, null);

		try (Socket socket = openSocket(host, port)) {
			final String ipAddress = socket.getInetAddress() == null || isProxyUsed(host, port) ? null : socket.getInetAddress().getHostAddress();
			try (SSLSocket sslSocket = (SSLSocket) sslContext.getSocketFactory().createSocket(socket, host, port, true)) {
				final SSLParameters sslParameters = sslSocket.getSSLParameters();
				sslParameters.setApplicationProtocols(new String[] { "h2", "http/1.1" });
				if (version != null) {
					sslParameters.setProtocols(new String[] { version });
				}
				sslSocket.setSSLParameters(sslParameters);
				sslSocket.startHandshake();
				final String applicationProtocol = sslSocket.getApplicationProtocol();
				return new Handshake(ipAddress, sslSocket.getSession().getProtocol(), sslSocket.getSession().getCipherSuite(), applicationProtocol == null || applicationProtocol.isEmpty() ? null : applicationProtocol, null,
						recordingTrustManager.certificates, recordingTrustManager.authType);
			} catch (final SocketTimeoutException e) {
				if (version != null) {
					throw e;
				}
				return new Handshake(ipAddress, null, null, null, getMessage(e), recordingTrustManager.certificates, recordingTrustManager.authType);
			} catch (final IOException e) {
				return new Handshake(ipAddress, null, null, null, getMessage(e), recordingTrustManager.certificates, recordingTrustManager.authType);
			}
		}
	}

	private Map<String, TlsVersionSupport> checkVersions(final String host, final int port, final String hostName, final String negotiatedVersion) throws InterruptedException {
		final Map<String, Future<TlsVersionSupport>> futures = new LinkedHashMap<>();
		final ExecutorService executorService = Executors.newFixedThreadPool(LEGACY_VERSIONS.size() + 1, runnable -> {
			final Thread thread = new Thread(runnable, "TlsInformationCollector");
			thread.setDaemon(true);
			return thread;
		});
		try {
			futures.put(TLS_1_3, executorService.submit(() -> TLS_1_3.equals(negotiatedVersion) || executeHandshake(host, port, TLS_1_3).version() != null ? TlsVersionSupport.ACCEPTED : TlsVersionSupport.REJECTED));
			for (final Map.Entry<String, Integer> version : LEGACY_VERSIONS.entrySet()) {
				futures.put(version.getKey(), executorService.submit(() -> {
					if (version.getKey().equals(negotiatedVersion)) {
						return TlsVersionSupport.ACCEPTED;
					}
					try (Socket socket = openSocket(host, port)) {
						return LegacyTlsProbe.probe(socket, hostName, version.getValue());
					}
				}));
			}

			final Map<String, TlsVersionSupport> versionSupport = new LinkedHashMap<>();
			for (final Map.Entry<String, Future<TlsVersionSupport>> future : futures.entrySet()) {
				try {
					versionSupport.put(future.getKey(), future.getValue().get());
				} catch (@SuppressWarnings("unused") final ExecutionException e) {
					// No connection, although there was one before, says nothing about the version
					versionSupport.put(future.getKey(), TlsVersionSupport.UNKNOWN);
				}
			}
			return versionSupport;
		} finally {
			executorService.shutdownNow();
		}
	}

	/**
	 * Evaluates the certificates.
	 *
	 * @return modifiable set of the problems
	 */
	static Set<TlsProblem> findProblems(final String host, final List<TlsCertificate> certificates, final String trustError, final X509Certificate[] trustedIssuers, final Instant now) {
		final Set<TlsProblem> problems = EnumSet.noneOf(TlsProblem.class);
		if (certificates.isEmpty()) {
			return problems;
		}

		final TlsCertificate serverCertificate = certificates.get(0);
		if (now.isAfter(serverCertificate.getValidUntil())) {
			problems.add(TlsProblem.EXPIRED);
		} else if (now.isBefore(serverCertificate.getValidFrom())) {
			problems.add(TlsProblem.NOT_YET_VALID);
		}
		if (certificates.stream().skip(1).anyMatch(certificate -> !certificate.isValidAt(now))) {
			problems.add(TlsProblem.CHAIN_CERTIFICATE_NOT_VALID);
		}

		if (serverCertificate.getAlternativeNames().isEmpty()) {
			problems.add(TlsProblem.NO_ALTERNATIVE_NAMES);
		} else if (!serverCertificate.matchesHost(host)) {
			problems.add(TlsProblem.HOST_NAME_MISMATCH);
		}

		if (trustError != null) {
			if (serverCertificate.isSelfSigned()) {
				problems.add(TlsProblem.SELF_SIGNED);
			} else if (!isAuthorityKnown(certificates, trustedIssuers)) {
				problems.add(TlsProblem.ISSUER_UNKNOWN);
			} else if (!problems.contains(TlsProblem.EXPIRED) && !problems.contains(TlsProblem.NOT_YET_VALID)) {
				problems.add(TlsProblem.NOT_TRUSTED);
			}
		}

		if (certificates.stream().anyMatch(TlsCertificate::hasWeakKey)) {
			problems.add(TlsProblem.WEAK_KEY);
		}
		if (certificates.stream().anyMatch(TlsCertificate::hasWeakSignature)) {
			problems.add(TlsProblem.WEAK_SIGNATURE);
		}
		return problems;
	}

	/**
	 * Follows the issuers from the server certificate until a trusted authority is found. Not simply the last
	 * certificate is used, because the server may send the certificates in a wrong order or additional ones.
	 */
	private static boolean isAuthorityKnown(final List<TlsCertificate> certificates, final X509Certificate[] trustedIssuers) {
		X509Certificate currentCertificate = certificates.get(0).getCertificate();
		final List<X509Certificate> remainingCertificates = new ArrayList<>(certificates.stream().skip(1).map(TlsCertificate::getCertificate).toList());
		while (true) {
			final X500Principal issuer = currentCertificate.getIssuerX500Principal();
			for (final X509Certificate trustedIssuer : trustedIssuers) {
				if (trustedIssuer.getSubjectX500Principal().equals(issuer)) {
					return true;
				}
			}
			final Optional<X509Certificate> issuerCertificate = remainingCertificates.stream().filter(certificate -> certificate.getSubjectX500Principal().equals(issuer)).findFirst();
			if (issuerCertificate.isEmpty()) {
				return false;
			}
			currentCertificate = issuerCertificate.get();
			remainingCertificates.remove(currentCertificate);
		}
	}

	private Proxy determineProxy(final String host, final int port) {
		if (proxy != null) {
			return proxy;
		}
		final ProxySelector proxySelector = ProxySelector.getDefault();
		final List<Proxy> proxies = proxySelector == null ? null : proxySelector.select(URI.create("https://" + (host.contains(":") ? "[" + host + "]" : host) + ":" + port));
		return proxies == null || proxies.isEmpty() ? Proxy.NO_PROXY : proxies.get(0);
	}

	private boolean isProxyUsed(final String host, final int port) {
		return determineProxy(host, port).type() != Proxy.Type.DIRECT;
	}

	private Socket openSocket(final String host, final int port) throws IOException {
		final Proxy usedProxy = determineProxy(host, port);
		// Only the proxy has to know the address of the host
		final InetSocketAddress address = usedProxy.type() == Proxy.Type.DIRECT ? new InetSocketAddress(host, port) : InetSocketAddress.createUnresolved(host, port);
		if (usedProxy.type() == Proxy.Type.DIRECT && address.isUnresolved()) {
			throw new UnknownHostException(host);
		}
		final Socket socket = new Socket(usedProxy);
		try {
			socket.setSoTimeout(timeoutMillis);
			socket.connect(address, timeoutMillis);
			return socket;
		} catch (final IOException | RuntimeException e) {
			socket.close();
			throw e;
		}
	}

	private static String getMessage(final Exception e) {
		return e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
	}

	private static Map<String, Integer> createLegacyVersions() {
		final Map<String, Integer> versions = new LinkedHashMap<>();
		versions.put("TLSv1.2", 0x0303);
		versions.put("TLSv1.1", 0x0302);
		versions.put("TLSv1", 0x0301);
		return Collections.unmodifiableMap(versions);
	}
}
