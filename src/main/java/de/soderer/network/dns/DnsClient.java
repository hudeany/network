package de.soderer.network.dns;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.PortUnreachableException;
import java.net.Proxy;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Hashtable;
import java.util.List;
import java.util.Properties;

import javax.naming.Context;
import javax.naming.NamingException;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;

import de.soderer.network.NetworkUtilities;
import de.soderer.network.PunycodeCodec;

/**
 * Simple DNS client, which queries single record types directly from a DNS server.
 *
 * <p>
 * Unlike {@link InetAddress} it supports all kinds of records (e.g. MX, TXT, CAA) including their TTL, and it
 * ignores the operating system's "hosts" file and search domains. Queries are sent by UDP and repeated by TCP
 * for large responses. The DNS server has to resolve names recursively, like the servers of a provider or a router do.
 * </p>
 *
 * <p>
 * An instance can be used by multiple threads at the same time.
 * </p>
 */
public class DnsClient {
	/** Default port of DNS servers */
	public static final int DEFAULT_PORT = 53;

	/** Default timeout for a single response */
	public static final int DEFAULT_TIMEOUT_MILLIS = 2000;

	/** Each server is tried again after all servers failed, because UDP packets may get lost */
	private static final int ATTEMPTS_PER_SERVER = 2;

	private static final int MAX_UDP_RESPONSE_SIZE = 4096;

	private static final SecureRandom RANDOM = new SecureRandom();

	private final List<InetSocketAddress> servers;

	private volatile int timeoutMillis = DEFAULT_TIMEOUT_MILLIS;

	/** Index of the server, which answered last. It is asked first, so an unreachable server slows down only the first query. */
	private volatile int preferredServerIndex = 0;

	/**
	 * Creates a client using the DNS servers configured in the operating system.
	 *
	 * @throws IOException
	 *             if no DNS server is configured
	 */
	public DnsClient() throws IOException {
		this(getSystemDnsServers());
	}

	/**
	 * Creates a client using the given DNS servers.
	 *
	 * @param servers
	 *            the DNS servers in the order they should be asked. The next one is used, if a server cannot be reached or refuses to answer
	 * @throws IOException
	 *             if the list is null or empty
	 */
	public DnsClient(final List<InetSocketAddress> servers) throws IOException {
		if (servers == null || servers.isEmpty()) {
			throw new IOException("No DNS server configured");
		}
		this.servers = List.copyOf(servers);
	}

	/**
	 * Returns the DNS servers used by this client.
	 *
	 * @return unmodifiable list of the servers
	 */
	public List<InetSocketAddress> getServers() {
		return servers;
	}

	/**
	 * Returns the timeout for a single response.
	 *
	 * @return timeout in milliseconds
	 */
	public int getTimeoutMillis() {
		return timeoutMillis;
	}

	/**
	 * Sets the timeout for a single response. A query takes longer than that, if servers have to be asked repeatedly.
	 *
	 * @param timeoutMillis
	 *            timeout in milliseconds, at least 1
	 */
	public void setTimeoutMillis(final int timeoutMillis) {
		if (timeoutMillis < 1) {
			throw new IllegalArgumentException("Invalid timeout: " + timeoutMillis);
		}
		this.timeoutMillis = timeoutMillis;
	}

	/**
	 * Sets the timeout for a single response, see {@link #setTimeoutMillis(int)}.
	 *
	 * @param newTimeoutMillis
	 *            timeout in milliseconds, at least 1
	 * @return this client for method chaining
	 */
	public DnsClient withTimeoutMillis(final int newTimeoutMillis) {
		setTimeoutMillis(newTimeoutMillis);
		return this;
	}

	/**
	 * Queries the records of a single type.
	 *
	 * @param name
	 *            the complete name (no search domain is added), may contain non ASCII characters and a trailing dot
	 * @param type
	 *            the record type
	 * @return the response. Check {@link DnsResponse#responseCode()}: a name that does not exist is no exception
	 * @throws IllegalArgumentException
	 *             if the name is not valid
	 * @throws IOException
	 *             if no server sent a usable response
	 */
	public DnsResponse query(final String name, final DnsRecordType type) throws IOException {
		final String asciiName = toAsciiName(name);
		final int firstServerIndex = preferredServerIndex;
		DnsResponse failureResponse = null;
		IOException lastException = null;
		for (int attempt = 0; attempt < ATTEMPTS_PER_SERVER; attempt++) {
			for (int i = 0; i < servers.size(); i++) {
				final int serverIndex = (firstServerIndex + i) % servers.size();
				try {
					final DnsResponse response = queryServer(servers.get(serverIndex), asciiName, type);
					if (response.responseCode() == DnsResponse.NO_ERROR || response.responseCode() == DnsResponse.NAME_ERROR) {
						preferredServerIndex = serverIndex;
						return response;
					}
					// Another server may be able to answer
					failureResponse = response;
				} catch (final IOException e) {
					lastException = e;
				}
			}
			if (failureResponse != null) {
				// The servers are reachable, so asking them the same again is pointless
				return failureResponse;
			}
		}
		throw new IOException("No response from DNS server " + formatServers() + (lastException == null ? "" : ": " + getErrorText(lastException)), lastException);
	}

	private static String getErrorText(final IOException exception) {
		if (exception instanceof PortUnreachableException) {
			// Has no message of its own
			return "No DNS service on this host";
		} else {
			return exception.getMessage() == null ? exception.getClass().getSimpleName() : exception.getMessage();
		}
	}

	private String formatServers() {
		final List<String> serverTexts = new ArrayList<>();
		for (final InetSocketAddress server : servers) {
			serverTexts.add(formatServer(server));
		}
		return String.join(", ", serverTexts);
	}

	/**
	 * Formats the address of a DNS server for display.
	 *
	 * @param server
	 *            the server
	 * @return the IP address, followed by the port only if it is not the default one
	 */
	public static String formatServer(final InetSocketAddress server) {
		final InetAddress address = server.getAddress();
		final String host = address == null ? server.getHostString() : DnsMessage.formatIpAddress(address.getAddress());
		if (server.getPort() == DEFAULT_PORT) {
			return host;
		} else {
			return (host.contains(":") ? "[" + host + "]" : host) + ":" + server.getPort();
		}
	}

	private static String toAsciiName(final String name) {
		if (NetworkUtilities.isBlank(name)) {
			throw new IllegalArgumentException("Missing DNS name");
		}
		String asciiName = PunycodeCodec.encodeDomainName(name.trim());
		if (asciiName.length() > 1 && asciiName.endsWith(".")) {
			asciiName = asciiName.substring(0, asciiName.length() - 1);
		}
		return asciiName;
	}

	private DnsResponse queryServer(final InetSocketAddress server, final String name, final DnsRecordType type) throws IOException {
		DnsResponse response = exchange(server, DnsMessage.createQuery(RANDOM.nextInt(0x10000), name, type, true));
		if (response.responseCode() == DnsResponse.FORMAT_ERROR || response.responseCode() == DnsResponse.NOT_IMPLEMENTED) {
			// Old servers and some routers do not understand the EDNS extension
			response = exchange(server, DnsMessage.createQuery(RANDOM.nextInt(0x10000), name, type, false));
		}
		return response;
	}

	private DnsResponse exchange(final InetSocketAddress server, final byte[] query) throws IOException {
		byte[] response = exchangeByUdp(server, query);
		if (DnsMessage.isTruncated(response)) {
			response = exchangeByTcp(server, query);
		}
		return DnsMessage.parseResponse(response, server);
	}

	private byte[] exchangeByUdp(final InetSocketAddress server, final byte[] query) throws IOException {
		// A new socket for each query uses a random local port, which makes forging responses harder
		try (DatagramSocket socket = new DatagramSocket()) {
			// Only packets of this server are received by a connected socket
			socket.connect(server);
			socket.send(new DatagramPacket(query, query.length));

			final long deadline = System.nanoTime() + timeoutMillis * 1_000_000L;
			final byte[] buffer = new byte[MAX_UDP_RESPONSE_SIZE];
			while (true) {
				final long remainingMillis = (deadline - System.nanoTime()) / 1_000_000L;
				if (remainingMillis <= 0) {
					throw new SocketTimeoutException("Timeout after " + timeoutMillis + " ms");
				}
				socket.setSoTimeout((int) remainingMillis);
				final DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
				try {
					socket.receive(packet);
				} catch (@SuppressWarnings("unused") final SocketTimeoutException e) {
					throw new SocketTimeoutException("Timeout after " + timeoutMillis + " ms");
				}
				final byte[] response = Arrays.copyOf(buffer, packet.getLength());
				if (DnsMessage.isResponseTo(response, query)) {
					return response;
				}
				// Packet does not belong to this query, keep waiting for the right one
			}
		}
	}

	private byte[] exchangeByTcp(final InetSocketAddress server, final byte[] query) throws IOException {
		try (Socket socket = new Socket(Proxy.NO_PROXY)) {
			socket.connect(server, timeoutMillis);
			socket.setSoTimeout(timeoutMillis);

			// Length and message in a single packet, because some servers do not support separate ones
			final byte[] packet = new byte[query.length + 2];
			packet[0] = (byte) (query.length >> 8);
			packet[1] = (byte) query.length;
			System.arraycopy(query, 0, packet, 2, query.length);
			final OutputStream outputStream = socket.getOutputStream();
			outputStream.write(packet);
			outputStream.flush();

			final DataInputStream inputStream = new DataInputStream(socket.getInputStream());
			final byte[] response = new byte[inputStream.readUnsignedShort()];
			inputStream.readFully(response);
			if (!DnsMessage.isResponseTo(response, query)) {
				throw new IOException("Unexpected response by TCP");
			}
			return response;
		}
	}

	/**
	 * Determines the DNS servers configured in the operating system.
	 *
	 * @return the DNS servers, empty if none could be determined
	 */
	public static List<InetSocketAddress> getSystemDnsServers() {
		// The JDK has no public API for the configured DNS servers, but its JNDI DNS provider reports them as provider URL
		final Hashtable<String, String> environment = new Hashtable<>();
		environment.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.dns.DnsContextFactory");
		environment.put(Context.PROVIDER_URL, "dns://");
		try {
			final DirContext context = new InitialDirContext(environment);
			try {
				final Properties contextEnvironment = new Properties();
				contextEnvironment.putAll(context.getEnvironment());
				return parseProviderUrls(contextEnvironment.getProperty(Context.PROVIDER_URL));
			} finally {
				context.close();
			}
		} catch (@SuppressWarnings("unused") final NamingException e) {
			return new ArrayList<>();
		}
	}

	/**
	 * Parses a blank separated list like "dns://192.168.0.1 dns://[fe80::1%eth0]:53/.".
	 */
	static List<InetSocketAddress> parseProviderUrls(final String providerUrls) {
		final List<InetSocketAddress> result = new ArrayList<>();
		if (providerUrls != null) {
			for (final String providerUrl : providerUrls.trim().split("\\s+")) {
				String host = providerUrl.replaceFirst("^dns:/*", "").replaceFirst("/.*$", "");
				int port = DEFAULT_PORT;
				final int portSeparatorIndex = host.lastIndexOf(':');
				if (host.startsWith("[") ? host.indexOf("]:") > 0 : portSeparatorIndex >= 0 && host.indexOf(':') == portSeparatorIndex) {
					try {
						port = Integer.parseInt(host.substring(portSeparatorIndex + 1));
					} catch (@SuppressWarnings("unused") final NumberFormatException e) {
						continue;
					}
					host = host.substring(0, portSeparatorIndex);
				}
				host = host.replaceAll("[\\[\\]]", "");
				if (!host.isEmpty() && port > 0 && port <= 65535) {
					try {
						result.add(new InetSocketAddress(InetAddress.getByName(host), port));
					} catch (@SuppressWarnings("unused") final UnknownHostException e) {
						// Not usable, e.g. an IPv6 address with the zone id of an inactive network interface
					}
				}
			}
		}
		return result;
	}
}