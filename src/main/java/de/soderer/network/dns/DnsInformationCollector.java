package de.soderer.network.dns;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.regex.Pattern;

import de.soderer.network.NetworkUtilities;
import de.soderer.network.PunycodeCodec;
import de.soderer.network.dns.DnsInformation.Section;
import de.soderer.network.dns.DnsInformation.SectionType;

/**
 * Collects all DNS information about the host of a URL: its records of all common types, the records of its
 * zone, the mail policies of the zone and the names of its IP addresses (reverse lookup).
 *
 * <p>
 * DNS has no reliable query for "everything": most servers refuse the query type ANY (RFC 8482), so all known
 * types are queried separately. Entries below other names, like further subdomains or DKIM keys, cannot be found
 * without knowing their names.
 * </p>
 */
public class DnsInformationCollector {
	private static final List<DnsRecordType> HOST_TYPES = List.of(
			DnsRecordType.CNAME, DnsRecordType.DNAME, DnsRecordType.A, DnsRecordType.AAAA, DnsRecordType.HTTPS, DnsRecordType.SVCB,
			DnsRecordType.NS, DnsRecordType.SOA, DnsRecordType.MX, DnsRecordType.TXT, DnsRecordType.CAA, DnsRecordType.SRV, DnsRecordType.NAPTR,
			DnsRecordType.SSHFP, DnsRecordType.LOC, DnsRecordType.HINFO, DnsRecordType.DS, DnsRecordType.DNSKEY);

	private static final List<DnsRecordType> ZONE_TYPES = List.of(
			DnsRecordType.NS, DnsRecordType.SOA, DnsRecordType.A, DnsRecordType.AAAA, DnsRecordType.HTTPS, DnsRecordType.MX, DnsRecordType.TXT,
			DnsRecordType.CAA, DnsRecordType.DS, DnsRecordType.DNSKEY);

	private static final List<String> MAIL_POLICY_NAMES = List.of("_dmarc", "_mta-sts", "_smtp._tls");

	/** ASCII name as used in URLs, additionally allows the underscore of service names */
	private static final Pattern HOST_NAME_PATTERN = Pattern.compile("[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(\\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*");
	private static final int MAX_HOST_NAME_LENGTH = 253;

	private static final int PARALLEL_QUERIES = 8;

	private static final int DEFAULT_TLS_PORT = 443;

	/** The detection of the final resolver is only additional information, so it must not delay the result for long */
	private static final int MAX_RESOLVER_TIMEOUT_MILLIS = 1000;

	private final DnsClient dnsClient;

	private volatile boolean finalResolverDetection = false;

	/**
	 * Host and port of a URL.
	 *
	 * @param host
	 *            host name or IP address (IPv6 without brackets)
	 * @param port
	 *            the port, -1 if the URL contains none
	 */
	record HostAndPort(String host, int port) {
	}

	/** Single query with its description for the result */
	private record Query(String name, DnsRecordType type, String description) {
	}

	/**
	 * Creates a collector using the DNS servers configured in the operating system.
	 *
	 * @throws IOException
	 *             if no DNS server is configured
	 */
	public DnsInformationCollector() throws IOException {
		this(new DnsClient());
	}

	/**
	 * Creates a collector using the given DNS client.
	 *
	 * @param dnsClient
	 *            the DNS client
	 */
	public DnsInformationCollector(final DnsClient dnsClient) {
		this.dnsClient = dnsClient;
	}

	/**
	 * Returns whether the resolver behind the configured DNS server is determined.
	 *
	 * @return true, if it is determined
	 */
	public boolean isFinalResolverDetection() {
		return finalResolverDetection;
	}

	/**
	 * Sets whether the resolver behind the configured DNS server is determined, see {@link DnsResolverFinder}. This is
	 * switched off by default, because it sends additional queries to name servers of Akamai or Google.
	 *
	 * @param finalResolverDetection
	 *            true to determine the resolver
	 */
	public void setFinalResolverDetection(final boolean finalResolverDetection) {
		this.finalResolverDetection = finalResolverDetection;
	}

	/**
	 * Sets whether the resolver behind the configured DNS server is determined, see {@link #setFinalResolverDetection(boolean)}.
	 *
	 * @param newFinalResolverDetection
	 *            true to determine the resolver
	 * @return this collector for method chaining
	 */
	public DnsInformationCollector withFinalResolverDetection(final boolean newFinalResolverDetection) {
		setFinalResolverDetection(newFinalResolverDetection);
		return this;
	}

	/**
	 * Collects the DNS information. This takes up to some seconds, so it should not be called in a GUI thread.
	 *
	 * @param urlOrHost
	 *            a URL, or only a host name or IP address, optionally with port
	 * @return the information. If no DNS server answered, it contains an error message and the addresses known by the operating system
	 * @throws IllegalArgumentException
	 *             if the text contains no valid host
	 * @throws InterruptedException
	 *             if the current thread is interrupted while waiting for the responses
	 */
	public DnsInformation collect(final String urlOrHost) throws InterruptedException {
		final long start = System.nanoTime();
		final HostAndPort hostAndPort = parseHostAndPort(urlOrHost);
		final String host = hostAndPort.host();
		final boolean isIpAddress = isIpAddress(host);

		final List<String> systemAddresses = new ArrayList<>();
		final Set<String> ipAddresses = new LinkedHashSet<>();
		String queriedName = isIpAddress ? host : PunycodeCodec.encodeDomainName(host);
		try {
			final InetAddress[] inetAddresses = InetAddress.getAllByName(queriedName);
			for (final InetAddress inetAddress : inetAddresses) {
				final String address = DnsMessage.formatIpAddress(inetAddress.getAddress());
				if (ipAddresses.add(address) && !isIpAddress) {
					systemAddresses.add(address);
				}
			}
			if (!isIpAddress && !queriedName.contains(".")) {
				queriedName = completeShortName(queriedName, inetAddresses[0].getCanonicalHostName());
			}
		} catch (@SuppressWarnings("unused") final UnknownHostException e) {
			// Not an error: the host may be unknown to the operating system, but still have DNS records
		}

		final List<Section> sections = new ArrayList<>();
		boolean authenticated = false;
		String errorMessage = null;
		InetSocketAddress answeringDnsServer = null;
		DnsResolver finalResolver = null;
		final ExecutorService executorService = Executors.newFixedThreadPool(PARALLEL_QUERIES, runnable -> {
			final Thread thread = new Thread(runnable, "DnsInformationCollector");
			thread.setDaemon(true);
			return thread;
		});
		try {
			Future<DnsResolver> finalResolverFuture = null;
			if (!isIpAddress) {
				// Also checks whether a DNS server is reachable at all, before many queries run into their timeouts
				final String zone = determineZone(queriedName);
				final DnsResponse addressResponse = dnsClient.query(queriedName, DnsRecordType.A);
				authenticated = addressResponse.authenticated();
				answeringDnsServer = addressResponse.server();
				finalResolverFuture = startFinalResolverDetection(executorService, answeringDnsServer);

				final List<Query> hostQueries = createQueries(queriedName, HOST_TYPES);
				hostQueries.add(createServiceQuery("_" + (hostAndPort.port() > 0 ? hostAndPort.port() : DEFAULT_TLS_PORT) + "._tcp." + queriedName, DnsRecordType.TLSA));
				final Section hostSection = executeQueries(executorService, SectionType.HOST, queriedName, hostQueries);
				sections.add(hostSection);
				for (final DnsRecord dnsRecord : hostSection.records()) {
					if (dnsRecord.getType() == DnsRecordType.A || dnsRecord.getType() == DnsRecordType.AAAA) {
						ipAddresses.add(dnsRecord.value());
					}
				}

				if (zone != null) {
					if (!zone.equalsIgnoreCase(queriedName)) {
						sections.add(executeQueries(executorService, SectionType.ZONE, zone, createQueries(zone, ZONE_TYPES)));
					}
					final List<Query> mailPolicyQueries = new ArrayList<>();
					for (final String mailPolicyName : MAIL_POLICY_NAMES) {
						mailPolicyQueries.add(createServiceQuery(mailPolicyName + "." + zone, DnsRecordType.TXT));
					}
					sections.add(executeQueries(executorService, SectionType.MAIL_POLICIES, zone, mailPolicyQueries));
				}

				// Some simple servers just copy the DNSSEC flag of the query into the response, but data of a zone without keys cannot be validated
				authenticated = authenticated && sections.stream().flatMap(section -> section.records().stream()).anyMatch(dnsRecord -> dnsRecord.getType() == DnsRecordType.DNSKEY);
			}

			if (!ipAddresses.isEmpty()) {
				if (isIpAddress) {
					// Fails fast if no DNS server is reachable, like determineZone() above
					answeringDnsServer = dnsClient.query(getReverseName(host), DnsRecordType.PTR).server();
					finalResolverFuture = startFinalResolverDetection(executorService, answeringDnsServer);
				}
				final List<Query> reverseQueries = new ArrayList<>();
				for (final String ipAddress : ipAddresses) {
					reverseQueries.add(new Query(getReverseName(ipAddress), DnsRecordType.PTR, DnsRecordType.PTR + " " + ipAddress));
				}
				sections.add(executeQueries(executorService, SectionType.REVERSE, queriedName, reverseQueries));
			}

			if (finalResolverFuture != null) {
				try {
					finalResolver = finalResolverFuture.get();
				} catch (@SuppressWarnings("unused") final ExecutionException e) {
					// Only additional information, which must not prevent the result of all other queries
				}
			}
		} catch (final IOException e) {
			errorMessage = e.getMessage();
		} finally {
			executorService.shutdownNow();
		}

		return new DnsInformation(host, queriedName, dnsClient.getServers(), answeringDnsServer, finalResolver, List.copyOf(systemAddresses), List.copyOf(sections), authenticated, errorMessage, (System.nanoTime() - start) / 1_000_000L);
	}

	/**
	 * Determines the resolver in parallel to the other queries. Only the given server is asked, because the others may
	 * forward to different resolvers.
	 */
	private Future<DnsResolver> startFinalResolverDetection(final ExecutorService executorService, final InetSocketAddress dnsServer) throws IOException {
		if (!finalResolverDetection) {
			return null;
		}
		final DnsClient resolverClient = new DnsClient(List.of(dnsServer)).withTimeoutMillis(Math.min(dnsClient.getTimeoutMillis(), MAX_RESOLVER_TIMEOUT_MILLIS));
		return executorService.submit(() -> new DnsResolverFinder(resolverClient).find());
	}

	/**
	 * Completes a short host name of the local network ("server1") by the search domain of the operating system
	 * ("server1.example.lan"), because a DNS server only knows complete names.
	 */
	static String completeShortName(final String shortName, final String canonicalName) {
		return canonicalName.toLowerCase(Locale.ROOT).startsWith(shortName.toLowerCase(Locale.ROOT) + ".") ? canonicalName : shortName;
	}

	private static List<Query> createQueries(final String name, final List<DnsRecordType> types) {
		final List<Query> queries = new ArrayList<>();
		for (final DnsRecordType type : types) {
			queries.add(new Query(name, type, type.name()));
		}
		return queries;
	}

	private static Query createServiceQuery(final String name, final DnsRecordType type) {
		return new Query(name, type, type.name() + " " + name);
	}

	/**
	 * Determines the zone a name belongs to.
	 *
	 * @return the name of the zone, or null if it is only a top level domain (e.g. because the domain does not exist)
	 */
	private String determineZone(final String name) throws IOException {
		String currentName = name;
		while (true) {
			final DnsResponse response = dnsClient.query(currentName, DnsRecordType.SOA);
			boolean isAlias = false;
			for (final DnsRecord dnsRecord : response.answers()) {
				if (dnsRecord.getType() == DnsRecordType.SOA && dnsRecord.name().equalsIgnoreCase(currentName)) {
					return toZone(dnsRecord.name(), name);
				} else if (dnsRecord.getType() == DnsRecordType.CNAME) {
					isAlias = true;
				}
			}
			// The authority section of an alias describes the zone of its target, not the one of the alias
			if (!isAlias) {
				for (final DnsRecord dnsRecord : response.authorities()) {
					if (dnsRecord.getType() == DnsRecordType.SOA && currentName.toLowerCase(Locale.ROOT).endsWith("." + dnsRecord.name().toLowerCase(Locale.ROOT))) {
						return toZone(dnsRecord.name(), name);
					}
				}
			}
			final int separatorIndex = currentName.indexOf('.');
			if (separatorIndex < 0) {
				return null;
			}
			currentName = currentName.substring(separatorIndex + 1);
		}
	}

	private static String toZone(final String zoneName, final String requestedName) {
		return zoneName.contains(".") || zoneName.equalsIgnoreCase(requestedName) ? zoneName : null;
	}

	private Section executeQueries(final ExecutorService executorService, final SectionType sectionType, final String sectionName, final List<Query> queries) throws InterruptedException {
		final Map<Query, Future<DnsResponse>> futures = new LinkedHashMap<>();
		for (final Query query : queries) {
			futures.put(query, executorService.submit(() -> dnsClient.query(query.name(), query.type())));
		}

		final List<DnsRecord> records = new ArrayList<>();
		final List<String> emptyQueries = new ArrayList<>();
		final Map<String, String> failedQueries = new LinkedHashMap<>();
		boolean nonExistent = false;
		for (final Map.Entry<Query, Future<DnsResponse>> entry : futures.entrySet()) {
			final Query query = entry.getKey();
			try {
				final DnsResponse response = entry.getValue().get();
				if (response.responseCode() == DnsResponse.NAME_ERROR && response.answers().isEmpty() && query.name().equalsIgnoreCase(sectionName)) {
					nonExistent = true;
				}

				boolean typeFound = false;
				for (final DnsRecord dnsRecord : response.answers()) {
					typeFound |= dnsRecord.getType() == query.type();
					// Signatures are of no use for the reader, and the aliases are part of every single response
					if (dnsRecord.getType() != DnsRecordType.RRSIG && records.stream().noneMatch(dnsRecord::hasSameContent)) {
						records.add(dnsRecord);
					}
				}

				if (response.responseCode() != DnsResponse.NO_ERROR && response.responseCode() != DnsResponse.NAME_ERROR) {
					failedQueries.put(query.description(), response.getResponseCodeName());
				} else if (!typeFound) {
					emptyQueries.add(query.description());
				}
			} catch (final ExecutionException e) {
				failedQueries.put(query.description(), e.getCause().getMessage());
			}
		}
		return new Section(sectionType, sectionName, nonExistent, List.copyOf(records), List.copyOf(emptyQueries), Collections.unmodifiableMap(failedQueries));
	}

	private static boolean isIpAddress(final String host) {
		return NetworkUtilities.isValidIpV4(host) || NetworkUtilities.isValidIpV6(host);
	}

	/**
	 * Returns the DNS name for the reverse lookup of an IP address.
	 *
	 * @param ipAddress
	 *            IPv4 or IPv6 address
	 * @return e.g. "1.0.168.192.in-addr.arpa" for "192.168.0.1", or the corresponding name below "ip6.arpa"
	 * @throws IllegalArgumentException
	 *             if the text is no IP address
	 */
	public static String getReverseName(final String ipAddress) {
		if (ipAddress == null || !isIpAddress(ipAddress)) {
			throw new IllegalArgumentException("Invalid IP address: '" + ipAddress + "'");
		}
		final byte[] address;
		try {
			// No DNS lookup, because the text is an IP address. The zone id of link local addresses is no part of the address
			address = InetAddress.getByName(ipAddress.replaceFirst("%.*$", "")).getAddress();
		} catch (final UnknownHostException e) {
			throw new IllegalArgumentException("Invalid IP address: '" + ipAddress + "'", e);
		}

		final StringBuilder reverseName = new StringBuilder();
		for (int i = address.length - 1; i >= 0; i--) {
			final int value = address[i] & 0xFF;
			if (address.length == 4) {
				reverseName.append(value).append('.');
			} else {
				reverseName.append(Integer.toHexString(value & 0x0F)).append('.').append(Integer.toHexString(value >> 4)).append('.');
			}
		}
		return reverseName.append(address.length == 4 ? "in-addr.arpa" : "ip6.arpa").toString();
	}

	/**
	 * Extracts the host of a URL. More tolerant than {@link java.net.URI}, which rejects blanks in the path and
	 * does not accept host names with underscores or non ASCII characters.
	 *
	 * @param urlOrHost
	 *            a URL, or only a host name or IP address, optionally with port. For an email address the domain is returned
	 * @return host name or IP address (IPv6 without brackets)
	 * @throws IllegalArgumentException
	 *             if there is no valid host
	 */
	public static String getHost(final String urlOrHost) {
		return parseHostAndPort(urlOrHost).host();
	}

	/**
	 * Extracts the port of a URL.
	 *
	 * @param urlOrHost
	 *            a URL, or only a host name or IP address, optionally with port
	 * @return the port, -1 if none is contained
	 * @throws IllegalArgumentException
	 *             if there is no valid host
	 */
	public static int getPort(final String urlOrHost) {
		return parseHostAndPort(urlOrHost).port();
	}

	/**
	 * Extracts host and port of a URL. More tolerant than {@link java.net.URI}, which rejects blanks in the
	 * path and does not accept host names with underscores or non ASCII characters.
	 *
	 * @throws IllegalArgumentException
	 *             if there is no valid host
	 */
	static HostAndPort parseHostAndPort(final String urlOrHost) {
		String remaining = urlOrHost == null ? "" : urlOrHost.trim();
		int port = -1;
		// Anchored, because a parameter may also contain a URL
		remaining = remaining.replaceFirst("^[A-Za-z][A-Za-z0-9+.-]*://", "");
		remaining = remaining.replaceFirst("(?s)[/?#\\\\].*$", "");
		remaining = remaining.substring(remaining.lastIndexOf('@') + 1);

		String host = remaining;
		String portText = "";
		if (remaining.startsWith("[")) {
			final int bracketEnd = remaining.indexOf(']');
			if (bracketEnd < 0) {
				throw createInvalidHostException(urlOrHost);
			}
			host = remaining.substring(1, bracketEnd);
			portText = remaining.substring(bracketEnd + 1);
		} else if (remaining.indexOf(':') >= 0 && remaining.indexOf(':') == remaining.lastIndexOf(':')) {
			// More than one colon is an IPv6 address without brackets
			host = remaining.substring(0, remaining.indexOf(':'));
			portText = remaining.substring(remaining.indexOf(':'));
		}
		if (portText.matches(":\\d{1,5}")) {
			port = Integer.parseInt(portText.substring(1));
		} else if (!portText.isEmpty() && !":".equals(portText)) {
			throw createInvalidHostException(urlOrHost);
		}

		if (!isIpAddress(host)) {
			if (host.endsWith(".")) {
				host = host.substring(0, host.length() - 1);
			}
			String asciiHost;
			try {
				asciiHost = PunycodeCodec.encodeDomainName(host);
			} catch (@SuppressWarnings("unused") final IllegalArgumentException e) {
				throw createInvalidHostException(urlOrHost);
			}
			if (asciiHost.length() > MAX_HOST_NAME_LENGTH || !HOST_NAME_PATTERN.matcher(asciiHost).matches()) {
				throw createInvalidHostException(urlOrHost);
			}
		}
		return new HostAndPort(host, port);
	}

	private static IllegalArgumentException createInvalidHostException(final String urlOrHost) {
		return new IllegalArgumentException("No valid host in '" + urlOrHost + "'");
	}
}
