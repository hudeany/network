package de.soderer.network.dns;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;

import de.soderer.network.NetworkUtilities;

/**
 * Determines the DNS resolver, which finally queries the name servers of the internet.
 *
 * <p>
 * The configured DNS server is often only a router, which forwards all queries to the DNS server of the provider. A DNS
 * response does not contain any information about this chain. But there are special names, whose name servers answer with
 * the IP address they were queried from, which is the one of the last resolver in the chain.
 * </p>
 *
 * <p>
 * This sends queries to the name servers of Akamai, and to those of Google if the former gives no result. They only
 * contain the fixed special names.
 * </p>
 */
public class DnsResolverFinder {
	/** Special name of Akamai, which has the IP address of the resolver as A record */
	static final String AKAMAI_NAME = "whoami.akamai.net";

	/** Special name of Google, which has the IP address of the resolver as TXT record */
	static final String GOOGLE_NAME = "o-o.myaddr.l.google.com";

	private final DnsClient dnsClient;

	/**
	 * Creates a finder using the given DNS client.
	 *
	 * @param dnsClient
	 *            the DNS client. It should use only a single DNS server, because each one may forward to another resolver
	 */
	public DnsResolverFinder(final DnsClient dnsClient) {
		this.dnsClient = dnsClient;
	}

	/**
	 * Determines the resolver.
	 *
	 * @return the resolver, or null if it cannot be determined, e.g. because names of the internet are not resolved within a company network
	 */
	public DnsResolver find() {
		String ipAddress = queryIpAddress(AKAMAI_NAME, DnsRecordType.A);
		if (ipAddress == null) {
			ipAddress = queryIpAddress(GOOGLE_NAME, DnsRecordType.TXT);
		}
		return ipAddress == null ? null : new DnsResolver(ipAddress, queryHostName(ipAddress));
	}

	private String queryIpAddress(final String name, final DnsRecordType type) {
		for (final DnsRecord dnsRecord : queryRecords(name, type)) {
			// Google adds a second text with the network of the client, if the resolver passes it on (EDNS client subnet)
			final String text = dnsRecord.getText();
			if (isPublicIpAddress(text)) {
				return text;
			}
		}
		return null;
	}

	private String queryHostName(final String ipAddress) {
		final List<DnsRecord> records = queryRecords(DnsInformationCollector.getReverseName(ipAddress), DnsRecordType.PTR);
		return records.isEmpty() ? null : records.get(0).value();
	}

	private List<DnsRecord> queryRecords(final String name, final DnsRecordType type) {
		try {
			return dnsClient.query(name, type).answers().stream().filter(dnsRecord -> dnsRecord.getType() == type).toList();
		} catch (@SuppressWarnings("unused") final IOException e) {
			// Only additional information, so the reason does not matter
			return List.of();
		}
	}

	/**
	 * Checks for an address, which can be the one of a resolver in the internet. DNS filters answer blocked names with
	 * addresses like "0.0.0.0" or the one of a local web server.
	 */
	static boolean isPublicIpAddress(final String text) {
		if (!NetworkUtilities.isValidIpV4(text) && !NetworkUtilities.isValidIpV6(text)) {
			return false;
		}
		try {
			// No DNS lookup, because the text is an IP address
			final InetAddress address = InetAddress.getByName(text);
			final byte[] bytes = address.getAddress();
			final boolean isUniqueLocalIpV6 = bytes.length == 16 && (bytes[0] & 0xFE) == 0xFC;
			return !address.isAnyLocalAddress() && !address.isLoopbackAddress() && !address.isLinkLocalAddress() && !address.isSiteLocalAddress()
					&& !address.isMulticastAddress() && !isUniqueLocalIpV6;
		} catch (@SuppressWarnings("unused") final UnknownHostException e) {
			return false;
		}
	}
}
