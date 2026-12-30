package de.soderer.network.dns;

import java.net.InetSocketAddress;
import java.util.List;
import java.util.Map;

/**
 * All DNS information about a host, collected by {@link DnsInformationCollector}.
 *
 * @param host
 *            the host name or IP address contained in the requested URL
 * @param queriedName
 *            the name or IP address used for the DNS queries. Differs from the host for non ASCII names ("xn--" notation)
 *            and for short names of the local network, which were completed by a search domain
 * @param dnsServers
 *            the DNS servers used
 * @param answeringDnsServer
 *            the one of these DNS servers, which answered the first query, or null if none did
 * @param finalResolver
 *            the resolver the DNS server forwards the queries to. Null if it could not be determined or was not requested, see
 *            {@link DnsInformationCollector#setFinalResolverDetection(boolean)}
 * @param systemAddresses
 *            the IP addresses the operating system determines for the host. They may differ from the DNS records, e.g. because
 *            of an entry in the "hosts" file. Empty if the operating system cannot resolve the host
 * @param sections
 *            the results of the DNS queries, empty if no DNS server answered
 * @param authenticated
 *            true, if the DNS server reports the addresses of the host to be validated by DNSSEC and the zone is signed
 * @param errorMessage
 *            description of the problem if no DNS server answered, otherwise null
 * @param durationMillis
 *            duration of all queries in milliseconds
 */
public record DnsInformation(String host, String queriedName, List<InetSocketAddress> dnsServers, InetSocketAddress answeringDnsServer, DnsResolver finalResolver, List<String> systemAddresses, List<Section> sections, boolean authenticated, String errorMessage, long durationMillis) {
	/**
	 * Kind of a {@link Section}.
	 */
	public enum SectionType {
		/** Records of the host itself */
		HOST,
		/** Records of the zone the host belongs to, e.g. "example.com" for "www.example.com" */
		ZONE,
		/** Mail policies of the zone (DMARC, MTA-STS, TLS reporting) */
		MAIL_POLICIES,
		/** Names of the IP addresses of the host */
		REVERSE
	}

	/**
	 * Results of queries belonging together.
	 *
	 * @param type
	 *            kind of the section
	 * @param name
	 *            the queried host or zone
	 * @param nonExistent
	 *            true, if the DNS server reports that the name does not exist (NXDOMAIN)
	 * @param records
	 *            the records found
	 * @param emptyQueries
	 *            description of the queries without result, e.g. "MX" or "TXT _dmarc.example.com"
	 * @param failedQueries
	 *            failure reason by description of the queries, which could not be answered, e.g. "SERVFAIL"
	 */
	public record Section(SectionType type, String name, boolean nonExistent, List<DnsRecord> records, List<String> emptyQueries, Map<String, String> failedQueries) {
	}

	/**
	 * Returns the first IP address of the host.
	 *
	 * @return the address used by the operating system, otherwise the first one of the DNS records, or null if there is none
	 */
	public String getFirstIpAddress() {
		if (!systemAddresses.isEmpty()) {
			return systemAddresses.get(0);
		}
		for (final Section section : sections) {
			if (section.type() == SectionType.HOST) {
				for (final DnsRecord dnsRecord : section.records()) {
					if (dnsRecord.getType() == DnsRecordType.A || dnsRecord.getType() == DnsRecordType.AAAA) {
						return dnsRecord.value();
					}
				}
			}
		}
		return null;
	}

	/**
	 * Checks whether anything was found out about the host.
	 *
	 * @return true, if the operating system can resolve the host or DNS records of the host or its IP address exist
	 */
	public boolean isHostFound() {
		if (!systemAddresses.isEmpty() && errorMessage == null) {
			return true;
		}
		for (final Section section : sections) {
			if (section.type() != SectionType.ZONE && section.type() != SectionType.MAIL_POLICIES && !section.records().isEmpty()) {
				return true;
			}
		}
		return false;
	}
}
