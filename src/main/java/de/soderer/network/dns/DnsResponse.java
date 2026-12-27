package de.soderer.network.dns;

import java.net.InetSocketAddress;
import java.util.List;

/**
 * Response of a DNS server to a single query of {@link DnsClient}.
 *
 * @param server
 *            the DNS server, which sent this response
 * @param responseCode
 *            DNS response code, see {@link #getResponseCodeName()}
 * @param authoritative
 *            true, if the server is responsible for the zone itself and did not answer on behalf of another server
 * @param authenticated
 *            true, if the server reports to have validated the data by DNSSEC. This information is only as
 *            trustworthy as the server and the network path to it.
 * @param answers
 *            the requested records, including the aliases (CNAME) leading to them
 * @param authorities
 *            records about the responsible zone, e.g. its SOA record if there is no answer
 */
public record DnsResponse(InetSocketAddress server, int responseCode, boolean authoritative, boolean authenticated, List<DnsRecord> answers, List<DnsRecord> authorities) {
	/** Response code: no error (also used if the name exists, but has no records of the requested type) */
	public static final int NO_ERROR = 0;
	/** Response code: the server did not understand the query */
	public static final int FORMAT_ERROR = 1;
	/** Response code: the server failed to answer, e.g. because of invalid DNSSEC signatures or unreachable name servers */
	public static final int SERVER_FAILURE = 2;
	/** Response code: the name does not exist */
	public static final int NAME_ERROR = 3;
	/** Response code: the server does not support this kind of query */
	public static final int NOT_IMPLEMENTED = 4;
	/** Response code: the server refuses to answer */
	public static final int REFUSED = 5;

	/**
	 * Returns the usual short name of the response code.
	 *
	 * @return e.g. "NOERROR", "NXDOMAIN" or "SERVFAIL", for rare codes e.g. "RCODE9"
	 */
	public String getResponseCodeName() {
		switch (responseCode) {
			case NO_ERROR:
				return "NOERROR";
			case FORMAT_ERROR:
				return "FORMERR";
			case SERVER_FAILURE:
				return "SERVFAIL";
			case NAME_ERROR:
				return "NXDOMAIN";
			case NOT_IMPLEMENTED:
				return "NOTIMP";
			case REFUSED:
				return "REFUSED";
			default:
				return "RCODE" + responseCode;
		}
	}
}
