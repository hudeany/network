package de.soderer.network.dkim;

import java.net.InetSocketAddress;
import java.util.List;
import java.util.Map;

/**
 * Result of a search for the DKIM keys of a domain by {@link DkimKeyClient}.
 *
 * @param domain
 *            the searched domain
 * @param dnsServers
 *            the DNS servers used
 * @param keys
 *            the keys found. There may be more, if they use selectors not contained in the searched ones
 * @param searchedSelectors
 *            all selectors, which were looked up
 * @param failedSelectors
 *            failure reason by selector of the queries, which could not be answered, e.g. "SERVFAIL"
 * @param wildcardRecordText
 *            DKIM record which the domain returns for every selector without own record, null if there is none.
 *            Often used to declare that a domain never sends emails
 * @param noKeysExist
 *            true, if the DNS server reports that there is no name at all below "_domainkey.domain", so the domain
 *            has no DKIM keys. False does not prove that there are any
 * @param durationMillis
 *            duration of all queries in milliseconds
 */
public record DkimSearchResult(String domain, List<InetSocketAddress> dnsServers, List<DkimKey> keys, List<String> searchedSelectors, Map<String, String> failedSelectors, String wildcardRecordText, boolean noKeysExist, long durationMillis) {
}
