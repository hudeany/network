package de.soderer.network.dns;

/**
 * The DNS resolver at the end of the forwarding chain, determined by {@link DnsResolverFinder}.
 *
 * @param ipAddress
 *            the IP address the resolver uses to query the name servers of the internet. It may differ from the address
 *            the resolver is reached by, and big providers use many of them alternately
 * @param hostName
 *            the name of the IP address (reverse lookup), or null if there is none
 */
public record DnsResolver(String ipAddress, String hostName) {
}
