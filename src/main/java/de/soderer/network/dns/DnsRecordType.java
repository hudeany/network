package de.soderer.network.dns;

/**
 * DNS resource record types, which can be queried by {@link DnsClient}.
 *
 * <p>
 * A response may also contain records of other types. Those are represented by {@link DnsRecord} with their
 * numeric type code only.
 * </p>
 */
public enum DnsRecordType {
	/** IPv4 address */
	A(1),
	/** Name server of a zone */
	NS(2),
	/** Alias for another name */
	CNAME(5),
	/** Start of authority: primary name server, contact and timers of a zone */
	SOA(6),
	/** Name of an IP address (reverse lookup) */
	PTR(12),
	/** CPU and operating system of a host */
	HINFO(13),
	/** Mail server of a domain */
	MX(15),
	/** Text, e.g. SPF, DMARC, DKIM or domain verification entries */
	TXT(16),
	/** IPv6 address */
	AAAA(28),
	/** Geographical location */
	LOC(29),
	/** Host and port of a service */
	SRV(33),
	/** Rewriting rule, e.g. for SIP */
	NAPTR(35),
	/** Alias for a whole subtree of names */
	DNAME(39),
	/** DNSSEC: digest of the key of a signed zone, stored in the parent zone */
	DS(43),
	/** SSH host key fingerprint */
	SSHFP(44),
	/** DNSSEC: signature of other records */
	RRSIG(46),
	/** DNSSEC: public key of a zone */
	DNSKEY(48),
	/** TLS certificate association (DANE) */
	TLSA(52),
	/** Connection parameters of a service */
	SVCB(64),
	/** Connection parameters of an HTTPS server, e.g. supported HTTP versions */
	HTTPS(65),
	/** Certification authorities, which are allowed to issue certificates for the domain */
	CAA(257);

	private final int code;

	DnsRecordType(final int code) {
		this.code = code;
	}

	/**
	 * Returns the numeric type code as used in DNS messages.
	 *
	 * @return the type code
	 */
	public int getCode() {
		return code;
	}

	/**
	 * Returns the type of a numeric type code.
	 *
	 * @param code
	 *            type code as used in DNS messages
	 * @return the type, or null if the code is not known by this enum
	 */
	public static DnsRecordType getByCode(final int code) {
		for (final DnsRecordType recordType : values()) {
			if (recordType.code == code) {
				return recordType;
			}
		}
		return null;
	}

	/**
	 * Returns the display name of a numeric type code.
	 *
	 * @param code
	 *            type code as used in DNS messages
	 * @return the type name, for unknown types in the generic notation of RFC 3597, e.g. "TYPE99"
	 */
	public static String getNameByCode(final int code) {
		final DnsRecordType recordType = getByCode(code);
		return recordType == null ? "TYPE" + code : recordType.name();
	}
}
