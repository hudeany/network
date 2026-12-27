package de.soderer.network.dns;

/**
 * A single DNS resource record of a {@link DnsResponse}.
 *
 * @param name
 *            owner name without trailing dot ("." for the root)
 * @param typeCode
 *            numeric record type, see {@link DnsRecordType}
 * @param ttlSeconds
 *            time to live: how long the record may still be cached
 * @param value
 *            record data in the usual zone file notation, names without trailing dot
 */
public record DnsRecord(String name, int typeCode, long ttlSeconds, String value) {
	/**
	 * Returns the type of this record.
	 *
	 * @return the type, or null for a type not known by {@link DnsRecordType}
	 */
	public DnsRecordType getType() {
		return DnsRecordType.getByCode(typeCode);
	}

	/**
	 * Returns the display name of the type.
	 *
	 * @return the type name, for unknown types e.g. "TYPE99"
	 */
	public String getTypeName() {
		return DnsRecordType.getNameByCode(typeCode);
	}

	/**
	 * Checks whether this record has the same content as another one. The TTL is ignored, because it counts
	 * down in the cache of the DNS server and so differs between two queries. Names are not case sensitive.
	 *
	 * @param other
	 *            the other record, may be null
	 * @return true, if name, type and value are equal
	 */
	public boolean hasSameContent(final DnsRecord other) {
		return other != null && typeCode == other.typeCode && name.equalsIgnoreCase(other.name) && value.equals(other.value);
	}
}
