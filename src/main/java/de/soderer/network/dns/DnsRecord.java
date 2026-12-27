package de.soderer.network.dns;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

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

	/**
	 * Returns the content of a TXT record: its text parts joined without separator, quotes and escape sequences.
	 * Long texts are always split into parts of up to 255 bytes, which belong together (e.g. RFC 7208, section 3.3).
	 *
	 * @return the text, for other record types the unchanged value
	 */
	public String getText() {
		if (getType() != DnsRecordType.TXT) {
			return value;
		}
		// Collected as bytes, because an UTF-8 character may be split into several escape sequences or even text parts
		final ByteArrayOutputStream text = new ByteArrayOutputStream();
		boolean withinQuotes = false;
		int position = 0;
		while (position < value.length()) {
			final int codePoint = value.codePointAt(position);
			position += Character.charCount(codePoint);
			if (codePoint == '"') {
				withinQuotes = !withinQuotes;
			} else if (codePoint == '\\' && position < value.length()) {
				if (Character.isDigit(value.charAt(position))) {
					text.write(Integer.parseInt(value.substring(position, position + 3)));
					position += 3;
				} else {
					text.write(value.charAt(position));
					position++;
				}
			} else if (withinQuotes) {
				text.writeBytes(Character.toString(codePoint).getBytes(StandardCharsets.UTF_8));
			}
		}
		return text.toString(StandardCharsets.UTF_8);
	}
}
