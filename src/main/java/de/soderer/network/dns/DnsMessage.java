package de.soderer.network.dns;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

/**
 * Encoding of DNS queries and decoding of DNS responses (RFC 1035 wire format).
 *
 * <p>
 * Responses are untrusted data: all lengths are checked, and characters which could manipulate a terminal
 * output are escaped in names and texts.
 * </p>
 */
final class DnsMessage {
	/** Largest UDP response announced to the server (EDNS), avoids IP fragmentation (recommended by DNS flag day 2020) */
	static final int UDP_PAYLOAD_SIZE = 1232;

	private static final int HEADER_LENGTH = 12;
	private static final int CLASS_IN = 1;
	private static final int TYPE_OPT = 41;
	private static final int MAX_NAME_LENGTH = 255;

	private static final String[] SERVICE_PARAMETER_NAMES = { "mandatory", "alpn", "no-default-alpn", "port", "ipv4hint", "ech", "ipv6hint", "dohpath" };

	/** The complete message, needed for compressed names, which refer to other positions */
	private final byte[] data;
	private int position;
	/** End of the currently readable part: the message or the data of the current record */
	private int limit;

	private DnsMessage(final byte[] data) {
		this.data = data;
		position = 0;
		limit = data.length;
	}

	/**
	 * Creates a query message.
	 *
	 * @param id
	 *            message id
	 * @param name
	 *            ASCII name to query, "." for the root
	 * @param type
	 *            record type to query
	 * @param useEdns
	 *            true to announce support of UDP responses larger than 512 bytes
	 * @return the message
	 * @throws IllegalArgumentException
	 *             if the name is not valid
	 */
	static byte[] createQuery(final int id, final String name, final DnsRecordType type, final boolean useEdns) {
		final ByteArrayOutputStream output = new ByteArrayOutputStream();
		writeUnsignedShort(output, id);
		// Flags: RD (recursion desired) and AD (report whether the data was validated by DNSSEC, RFC 6840)
		writeUnsignedShort(output, 0x0120);
		writeUnsignedShort(output, 1);
		writeUnsignedShort(output, 0);
		writeUnsignedShort(output, 0);
		writeUnsignedShort(output, useEdns ? 1 : 0);

		output.writeBytes(encodeName(name));
		writeUnsignedShort(output, type.getCode());
		writeUnsignedShort(output, CLASS_IN);

		if (useEdns) {
			output.write(0);
			writeUnsignedShort(output, TYPE_OPT);
			writeUnsignedShort(output, UDP_PAYLOAD_SIZE);
			writeUnsignedShort(output, 0);
			writeUnsignedShort(output, 0);
			writeUnsignedShort(output, 0);
		}
		return output.toByteArray();
	}

	private static byte[] encodeName(final String name) {
		final ByteArrayOutputStream output = new ByteArrayOutputStream();
		if (!".".equals(name)) {
			for (final String label : name.split("\\.", -1)) {
				final byte[] labelBytes = label.getBytes(StandardCharsets.US_ASCII);
				if (labelBytes.length < 1 || labelBytes.length > 63) {
					throw new IllegalArgumentException("Invalid DNS name: '" + name + "'");
				}
				output.write(labelBytes.length);
				output.writeBytes(labelBytes);
			}
		}
		output.write(0);
		if (output.size() > MAX_NAME_LENGTH) {
			throw new IllegalArgumentException("DNS name is too long: '" + name + "'");
		}
		return output.toByteArray();
	}

	private static void writeUnsignedShort(final ByteArrayOutputStream output, final int value) {
		output.write(value >> 8);
		output.write(value);
	}

	/**
	 * Checks whether a received message is the response to a query, so late or forged packets can be ignored.
	 */
	static boolean isResponseTo(final byte[] response, final byte[] query) {
		if (response.length < HEADER_LENGTH || response[0] != query[0] || response[1] != query[1] || (response[2] & 0x80) == 0) {
			return false;
		}
		final DnsMessage responseMessage = new DnsMessage(response);
		final DnsMessage queryMessage = new DnsMessage(query);
		try {
			responseMessage.position = 4;
			if (responseMessage.readUnsignedShort() == 0) {
				// Some servers leave out the question in error responses
				return (response[3] & 0x0F) != DnsResponse.NO_ERROR;
			}
			responseMessage.position = HEADER_LENGTH;
			queryMessage.position = HEADER_LENGTH;
			return responseMessage.readName().equalsIgnoreCase(queryMessage.readName())
					&& responseMessage.readUnsignedShort() == queryMessage.readUnsignedShort()
					&& responseMessage.readUnsignedShort() == queryMessage.readUnsignedShort();
		} catch (@SuppressWarnings("unused") final IOException e) {
			return false;
		}
	}

	/**
	 * Checks whether a response was shortened to fit into a UDP packet and must be requested again by TCP.
	 */
	static boolean isTruncated(final byte[] response) {
		return (response[2] & 0x02) != 0;
	}

	/**
	 * Decodes a response.
	 *
	 * @throws IOException
	 *             if the message is malformed
	 */
	static DnsResponse parseResponse(final byte[] response, final InetSocketAddress server) throws IOException {
		final DnsMessage message = new DnsMessage(response);
		message.readUnsignedShort();
		final int flags = message.readUnsignedShort();
		final int questionCount = message.readUnsignedShort();
		final int answerCount = message.readUnsignedShort();
		final int authorityCount = message.readUnsignedShort();
		message.readUnsignedShort();

		for (int i = 0; i < questionCount; i++) {
			message.readName();
			message.readUnsignedShort();
			message.readUnsignedShort();
		}
		final List<DnsRecord> answers = message.readRecords(answerCount);
		final List<DnsRecord> authorities = message.readRecords(authorityCount);
		return new DnsResponse(server, flags & 0x0F, (flags & 0x0400) != 0, (flags & 0x0020) != 0, List.copyOf(answers), List.copyOf(authorities));
	}

	private List<DnsRecord> readRecords(final int count) throws IOException {
		final List<DnsRecord> records = new ArrayList<>();
		for (int i = 0; i < count; i++) {
			final String name = readName();
			final int typeCode = readUnsignedShort();
			readUnsignedShort();
			final long ttlSeconds = readUnsignedInt();
			final int dataLength = readUnsignedShort();
			final int messageLimit = limit;
			final int recordEnd = position + dataLength;
			if (recordEnd > messageLimit) {
				throw new IOException("Malformed DNS response: record exceeds the message");
			}
			limit = recordEnd;
			records.add(new DnsRecord(name, typeCode, ttlSeconds, readRecordValue(typeCode)));
			position = recordEnd;
			limit = messageLimit;
		}
		return records;
	}

	private String readRecordValue(final int typeCode) throws IOException {
		final DnsRecordType type = DnsRecordType.getByCode(typeCode);
		if (type == null) {
			return readUnknownData();
		}
		switch (type) {
			case A:
			case AAAA:
				return formatIpAddress(readBytes(type == DnsRecordType.A ? 4 : 16));
			case NS:
			case CNAME:
			case PTR:
			case DNAME:
				return readName();
			case MX:
				return readUnsignedShort() + " " + readName();
			case SOA:
				return readName() + " " + readName() + " " + readUnsignedInt() + " " + readUnsignedInt() + " " + readUnsignedInt() + " " + readUnsignedInt() + " " + readUnsignedInt();
			case TXT:
			case HINFO: {
				final List<String> texts = new ArrayList<>();
				while (position < limit) {
					texts.add(readQuotedText());
				}
				return String.join(" ", texts);
			}
			case SRV:
				return readUnsignedShort() + " " + readUnsignedShort() + " " + readUnsignedShort() + " " + readName();
			case NAPTR:
				return readUnsignedShort() + " " + readUnsignedShort() + " " + readQuotedText() + " " + readQuotedText() + " " + readQuotedText() + " " + readName();
			case CAA: {
				final int flags = readUnsignedByte();
				final String tag = escape(readBytes(readUnsignedByte()), false);
				return flags + " " + tag + " \"" + escape(readRemainingBytes(), true) + "\"";
			}
			case DS:
				return readUnsignedShort() + " " + readUnsignedByte() + " " + readUnsignedByte() + " " + toHex(readRemainingBytes());
			case SSHFP:
				return readUnsignedByte() + " " + readUnsignedByte() + " " + toHex(readRemainingBytes());
			case TLSA:
				return readUnsignedByte() + " " + readUnsignedByte() + " " + readUnsignedByte() + " " + toHex(readRemainingBytes());
			case DNSKEY:
				return readUnsignedShort() + " " + readUnsignedByte() + " " + readUnsignedByte() + " " + Base64.getEncoder().encodeToString(readRemainingBytes());
			case RRSIG:
				return DnsRecordType.getNameByCode(readUnsignedShort()) + " " + readUnsignedByte() + " " + readUnsignedByte() + " " + readUnsignedInt() + " " + readUnsignedInt() + " " + readUnsignedInt()
						+ " " + readUnsignedShort() + " " + readName() + " " + Base64.getEncoder().encodeToString(readRemainingBytes());
			case SVCB:
			case HTTPS:
				return readServiceBinding();
			case LOC:
				return readLocation();
			default:
				return readUnknownData();
		}
	}

	/** Generic notation of RFC 3597 for the data of unknown record types */
	private String readUnknownData() throws IOException {
		final byte[] recordData = readRemainingBytes();
		return ("\\# " + recordData.length + " " + toHex(recordData)).trim();
	}

	/** SVCB and HTTPS records: priority, target and parameters like "alpn=h2,h3" (RFC 9460) */
	private String readServiceBinding() throws IOException {
		final StringBuilder value = new StringBuilder();
		// Target "." means the owner name itself
		value.append(readUnsignedShort()).append(" ").append(readName());
		while (position < limit) {
			final int key = readUnsignedShort();
			final int parameterLength = readUnsignedShort();
			final int recordLimit = limit;
			if (position + parameterLength > recordLimit) {
				throw new IOException("Malformed DNS response: service parameter exceeds the record");
			}
			limit = position + parameterLength;
			value.append(" ").append(getServiceParameterName(key));
			if (parameterLength > 0) {
				value.append("=").append(readServiceParameterValue(key));
			}
			limit = recordLimit;
		}
		return value.toString();
	}

	private static String getServiceParameterName(final int key) {
		return key < SERVICE_PARAMETER_NAMES.length ? SERVICE_PARAMETER_NAMES[key] : "key" + key;
	}

	private String readServiceParameterValue(final int key) throws IOException {
		final List<String> values = new ArrayList<>();
		switch (key) {
			case 0:
				while (position < limit) {
					values.add(getServiceParameterName(readUnsignedShort()));
				}
				break;
			case 1:
				while (position < limit) {
					values.add(escape(readBytes(readUnsignedByte()), true));
				}
				break;
			case 3:
				values.add(String.valueOf(readUnsignedShort()));
				break;
			case 4:
			case 6:
				while (position < limit) {
					values.add(formatIpAddress(readBytes(key == 4 ? 4 : 16)));
				}
				break;
			case 5:
				values.add(Base64.getEncoder().encodeToString(readRemainingBytes()));
				break;
			default:
				values.add("\"" + escape(readRemainingBytes(), true) + "\"");
				break;
		}
		return String.join(",", values);
	}

	/** LOC record (RFC 1876), shown as decimal degrees and altitude */
	private String readLocation() throws IOException {
		final int version = readUnsignedByte();
		if (version != 0) {
			position--;
			return readUnknownData();
		}
		// Size and precision of the location
		readBytes(3);
		final double latitude = (readUnsignedInt() - 2147483648L) / 3600000d;
		final double longitude = (readUnsignedInt() - 2147483648L) / 3600000d;
		final double altitude = (readUnsignedInt() - 10000000L) / 100d;
		return String.format(Locale.ROOT, "%.6f %s %.6f %s %.2fm", Math.abs(latitude), latitude < 0 ? "S" : "N", Math.abs(longitude), longitude < 0 ? "W" : "E", altitude);
	}

	/**
	 * Reads a name, following compression pointers to other parts of the message.
	 */
	private String readName() throws IOException {
		final StringBuilder name = new StringBuilder();
		int readPosition = position;
		int nameEnd = -1;
		int nameLength = 0;
		while (true) {
			// Within a record only the part before the first pointer is limited by the record's end
			final int currentLimit = nameEnd < 0 ? limit : data.length;
			if (readPosition >= currentLimit) {
				throw new IOException("Malformed DNS response: incomplete name");
			}
			final int length = data[readPosition] & 0xFF;
			if (length == 0) {
				readPosition++;
				break;
			} else if ((length & 0xC0) == 0xC0) {
				if (readPosition + 1 >= currentLimit) {
					throw new IOException("Malformed DNS response: incomplete name");
				}
				final int target = (length & 0x3F) << 8 | data[readPosition + 1] & 0xFF;
				if (nameEnd < 0) {
					nameEnd = readPosition + 2;
				}
				if (target >= readPosition) {
					// Only references to earlier parts are allowed, which also excludes endless loops
					throw new IOException("Malformed DNS response: invalid name compression");
				}
				readPosition = target;
			} else if ((length & 0xC0) != 0 || readPosition + 1 + length > currentLimit) {
				throw new IOException("Malformed DNS response: invalid name");
			} else {
				nameLength += length + 1;
				if (nameLength >= MAX_NAME_LENGTH) {
					throw new IOException("Malformed DNS response: name is too long");
				}
				if (name.length() > 0) {
					name.append('.');
				}
				appendLabel(name, readPosition + 1, length);
				readPosition += 1 + length;
			}
		}
		position = nameEnd < 0 ? readPosition : nameEnd;
		return name.length() == 0 ? "." : name.toString();
	}

	private void appendLabel(final StringBuilder name, final int start, final int length) {
		for (int i = start; i < start + length; i++) {
			final int value = data[i] & 0xFF;
			if (value == '.' || value == '\\') {
				name.append('\\').append((char) value);
			} else if (value <= 0x20 || value >= 0x7F) {
				name.append(String.format("\\%03d", value));
			} else {
				name.append((char) value);
			}
		}
	}

	private String readQuotedText() throws IOException {
		return "\"" + escape(readBytes(readUnsignedByte()), true) + "\"";
	}

	/**
	 * Converts text data to a string. UTF-8 is kept readable, everything else that is no visible character
	 * is escaped like in a zone file ("\DDD").
	 */
	private static String escape(final byte[] textData, final boolean escapeQuotes) {
		String text;
		try {
			text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(textData)).toString();
		} catch (@SuppressWarnings("unused") final CharacterCodingException e) {
			text = null;
		}

		final StringBuilder result = new StringBuilder();
		if (text != null) {
			text.codePoints().forEach(codePoint -> {
				final int characterType = Character.getType(codePoint);
				if (codePoint == '\\' || escapeQuotes && codePoint == '"') {
					result.append('\\').appendCodePoint(codePoint);
				} else if (characterType == Character.CONTROL || characterType == Character.FORMAT || characterType == Character.LINE_SEPARATOR || characterType == Character.PARAGRAPH_SEPARATOR) {
					// Also covers characters changing the text direction, which could disguise the real content
					for (final byte value : Character.toString(codePoint).getBytes(StandardCharsets.UTF_8)) {
						result.append(String.format("\\%03d", value & 0xFF));
					}
				} else {
					result.appendCodePoint(codePoint);
				}
			});
		} else {
			for (final byte signedValue : textData) {
				final int value = signedValue & 0xFF;
				if (value == '\\' || escapeQuotes && value == '"') {
					result.append('\\').append((char) value);
				} else if (value < 0x20 || value >= 0x7F) {
					result.append(String.format("\\%03d", value));
				} else {
					result.append((char) value);
				}
			}
		}
		return result.toString();
	}

	private static String toHex(final byte[] bytes) {
		final StringBuilder result = new StringBuilder();
		for (final byte value : bytes) {
			result.append(String.format("%02X", value & 0xFF));
		}
		return result.toString();
	}

	/**
	 * Formats an IP address, IPv6 in the short notation of RFC 5952 (longest group of zeros replaced by "::").
	 * {@link java.net.InetAddress#getHostAddress()} does not shorten IPv6 addresses.
	 */
	static String formatIpAddress(final byte[] address) {
		if (address.length == 4) {
			return (address[0] & 0xFF) + "." + (address[1] & 0xFF) + "." + (address[2] & 0xFF) + "." + (address[3] & 0xFF);
		}

		final int[] groups = new int[8];
		for (int i = 0; i < groups.length; i++) {
			groups[i] = (address[2 * i] & 0xFF) << 8 | address[2 * i + 1] & 0xFF;
		}
		int longestStart = -1;
		// A single zero group is not shortened
		int longestLength = 1;
		for (int start = 0; start < groups.length; start++) {
			int length = 0;
			while (start + length < groups.length && groups[start + length] == 0) {
				length++;
			}
			if (length > longestLength) {
				longestStart = start;
				longestLength = length;
			}
		}

		final StringBuilder result = new StringBuilder();
		for (int i = 0; i < groups.length; i++) {
			if (i == longestStart) {
				result.append("::");
				i += longestLength - 1;
			} else {
				if (result.length() > 0 && result.charAt(result.length() - 1) != ':') {
					result.append(':');
				}
				result.append(Integer.toHexString(groups[i]));
			}
		}
		return result.toString();
	}

	private byte[] readRemainingBytes() throws IOException {
		return readBytes(limit - position);
	}

	private byte[] readBytes(final int length) throws IOException {
		if (length < 0 || position + length > limit) {
			throw new IOException("Malformed DNS response: unexpected end of data");
		}
		final byte[] result = new byte[length];
		System.arraycopy(data, position, result, 0, length);
		position += length;
		return result;
	}

	private int readUnsignedByte() throws IOException {
		return readBytes(1)[0] & 0xFF;
	}

	private int readUnsignedShort() throws IOException {
		return readUnsignedByte() << 8 | readUnsignedByte();
	}

	private long readUnsignedInt() throws IOException {
		return (long) readUnsignedShort() << 16 | readUnsignedShort();
	}
}
