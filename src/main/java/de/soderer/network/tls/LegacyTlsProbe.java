package de.soderer.network.tls;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

/**
 * Finds out whether a server accepts a TLS version up to 1.2 by sending the first message of a handshake and
 * reading the version chosen by the server. The connection is never completed.
 *
 * <p>
 * The TLS implementation of the JDK cannot be used for this, because TLS 1.0 and 1.1 are deactivated there for the
 * whole JVM (security property "jdk.tls.disabledAlgorithms").
 * </p>
 */
final class LegacyTlsProbe {
	private static final int RECORD_TYPE_ALERT = 21;
	private static final int RECORD_TYPE_HANDSHAKE = 22;
	private static final int HANDSHAKE_TYPE_CLIENT_HELLO = 1;
	private static final int HANDSHAKE_TYPE_SERVER_HELLO = 2;
	private static final int ALERT_LEVEL_WARNING = 1;
	private static final int ALERT_CLOSE_NOTIFY = 0;
	private static final int MAX_WARNINGS = 5;

	/** Usual cipher suites of TLS 1.0 to 1.2, also old ones, because otherwise an old server would seem to reject the version */
	private static final int[] CIPHER_SUITES = {
			0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009E, 0x009F, 0xCCAA, 0xC023, 0xC027, 0xC024, 0xC028, 0x0067, 0x006B,
			0xC009, 0xC013, 0xC00A, 0xC014, 0x0033, 0x0039, 0x009C, 0x009D, 0x003C, 0x003D, 0x002F, 0x0035, 0xC008, 0xC012, 0x0016, 0x000A };
	/** x25519, secp256r1, secp384r1, secp521r1, ffdhe2048 */
	private static final int[] SUPPORTED_GROUPS = { 0x001D, 0x0017, 0x0018, 0x0019, 0x0100 };
	private static final int[] SIGNATURE_ALGORITHMS = { 0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201 };

	private LegacyTlsProbe() {
		// Only static methods
	}

	/**
	 * Checks a version on a new connection.
	 *
	 * @param socket
	 *            the connected socket with a read timeout, is not closed
	 * @param hostName
	 *            host name for the server name indication, null for an IP address
	 * @param version
	 *            protocol version as in the TLS messages, e.g. 0x0301 for TLS 1.0
	 * @return the result
	 */
	static TlsVersionSupport probe(final Socket socket, final String hostName, final int version) {
		try {
			socket.getOutputStream().write(createClientHello(hostName, version));
			socket.getOutputStream().flush();
			return readServerVersion(new DataInputStream(socket.getInputStream())) == version ? TlsVersionSupport.ACCEPTED : TlsVersionSupport.REJECTED;
		} catch (@SuppressWarnings("unused") final SocketTimeoutException e) {
			return TlsVersionSupport.UNKNOWN;
		} catch (@SuppressWarnings("unused") final IOException e) {
			// Many servers just close the connection instead of sending an alert
			return TlsVersionSupport.REJECTED;
		}
	}

	/**
	 * Reads the answer of the server.
	 *
	 * @return the version chosen by the server, -1 if it rejects the handshake
	 */
	static int readServerVersion(final DataInputStream inputStream) throws IOException {
		for (int i = 0; i < MAX_WARNINGS; i++) {
			final int recordType = inputStream.readUnsignedByte();
			inputStream.readUnsignedShort();
			final int length = inputStream.readUnsignedShort();
			if (recordType == RECORD_TYPE_HANDSHAKE && length >= 6) {
				final int handshakeType = inputStream.readUnsignedByte();
				inputStream.readUnsignedByte();
				inputStream.readUnsignedShort();
				return handshakeType == HANDSHAKE_TYPE_SERVER_HELLO ? inputStream.readUnsignedShort() : -1;
			} else if (recordType == RECORD_TYPE_ALERT && length == 2) {
				// Warnings, e.g. about an unknown host name, may precede the actual answer
				if (inputStream.readUnsignedByte() != ALERT_LEVEL_WARNING || inputStream.readUnsignedByte() == ALERT_CLOSE_NOTIFY) {
					return -1;
				}
			} else {
				throw new EOFException("No TLS answer");
			}
		}
		return -1;
	}

	static byte[] createClientHello(final String hostName, final int version) {
		final ByteArrayOutputStream extensions = new ByteArrayOutputStream();
		if (hostName != null) {
			final byte[] hostNameData = hostName.getBytes(StandardCharsets.US_ASCII);
			final ByteArrayOutputStream serverName = new ByteArrayOutputStream();
			serverName.write(0);
			writeWithLength(serverName, hostNameData);
			writeExtension(extensions, 0x0000, withLength(serverName.toByteArray()));
		}
		writeExtension(extensions, 0x000A, withLength(toBytes(SUPPORTED_GROUPS)));
		// Only uncompressed points
		writeExtension(extensions, 0x000B, new byte[] { 1, 0 });
		if (version >= 0x0303) {
			writeExtension(extensions, 0x000D, withLength(toBytes(SIGNATURE_ALGORITHMS)));
		}
		// Extended master secret and secure renegotiation, which some servers demand
		writeExtension(extensions, 0x0017, new byte[0]);
		writeExtension(extensions, 0xFF01, new byte[] { 0 });

		final ByteArrayOutputStream body = new ByteArrayOutputStream();
		writeShort(body, version);
		final byte[] random = new byte[32];
		new SecureRandom().nextBytes(random);
		body.writeBytes(random);
		// Empty session id
		body.write(0);
		writeWithLength(body, toBytes(CIPHER_SUITES));
		// Only "no compression"
		body.write(1);
		body.write(0);
		writeWithLength(body, extensions.toByteArray());

		final ByteArrayOutputStream handshake = new ByteArrayOutputStream();
		handshake.write(HANDSHAKE_TYPE_CLIENT_HELLO);
		handshake.write(0);
		writeWithLength(handshake, body.toByteArray());

		final ByteArrayOutputStream tlsRecord = new ByteArrayOutputStream();
		tlsRecord.write(RECORD_TYPE_HANDSHAKE);
		// The first record always has the version TLS 1.0 for compatibility with old servers
		writeShort(tlsRecord, 0x0301);
		writeWithLength(tlsRecord, handshake.toByteArray());
		return tlsRecord.toByteArray();
	}

	private static void writeExtension(final ByteArrayOutputStream outputStream, final int type, final byte[] data) {
		writeShort(outputStream, type);
		writeWithLength(outputStream, data);
	}

	private static byte[] withLength(final byte[] data) {
		final ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
		writeWithLength(outputStream, data);
		return outputStream.toByteArray();
	}

	private static void writeWithLength(final ByteArrayOutputStream outputStream, final byte[] data) {
		writeShort(outputStream, data.length);
		outputStream.writeBytes(data);
	}

	private static byte[] toBytes(final int[] values) {
		final ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
		for (final int value : values) {
			writeShort(outputStream, value);
		}
		return outputStream.toByteArray();
	}

	private static void writeShort(final ByteArrayOutputStream outputStream, final int value) {
		outputStream.write(value >> 8);
		outputStream.write(value);
	}
}
