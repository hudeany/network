package de.soderer.network.dns;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Minimal DNS server for tests on a random port of the loopback interface (UDP and TCP).
 * Names without any entry are answered with NXDOMAIN including the SOA record of the zone.
 */
class TestDnsServer implements AutoCloseable {
	/** Behavior for all queries */
	enum Mode {
		NORMAL, SILENT, REFUSE, NO_EDNS, TRUNCATE_UDP, FOREIGN_PACKET_FIRST, MALFORMED
	}

	private record Entry(int type, byte[] data) {
	}

	private final Map<String, List<Entry>> entries = new LinkedHashMap<>();
	private final Map<String, Integer> failures = new LinkedHashMap<>();
	private final DatagramSocket udpSocket;
	private final ServerSocket tcpSocket;
	private final AtomicInteger udpQueryCount = new AtomicInteger();
	private final AtomicInteger tcpQueryCount = new AtomicInteger();
	volatile Mode mode = Mode.NORMAL;
	volatile String zone = null;
	volatile boolean authenticated = false;

	TestDnsServer() throws IOException {
		tcpSocket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
		udpSocket = new DatagramSocket(tcpSocket.getLocalPort(), InetAddress.getLoopbackAddress());
		startThread(this::runUdp);
		startThread(this::runTcp);
	}

	private static void startThread(final Runnable runnable) {
		final Thread thread = new Thread(runnable, "TestDnsServer");
		thread.setDaemon(true);
		thread.start();
	}

	InetSocketAddress getAddress() {
		return new InetSocketAddress(InetAddress.getLoopbackAddress(), tcpSocket.getLocalPort());
	}

	int getUdpQueryCount() {
		return udpQueryCount.get();
	}

	int getTcpQueryCount() {
		return tcpQueryCount.get();
	}

	TestDnsServer add(final String name, final DnsRecordType type, final byte[]... dataParts) {
		synchronized (entries) {
			entries.computeIfAbsent(name, key -> new ArrayList<>()).add(new Entry(type.getCode(), concat(dataParts)));
		}
		return this;
	}

	TestDnsServer fail(final String name, final DnsRecordType type, final int responseCode) {
		synchronized (entries) {
			failures.put(name + "/" + type.getCode(), responseCode);
		}
		return this;
	}

	private void runUdp() {
		try {
			while (true) {
				final byte[] buffer = new byte[4096];
				final DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
				udpSocket.receive(packet);
				udpQueryCount.incrementAndGet();
				if (mode == Mode.SILENT) {
					continue;
				}
				final byte[] query = Arrays.copyOf(buffer, packet.getLength());
				if (mode == Mode.FOREIGN_PACKET_FIRST) {
					final byte[] foreignResponse = createResponse(query, false);
					foreignResponse[0]++;
					udpSocket.send(new DatagramPacket(foreignResponse, foreignResponse.length, packet.getSocketAddress()));
				}
				final byte[] response = createResponse(query, false);
				udpSocket.send(new DatagramPacket(response, response.length, packet.getSocketAddress()));
			}
		} catch (@SuppressWarnings("unused") final IOException e) {
			// Closed by close()
		}
	}

	private void runTcp() {
		try {
			while (true) {
				try (Socket socket = tcpSocket.accept()) {
					tcpQueryCount.incrementAndGet();
					final DataInputStream input = new DataInputStream(socket.getInputStream());
					final byte[] query = new byte[input.readUnsignedShort()];
					input.readFully(query);
					final byte[] response = createResponse(query, true);
					final DataOutputStream output = new DataOutputStream(socket.getOutputStream());
					output.writeShort(response.length);
					output.write(response);
				}
			}
		} catch (@SuppressWarnings("unused") final IOException e) {
			// Closed by close()
		}
	}

	private byte[] createResponse(final byte[] query, final boolean tcp) {
		final StringBuilder nameBuilder = new StringBuilder();
		int position = 12;
		while (query[position] != 0) {
			nameBuilder.append(nameBuilder.length() > 0 ? "." : "").append(new String(query, position + 1, query[position], StandardCharsets.US_ASCII));
			position += query[position] + 1;
		}
		final String name = nameBuilder.toString();
		final int type = (query[position + 1] & 0xFF) << 8 | query[position + 2] & 0xFF;
		final byte[] question = Arrays.copyOfRange(query, 12, position + 5);
		final boolean usesEdns = query[11] != 0;

		final ByteArrayOutputStream answers = new ByteArrayOutputStream();
		final ByteArrayOutputStream authorities = new ByteArrayOutputStream();
		int answerCount = 0;
		int authorityCount = 0;
		int responseCode;
		boolean truncated = false;
		synchronized (entries) {
			responseCode = failures.getOrDefault(name + "/" + type, DnsResponse.NO_ERROR);
			if (mode == Mode.REFUSE) {
				responseCode = DnsResponse.REFUSED;
			} else if (mode == Mode.NO_EDNS && usesEdns) {
				responseCode = DnsResponse.FORMAT_ERROR;
			} else if (mode == Mode.TRUNCATE_UDP && !tcp) {
				truncated = true;
			}

			if (responseCode == DnsResponse.NO_ERROR && !truncated) {
				for (final Entry entry : entries.getOrDefault(name, List.of())) {
					if (entry.type() == type || entry.type() == DnsRecordType.CNAME.getCode()) {
						// Compressed owner name: pointer to the question
						answers.writeBytes(concat(new byte[] { (byte) 0xC0, 12 }, shorts(entry.type(), 1, 0, 300, entry.data().length), entry.data()));
						answerCount++;
					}
				}
				if (!entries.containsKey(name)) {
					responseCode = DnsResponse.NAME_ERROR;
				}
				if (answerCount == 0 && zone != null) {
					final byte[] soaData = soa();
					authorities.writeBytes(concat(name(zone), shorts(DnsRecordType.SOA.getCode(), 1, 0, 60, soaData.length), soaData));
					authorityCount++;
				}
			}
		}
		if (mode == Mode.MALFORMED) {
			answerCount += 5;
		}
		final int flags = 0x8180 | (truncated ? 0x0200 : 0) | (authenticated ? 0x0020 : 0) | responseCode;
		return concat(new byte[] { query[0], query[1] }, shorts(flags, 1, answerCount, authorityCount, 0), question, answers.toByteArray(), authorities.toByteArray());
	}

	static byte[] soa() {
		return concat(name("ns1.example.com"), name("hostmaster.example.com"), shorts(0, 2026, 0, 7200, 0, 3600, 0, 600, 0, 60));
	}

	/** Uncompressed name in wire format */
	static byte[] name(final String name) {
		final ByteArrayOutputStream output = new ByteArrayOutputStream();
		for (final String label : name.split("\\.")) {
			output.writeBytes(text(label));
		}
		output.write(0);
		return output.toByteArray();
	}

	/** Text with preceding length */
	static byte[] text(final String text) {
		final byte[] textBytes = text.getBytes(StandardCharsets.UTF_8);
		return concat(new byte[] { (byte) textBytes.length }, textBytes);
	}

	static byte[] shorts(final int... values) {
		final byte[] result = new byte[2 * values.length];
		for (int i = 0; i < values.length; i++) {
			result[2 * i] = (byte) (values[i] >> 8);
			result[2 * i + 1] = (byte) values[i];
		}
		return result;
	}

	static byte[] bytes(final int... values) {
		final byte[] result = new byte[values.length];
		for (int i = 0; i < values.length; i++) {
			result[i] = (byte) values[i];
		}
		return result;
	}

	static byte[] concat(final byte[]... parts) {
		final ByteArrayOutputStream output = new ByteArrayOutputStream();
		for (final byte[] part : parts) {
			output.writeBytes(part);
		}
		return output.toByteArray();
	}

	@Override
	public void close() throws IOException {
		udpSocket.close();
		tcpSocket.close();
	}
}
