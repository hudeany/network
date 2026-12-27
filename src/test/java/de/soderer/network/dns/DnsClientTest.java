package de.soderer.network.dns;

import static de.soderer.network.dns.TestDnsServer.bytes;
import static de.soderer.network.dns.TestDnsServer.concat;
import static de.soderer.network.dns.TestDnsServer.name;
import static de.soderer.network.dns.TestDnsServer.shorts;
import static de.soderer.network.dns.TestDnsServer.text;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * Tests of {@link DnsClient}, the message decoding and the record classes with a local test server.
 */
@SuppressWarnings("static-method")
public class DnsClientTest {
	private static final String NAME = "www.example.com";

	private static String queryValue(final DnsRecordType type, final byte[]... dataParts) throws Exception {
		try (TestDnsServer server = new TestDnsServer()) {
			server.add(NAME, type, dataParts);
			final DnsResponse response = new DnsClient(List.of(server.getAddress())).query(NAME, type);
			assertEquals("NOERROR", response.getResponseCodeName());
			assertEquals(1, response.answers().size());
			final DnsRecord dnsRecord = response.answers().get(0);
			assertEquals(NAME, dnsRecord.name());
			assertEquals(300, dnsRecord.ttlSeconds());
			assertEquals(type, dnsRecord.getType());
			assertEquals(type.name(), dnsRecord.getTypeName());
			return dnsRecord.value();
		}
	}

	private static byte[] ascii(final String text) {
		return text.getBytes(StandardCharsets.US_ASCII);
	}

	private static byte[] integer(final long value) {
		return shorts((int) (value >> 16), (int) (value & 0xFFFF));
	}

	@Test
	public void testAddresses() throws Exception {
		assertEquals("192.0.2.255", queryValue(DnsRecordType.A, bytes(192, 0, 2, 255)));
		assertEquals("2001:db8::1", queryValue(DnsRecordType.AAAA, shorts(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
		assertEquals("::", queryValue(DnsRecordType.AAAA, shorts(0, 0, 0, 0, 0, 0, 0, 0)));
		assertEquals("fe80::", queryValue(DnsRecordType.AAAA, shorts(0xfe80, 0, 0, 0, 0, 0, 0, 0)));
		// Only the longest group of zeros is shortened, and never a single zero
		assertEquals("2001:0:0:1::1", queryValue(DnsRecordType.AAAA, shorts(0x2001, 0, 0, 1, 0, 0, 0, 1)));
		assertEquals("2001:db8:0:1:1:1:1:1", queryValue(DnsRecordType.AAAA, shorts(0x2001, 0xdb8, 0, 1, 1, 1, 1, 1)));
	}

	@Test
	public void testNameBasedRecords() throws Exception {
		assertEquals("cdn.example.net", queryValue(DnsRecordType.CNAME, name("cdn.example.net")));
		assertEquals("ns1.example.com", queryValue(DnsRecordType.NS, name("ns1.example.com")));
		assertEquals("10 mail.example.com", queryValue(DnsRecordType.MX, shorts(10), name("mail.example.com")));
		assertEquals("0 .", queryValue(DnsRecordType.MX, shorts(0), bytes(0)));
		assertEquals("ns1.example.com hostmaster.example.com 2026 7200 3600 600 60", queryValue(DnsRecordType.SOA, TestDnsServer.soa()));
		assertEquals("1 2 5060 sip.example.com", queryValue(DnsRecordType.SRV, shorts(1, 2, 5060), name("sip.example.com")));
		assertEquals("100 10 \"S\" \"SIP+D2U\" \"\" _sip._udp.example.com",
				queryValue(DnsRecordType.NAPTR, shorts(100, 10), text("S"), text("SIP+D2U"), text(""), name("_sip._udp.example.com")));
		// Compressed name: "mail" followed by a pointer to "example.com" in the question
		assertEquals("5 mail.example.com", queryValue(DnsRecordType.MX, shorts(5), text("mail"), bytes(0xC0, 16)));
	}

	@Test
	public void testTextRecords() throws Exception {
		assertEquals("\"v=spf1 -all\" \"second\"", queryValue(DnsRecordType.TXT, text("v=spf1 -all"), text("second")));
		assertEquals("\"Gr\u00FC\u00DFe \\\"quoted\\\" \\\\\"", queryValue(DnsRecordType.TXT, text("Gr\u00FC\u00DFe \"quoted\" \\")));
		// Terminal escape sequences and characters changing the text direction must not reach the output
		assertEquals("\"\\027[31m\\226\\128\\174\"", queryValue(DnsRecordType.TXT, text("\u001B[31m\u202E")));
		// No valid UTF-8
		assertEquals("\"a\\255\\001\\\"\\\\\"", queryValue(DnsRecordType.TXT, bytes(5, 'a', 0xFF, 1, '"', '\\')));
		assertEquals("0 issue \"letsencrypt.org\"", queryValue(DnsRecordType.CAA, bytes(0), text("issue"), ascii("letsencrypt.org")));
	}

	@Test
	public void testSecurityRecords() throws Exception {
		assertEquals("12345 13 2 01AB", queryValue(DnsRecordType.DS, shorts(12345), bytes(13, 2, 0x01, 0xAB)));
		assertEquals("4 2 FF00", queryValue(DnsRecordType.SSHFP, bytes(4, 2, 0xFF, 0)));
		assertEquals("3 1 1 0102", queryValue(DnsRecordType.TLSA, bytes(3, 1, 1, 1, 2)));
		assertEquals("257 3 13 AQID", queryValue(DnsRecordType.DNSKEY, shorts(257), bytes(3, 13, 1, 2, 3)));
		assertEquals("A 13 2 300 5 4 99 example.com AQID",
				queryValue(DnsRecordType.RRSIG, shorts(1), bytes(13, 2), shorts(0, 300, 0, 5, 0, 4, 99), name("example.com"), bytes(1, 2, 3)));
	}

	@Test
	public void testServiceBindingRecords() throws Exception {
		assertEquals("0 cdn.example.net", queryValue(DnsRecordType.SVCB, shorts(0), name("cdn.example.net")));
		assertEquals("1 . mandatory=alpn,port alpn=h2,h3 no-default-alpn port=8443 ipv4hint=192.0.2.1,192.0.2.2 ech=AQI= ipv6hint=2001:db8::1 dohpath=\"/q\" key9=\"x\"",
				queryValue(DnsRecordType.HTTPS, shorts(1), bytes(0),
						shorts(0, 4, 1, 3),
						shorts(1, 6), text("h2"), text("h3"),
						shorts(2, 0),
						shorts(3, 2, 8443),
						shorts(4, 8), bytes(192, 0, 2, 1, 192, 0, 2, 2),
						shorts(5, 2), bytes(1, 2),
						shorts(6, 16), shorts(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
						shorts(7, 2), ascii("/q"),
						shorts(9, 1), ascii("x")));
	}

	@Test
	public void testLocationRecord() throws Exception {
		assertEquals("48.137222 N 11.575556 E 519.00m", queryValue(DnsRecordType.LOC, bytes(0, 0x12, 0x16, 0x13),
				integer(2147483648L + 173293999L), integer(2147483648L + 41672002L), integer(10000000L + 51900)));
		assertEquals("1.000000 S 1.000000 W 0.00m", queryValue(DnsRecordType.LOC, bytes(0, 0x12, 0x16, 0x13),
				integer(2147483648L - 3600000), integer(2147483648L - 3600000), integer(10000000L)));
		assertEquals("\\# 2 0102", queryValue(DnsRecordType.LOC, bytes(1, 2)));
	}

	@Test
	public void testUnknownRecordType() throws Exception {
		final byte[] query = DnsMessage.createQuery(1, NAME, DnsRecordType.A, false);
		final byte[] response = concat(shorts(1, 0x8180, 1, 2, 0, 0), Arrays.copyOfRange(query, 12, query.length),
				bytes(0xC0, 12), shorts(999, 1, 0, 5, 2), bytes(1, 2),
				bytes(0), shorts(999, 1, 0, 5, 0));
		assertTrue(DnsMessage.isResponseTo(response, query));
		final DnsResponse dnsResponse = DnsMessage.parseResponse(response, null);
		assertEquals("TYPE999", dnsResponse.answers().get(0).getTypeName());
		assertNull(dnsResponse.answers().get(0).getType());
		assertEquals("\\# 2 0102", dnsResponse.answers().get(0).value());
		assertEquals(".", dnsResponse.answers().get(1).name());
		assertEquals("\\# 0", dnsResponse.answers().get(1).value());
	}

	@Test
	public void testQueryOfUnusualNames() throws Exception {
		try (TestDnsServer server = new TestDnsServer()) {
			server.add("xn--mnchen-3ya.de", DnsRecordType.A, bytes(1, 2, 3, 4));
			final DnsClient dnsClient = new DnsClient(List.of(server.getAddress()));
			assertEquals("1.2.3.4", dnsClient.query(" m\u00FCnchen.de. ", DnsRecordType.A).answers().get(0).value());
			assertThrows(IllegalArgumentException.class, () -> dnsClient.query(" ", DnsRecordType.A));
			assertThrows(IllegalArgumentException.class, () -> dnsClient.query(null, DnsRecordType.A));
			assertThrows(IllegalArgumentException.class, () -> dnsClient.query("a..de", DnsRecordType.A));
			assertThrows(IllegalArgumentException.class, () -> dnsClient.query("a".repeat(64) + ".de", DnsRecordType.A));
			assertThrows(IllegalArgumentException.class, () -> dnsClient.query(("a".repeat(60) + ".").repeat(5) + "de", DnsRecordType.A));
			assertEquals("NXDOMAIN", dnsClient.query(".", DnsRecordType.NS).getResponseCodeName());
		}
	}

	@Test
	public void testLargeResponseByTcp() throws Exception {
		try (TestDnsServer server = new TestDnsServer()) {
			for (int i = 0; i < 40; i++) {
				server.add(NAME, DnsRecordType.TXT, text(i + "-" + "x".repeat(200)));
			}
			server.mode = TestDnsServer.Mode.TRUNCATE_UDP;
			assertEquals(40, new DnsClient(List.of(server.getAddress())).query(NAME, DnsRecordType.TXT).answers().size());
			assertEquals(1, server.getTcpQueryCount());
		}
	}

	@Test
	public void testServerWithoutEdns() throws Exception {
		try (TestDnsServer server = new TestDnsServer()) {
			server.add(NAME, DnsRecordType.A, bytes(1, 2, 3, 4));
			server.mode = TestDnsServer.Mode.NO_EDNS;
			assertEquals("1.2.3.4", new DnsClient(List.of(server.getAddress())).query(NAME, DnsRecordType.A).answers().get(0).value());
			assertEquals(2, server.getUdpQueryCount());
		}
	}

	@Test
	public void testForeignPacketsAreIgnored() throws Exception {
		try (TestDnsServer server = new TestDnsServer()) {
			server.add(NAME, DnsRecordType.A, bytes(1, 2, 3, 4));
			server.mode = TestDnsServer.Mode.FOREIGN_PACKET_FIRST;
			assertEquals("1.2.3.4", new DnsClient(List.of(server.getAddress())).query(NAME, DnsRecordType.A).answers().get(0).value());
		}
	}

	@Test
	public void testResponseMustMatchQuery() {
		final byte[] query = DnsMessage.createQuery(7, NAME, DnsRecordType.A, false);
		final byte[] otherName = DnsMessage.createQuery(7, "www.example.org", DnsRecordType.A, false);
		final byte[] otherType = DnsMessage.createQuery(7, NAME, DnsRecordType.MX, false);
		assertFalse(DnsMessage.isResponseTo(query, query));
		assertFalse(DnsMessage.isResponseTo(new byte[3], query));
		otherName[2] |= (byte) 0x80;
		assertFalse(DnsMessage.isResponseTo(otherName, query));
		otherType[2] |= (byte) 0x80;
		assertFalse(DnsMessage.isResponseTo(otherType, query));
		// Question is missing: only accepted for errors
		assertFalse(DnsMessage.isResponseTo(shorts(7, 0x8180, 0, 0, 0, 0), query));
		assertTrue(DnsMessage.isResponseTo(shorts(7, 0x8182, 0, 0, 0, 0), query));
		// Question is incomplete
		assertFalse(DnsMessage.isResponseTo(shorts(7, 0x8180, 1, 0, 0, 0), query));
	}

	@Test
	public void testFallbackToOtherServers() throws Exception {
		try (TestDnsServer silentServer = new TestDnsServer();
				TestDnsServer refusingServer = new TestDnsServer();
				TestDnsServer workingServer = new TestDnsServer()) {
			workingServer.add(NAME, DnsRecordType.A, bytes(1, 2, 3, 4));
			silentServer.mode = TestDnsServer.Mode.SILENT;
			refusingServer.mode = TestDnsServer.Mode.REFUSE;
			final DnsClient dnsClient = new DnsClient(List.of(silentServer.getAddress(), refusingServer.getAddress(), workingServer.getAddress())).withTimeoutMillis(300);
			assertEquals(workingServer.getAddress(), dnsClient.query(NAME, DnsRecordType.A).server());
			assertEquals(workingServer.getAddress(), dnsClient.query(NAME, DnsRecordType.A).server());
			// The working server is asked first from the second query on
			assertEquals(1, silentServer.getUdpQueryCount());

			assertEquals("REFUSED", new DnsClient(List.of(refusingServer.getAddress())).query(NAME, DnsRecordType.A).getResponseCodeName());
		}
	}

	@Test
	public void testNoResponse() throws Exception {
		try (TestDnsServer server = new TestDnsServer()) {
			server.mode = TestDnsServer.Mode.SILENT;
			final DnsClient dnsClient = new DnsClient(List.of(server.getAddress())).withTimeoutMillis(300);
			final IOException exception = assertThrows(IOException.class, () -> dnsClient.query(NAME, DnsRecordType.A));
			assertTrue(exception.getMessage().contains(DnsClient.formatServer(server.getAddress())));
			assertEquals(2, server.getUdpQueryCount());
			server.mode = TestDnsServer.Mode.MALFORMED;
			assertThrows(IOException.class, () -> dnsClient.query(NAME, DnsRecordType.A));
		}
	}

	@Test
	public void testClosedPort() throws Exception {
		final InetSocketAddress closedAddress;
		try (TestDnsServer server = new TestDnsServer()) {
			closedAddress = server.getAddress();
		}
		final IOException exception = assertThrows(IOException.class, () -> new DnsClient(List.of(closedAddress)).withTimeoutMillis(300).query(NAME, DnsRecordType.A));
		assertFalse(exception.getMessage().endsWith("null"));
	}

	@Test
	public void testMalformedResponses() {
		// Record data exceeds the message
		assertMalformed(bytes(0), shorts(1, 1, 0, 5, 10), bytes(1, 2));
		// Wrong length of an IP address
		assertMalformed(bytes(0), shorts(1, 1, 0, 5, 3), bytes(1, 2, 3));
		// Name pointing to itself, and incomplete pointer
		assertMalformed(bytes(0xC0, 12));
		assertMalformed(bytes(0xC0));
		// Reserved label type, too long label, missing end
		assertMalformed(bytes(0x80, 1, 0));
		assertMalformed(bytes(10, 1));
		assertMalformed(bytes(1, 'a'));
		// Service parameter exceeds the record
		assertMalformed(bytes(0), shorts(65, 1, 0, 5, 7), shorts(1), bytes(0), shorts(1, 9));
		// Name longer than 255 bytes
		assertMalformed(name(("a".repeat(63) + ".").repeat(4) + "a".repeat(10)));
		// Text exceeds the record
		assertMalformed(bytes(0), shorts(16, 1, 0, 5, 2), bytes(5, 'a'));
	}

	private static void assertMalformed(final byte[]... recordParts) {
		final byte[] response = concat(shorts(1, 0x8180, 0, 1, 0, 0), concat(recordParts));
		assertThrows(IOException.class, () -> DnsMessage.parseResponse(response, null));
	}

	@Test
	public void testNamesAreEscaped() throws Exception {
		final byte[] response = concat(shorts(1, 0x8180, 0, 1, 0, 0), bytes(5, 'a', '.', '\\', 0x1B, 0xFF, 0), shorts(1, 1, 0, 5, 4), bytes(1, 2, 3, 4));
		assertEquals("a\\.\\\\\\027\\255", DnsMessage.parseResponse(response, null).answers().get(0).name());
	}

	@Test
	public void testConfiguration() throws Exception {
		assertThrows(IOException.class, () -> new DnsClient(null));
		assertThrows(IOException.class, () -> new DnsClient(List.of()));
		final InetSocketAddress server = new InetSocketAddress(InetAddress.getLoopbackAddress(), 53);
		final DnsClient dnsClient = new DnsClient(List.of(server));
		assertEquals(List.of(server), dnsClient.getServers());
		assertEquals(DnsClient.DEFAULT_TIMEOUT_MILLIS, dnsClient.getTimeoutMillis());
		assertSame(dnsClient, dnsClient.withTimeoutMillis(5));
		assertEquals(5, dnsClient.getTimeoutMillis());
		assertThrows(IllegalArgumentException.class, () -> dnsClient.setTimeoutMillis(0));
		assertNotNull(DnsClient.getSystemDnsServers());
	}

	@Test
	public void testParseProviderUrls() {
		assertEquals("[]", formatServers(null));
		assertEquals("[192.0.2.1, 192.0.2.2:5353]", formatServers("dns://192.0.2.1 dns://192.0.2.2:5353/."));
		assertEquals("[2001:db8::1, [2001:db8::2]:5353, 2001:db8::3]", formatServers("dns://[2001:db8::1] dns://[2001:db8::2]:5353 dns://2001:db8::3"));
		assertEquals("[]", formatServers("dns:// dns://192.0.2.1:x dns://192.0.2.1:0 dns://192.0.2.1:70000"));
	}

	private static String formatServers(final String providerUrls) {
		return DnsClient.parseProviderUrls(providerUrls).stream().map(DnsClient::formatServer).toList().toString();
	}

	@Test
	public void testFormatUnresolvedServer() {
		assertEquals("dns.example.com", DnsClient.formatServer(InetSocketAddress.createUnresolved("dns.example.com", 53)));
	}

	@Test
	public void testRecordTypes() {
		assertEquals(DnsRecordType.HTTPS, DnsRecordType.getByCode(65));
		assertNull(DnsRecordType.getByCode(0));
		assertEquals("CAA", DnsRecordType.getNameByCode(257));
		assertEquals("TYPE0", DnsRecordType.getNameByCode(0));
	}

	@Test
	public void testRecordComparison() {
		final DnsRecord dnsRecord = new DnsRecord("a.de", 1, 5, "1.2.3.4");
		assertTrue(dnsRecord.hasSameContent(new DnsRecord("A.de", 1, 99, "1.2.3.4")));
		assertFalse(dnsRecord.hasSameContent(new DnsRecord("b.de", 1, 5, "1.2.3.4")));
		assertFalse(dnsRecord.hasSameContent(new DnsRecord("a.de", 2, 5, "1.2.3.4")));
		assertFalse(dnsRecord.hasSameContent(new DnsRecord("a.de", 1, 5, "1.2.3.5")));
		assertFalse(dnsRecord.hasSameContent(null));
	}

	@Test
	public void testResponseCodeNames() {
		final String[] expectedNames = { "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "RCODE6" };
		for (int i = 0; i < expectedNames.length; i++) {
			assertEquals(expectedNames[i], new DnsResponse(null, i, false, false, List.of(), List.of()).getResponseCodeName());
		}
	}
}
