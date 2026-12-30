package de.soderer.network.dns;

import static de.soderer.network.dns.TestDnsServer.bytes;
import static de.soderer.network.dns.TestDnsServer.name;
import static de.soderer.network.dns.TestDnsServer.shorts;
import static de.soderer.network.dns.TestDnsServer.text;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.List;

import org.junit.jupiter.api.Test;

import de.soderer.network.dns.DnsInformation.Section;
import de.soderer.network.dns.DnsInformation.SectionType;

/**
 * Tests of {@link DnsInformationCollector} with a local test server. The names end with ".invalid", which is
 * never resolved by the operating system (RFC 6761).
 */
@SuppressWarnings("static-method")
public class DnsInformationCollectorTest {
	private static DnsInformation collect(final TestDnsServer server, final String url) throws Exception {
		return new DnsInformationCollector(new DnsClient(List.of(server.getAddress()))).collect(url);
	}

	private static List<String> format(final Section section) {
		return section.records().stream().map(dnsRecord -> dnsRecord.name() + " " + dnsRecord.getTypeName() + " " + dnsRecord.value()).toList();
	}

	private static List<SectionType> getSectionTypes(final DnsInformation information) {
		return information.sections().stream().map(Section::type).toList();
	}

	@Test
	public void testHostWithinZone() throws Exception {
		try (TestDnsServer server = new TestDnsServer()) {
			server.add("www.example.invalid", DnsRecordType.A, bytes(192, 0, 2, 1))
				.add("www.example.invalid", DnsRecordType.AAAA, shorts(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))
				.fail("www.example.invalid", DnsRecordType.CAA, DnsResponse.SERVER_FAILURE)
				.add("_8443._tcp.www.example.invalid", DnsRecordType.TLSA, bytes(3, 1, 1, 0xAB))
				.add("example.invalid", DnsRecordType.SOA, TestDnsServer.soa())
				.add("example.invalid", DnsRecordType.DNSKEY, shorts(257), bytes(3, 13, 1))
				.add("example.invalid", DnsRecordType.MX, shorts(10), name("mail.example.invalid"))
				.add("_dmarc.example.invalid", DnsRecordType.TXT, text("v=DMARC1; p=reject"))
				.add("1.2.0.192.in-addr.arpa", DnsRecordType.PTR, name("server.example.invalid"));
			server.zone = "example.invalid";
			server.authenticated = true;
			final DnsInformation information = collect(server, "https://user:pw@www.example.invalid:8443/path?x=a@b:c");

			assertEquals("www.example.invalid", information.host());
			assertEquals("www.example.invalid", information.queriedName());
			assertEquals(List.of(server.getAddress()), information.dnsServers());
			assertTrue(information.authenticated());
			assertNull(information.errorMessage());
			assertTrue(information.durationMillis() >= 0);
			assertTrue(information.isHostFound());
			assertEquals("192.0.2.1", information.getFirstIpAddress());
			assertEquals(List.of(SectionType.HOST, SectionType.ZONE, SectionType.MAIL_POLICIES, SectionType.REVERSE), getSectionTypes(information));

			final Section hostSection = information.sections().get(0);
			assertFalse(hostSection.nonExistent());
			assertEquals(List.of("www.example.invalid A 192.0.2.1", "www.example.invalid AAAA 2001:db8::1", "_8443._tcp.www.example.invalid TLSA 3 1 1 AB"), format(hostSection));
			assertTrue(hostSection.emptyQueries().contains("MX"));
			assertEquals("SERVFAIL", hostSection.failedQueries().get("CAA"));

			final Section zoneSection = information.sections().get(1);
			assertEquals("example.invalid", zoneSection.name());
			assertTrue(format(zoneSection).contains("example.invalid MX 10 mail.example.invalid"));

			assertEquals(List.of("_dmarc.example.invalid TXT \"v=DMARC1; p=reject\""), format(information.sections().get(2)));
			assertTrue(information.sections().get(2).emptyQueries().contains("TXT _mta-sts.example.invalid"));

			assertEquals(List.of("1.2.0.192.in-addr.arpa PTR server.example.invalid"), format(information.sections().get(3)));
			assertEquals(List.of("PTR 2001:db8::1"), information.sections().get(3).emptyQueries());
		}
	}

	@Test
	public void testAliasIsNotRepeated() throws Exception {
		try (TestDnsServer server = new TestDnsServer()) {
			server.add("www.example.invalid", DnsRecordType.CNAME, name("cdn.other.invalid"))
				.add("example.invalid", DnsRecordType.SOA, TestDnsServer.soa());
			final DnsInformation information = collect(server, "www.example.invalid");
			assertEquals(List.of("www.example.invalid CNAME cdn.other.invalid"), format(information.sections().get(0)));
			// The zone is the one of the alias, not the one of its target
			assertEquals("example.invalid", information.sections().get(1).name());
			assertNull(information.getFirstIpAddress());
			assertTrue(information.isHostFound());
			assertFalse(information.authenticated());
		}
	}

	@Test
	public void testZoneItself() throws Exception {
		try (TestDnsServer server = new TestDnsServer()) {
			server.add("example.invalid", DnsRecordType.SOA, TestDnsServer.soa());
			// The flag alone is not sufficient, because the zone is not signed
			server.authenticated = true;
			final DnsInformation information = collect(server, "example.invalid.");
			assertEquals(List.of(SectionType.HOST, SectionType.MAIL_POLICIES), getSectionTypes(information));
			assertFalse(information.authenticated());
		}
	}

	@Test
	public void testUnknownHost() throws Exception {
		try (TestDnsServer server = new TestDnsServer()) {
			server.zone = "invalid";
			final DnsInformation information = collect(server, "http://unknown.invalid");
			assertEquals(List.of(SectionType.HOST), getSectionTypes(information));
			assertTrue(information.sections().get(0).nonExistent());
			assertFalse(information.isHostFound());
			assertTrue(information.systemAddresses().isEmpty());

			server.zone = null;
			assertEquals(List.of(SectionType.HOST), getSectionTypes(collect(server, "unknown.invalid")));
		}
	}

	@Test
	public void testIpAddress() throws Exception {
		try (TestDnsServer server = new TestDnsServer()) {
			server.add("1.2.0.192.in-addr.arpa", DnsRecordType.PTR, name("server.example.invalid"));
			final DnsInformation information = collect(server, "http://192.0.2.1:8080/");
			assertEquals(List.of(SectionType.REVERSE), getSectionTypes(information));
			assertTrue(information.isHostFound());
			assertFalse(collect(server, "https://[2001:db8::1]:8443/").isHostFound());
		}
	}

	@Test
	public void testSystemAddresses() throws Exception {
		try (TestDnsServer server = new TestDnsServer()) {
			final DnsInformation information = collect(server, "localhost");
			assertFalse(information.systemAddresses().isEmpty());
			assertEquals(information.systemAddresses().get(0), information.getFirstIpAddress());
			assertTrue(information.isHostFound());
		}
	}

	@Test
	public void testNoDnsServerReachable() throws Exception {
		try (TestDnsServer server = new TestDnsServer()) {
			server.mode = TestDnsServer.Mode.SILENT;
			final DnsClient dnsClient = new DnsClient(List.of(server.getAddress())).withTimeoutMillis(100);
			for (final String host : List.of("localhost", "192.0.2.1")) {
				final DnsInformation information = new DnsInformationCollector(dnsClient).withFinalResolverDetection(true).collect(host);
				assertNotNull(information.errorMessage());
				assertNull(information.answeringDnsServer());
				assertNull(information.finalResolver());
				assertTrue(information.sections().isEmpty());
				assertFalse(information.isHostFound());
			}
		}
	}

	@Test
	public void testSingleQueryTimeout() throws Exception {
		try (TestDnsServer server = new TestDnsServer()) {
			server.add("example.invalid", DnsRecordType.SOA, TestDnsServer.soa());
			final DnsClient dnsClient = new DnsClient(List.of(server.getAddress())) {
				@Override
				public DnsResponse query(final String name, final DnsRecordType type) throws IOException {
					if (type == DnsRecordType.HTTPS) {
						throw new IOException("Timeout");
					}
					return super.query(name, type);
				}
			};
			assertEquals("Timeout", new DnsInformationCollector(dnsClient).collect("example.invalid").sections().get(0).failedQueries().get("HTTPS"));
		}
	}

	@Test
	public void testFinalResolver() throws Exception {
		try (TestDnsServer server = new TestDnsServer()) {
			server.add("example.invalid", DnsRecordType.SOA, TestDnsServer.soa())
				.add(DnsResolverFinder.AKAMAI_NAME, DnsRecordType.A, bytes(192, 0, 2, 53));
			final DnsInformationCollector collector = new DnsInformationCollector(new DnsClient(List.of(server.getAddress())));
			assertFalse(collector.isFinalResolverDetection());
			// Not requested, so no foreign service may be asked
			final DnsInformation informationWithoutResolver = collector.collect("example.invalid");
			assertNull(informationWithoutResolver.finalResolver());
			assertEquals(server.getAddress(), informationWithoutResolver.answeringDnsServer());

			collector.withFinalResolverDetection(true);
			assertTrue(collector.isFinalResolverDetection());
			for (final String host : List.of("example.invalid", "192.0.2.1")) {
				final DnsInformation information = collector.collect(host);
				assertEquals(new DnsResolver("192.0.2.53", null), information.finalResolver());
				assertEquals(server.getAddress(), information.answeringDnsServer());
			}
		}
	}

	@Test
	public void testAnsweringDnsServer() throws Exception {
		try (TestDnsServer refusingServer = new TestDnsServer(); TestDnsServer server = new TestDnsServer()) {
			refusingServer.mode = TestDnsServer.Mode.REFUSE;
			server.add("example.invalid", DnsRecordType.SOA, TestDnsServer.soa())
				.add(DnsResolverFinder.AKAMAI_NAME, DnsRecordType.A, bytes(192, 0, 2, 53));
			final DnsClient dnsClient = new DnsClient(List.of(refusingServer.getAddress(), server.getAddress()));
			final DnsInformation information = new DnsInformationCollector(dnsClient).withFinalResolverDetection(true).collect("example.invalid");
			assertEquals(server.getAddress(), information.answeringDnsServer());
			assertEquals("192.0.2.53", information.finalResolver().ipAddress());
		}
	}

	@Test
	public void testCompleteShortName() {
		assertEquals("server1.example.lan", DnsInformationCollector.completeShortName("Server1", "server1.example.lan"));
		assertEquals("server2", DnsInformationCollector.completeShortName("server2", "server1.example.lan"));
	}

	@Test
	public void testParseHostAndPort() {
		assertHost("example.com", -1, "example.com");
		assertHost("example.com", -1, " https://example.com ");
		assertHost("example.com", 81, "HTTP://example.com:81#x");
		assertHost("example.com", -1, "https://example.com:/x");
		assertHost("example.com", -1, "example.com?x=http://other.com");
		assertHost("my_host.example.com", -1, "https://my_host.example.com/with blank/${rnd:UUID}");
		assertHost("m\u00FCnchen.de", -1, "https://m\u00FCnchen.de/");
		assertHost("192.0.2.1", 8080, "192.0.2.1:8080");
		assertHost("2001:db8::1", -1, "2001:db8::1");
		assertHost("2001:db8::1", 8443, "https://[2001:db8::1]:8443/");
		// Like in a browser, everything before the last "@" is login data
		assertHost("real.com", -1, "https://fake.com@real.com/");
	}

	@Test
	public void testGetHost() {
		assertEquals("example.com", DnsInformationCollector.getHost("https://example.com:81/path"));
		assertEquals("example.com", DnsInformationCollector.getHost("user@example.com"));
	}

	private static void assertHost(final String expectedHost, final int expectedPort, final String url) {
		assertEquals(new DnsInformationCollector.HostAndPort(expectedHost, expectedPort), DnsInformationCollector.parseHostAndPort(url));
	}

	@Test
	public void testInvalidHosts() {
		for (final String url : new String[] { null, "", " ", "https://", "https:///path", "https://[::1", "https://[::1]x", "https://a.de:port", "https://a..de", "https://${host}/",
				"https://-a.de", "https://a b.de", "a".repeat(64) + ".de", ("a".repeat(60) + ".").repeat(5) + "de" }) {
			assertThrows(IllegalArgumentException.class, () -> DnsInformationCollector.parseHostAndPort(url), "URL: " + url);
		}
	}

	@Test
	public void testReverseNames() {
		assertEquals("1.0.168.192.in-addr.arpa", DnsInformationCollector.getReverseName("192.168.0.1"));
		assertEquals("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", DnsInformationCollector.getReverseName("2001:db8::1"));
		assertThrows(IllegalArgumentException.class, () -> DnsInformationCollector.getReverseName("example.com"));
		assertThrows(IllegalArgumentException.class, () -> DnsInformationCollector.getReverseName(null));
	}
}
