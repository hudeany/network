package de.soderer.network.dns;

import static de.soderer.network.dns.TestDnsServer.bytes;
import static de.soderer.network.dns.TestDnsServer.name;
import static de.soderer.network.dns.TestDnsServer.text;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * Tests of {@link DnsResolverFinder} with a local test server.
 */
@SuppressWarnings("static-method")
public class DnsResolverFinderTest {
	private static DnsResolver find(final TestDnsServer server) throws Exception {
		return new DnsResolverFinder(new DnsClient(List.of(server.getAddress())).withTimeoutMillis(100)).find();
	}

	@Test
	public void testAkamai() throws Exception {
		try (TestDnsServer server = new TestDnsServer()) {
			server.add(DnsResolverFinder.AKAMAI_NAME, DnsRecordType.A, bytes(192, 0, 2, 53))
				.add(DnsResolverFinder.GOOGLE_NAME, DnsRecordType.TXT, text("192.0.2.54"))
				.add("53.2.0.192.in-addr.arpa", DnsRecordType.PTR, name("resolver.example.net"));
			assertEquals(new DnsResolver("192.0.2.53", "resolver.example.net"), find(server));
			// Google is only asked if necessary
			assertEquals(2, server.getUdpQueryCount());
		}
	}

	@Test
	public void testGoogle() throws Exception {
		try (TestDnsServer server = new TestDnsServer()) {
			// Akamai is blocked by a DNS filter, and Google also reports the network of the client
			server.add(DnsResolverFinder.AKAMAI_NAME, DnsRecordType.A, bytes(0, 0, 0, 0))
				.add(DnsResolverFinder.GOOGLE_NAME, DnsRecordType.TXT, text("edns0-client-subnet 198.51.100.0/24"))
				.add(DnsResolverFinder.GOOGLE_NAME, DnsRecordType.TXT, text("2001:db8::53"));
			assertEquals(new DnsResolver("2001:db8::53", null), find(server));
		}
	}

	@Test
	public void testNotAvailable() throws Exception {
		try (TestDnsServer server = new TestDnsServer()) {
			for (final TestDnsServer.Mode mode : List.of(TestDnsServer.Mode.NORMAL, TestDnsServer.Mode.REFUSE, TestDnsServer.Mode.SILENT)) {
				server.mode = mode;
				assertNull(find(server));
			}
		}
	}

	@Test
	public void testIsPublicIpAddress() {
		for (final String address : List.of("192.0.2.53", "2001:db8::53")) {
			assertTrue(DnsResolverFinder.isPublicIpAddress(address), address);
		}
		for (final String address : List.of("", "example.com", "0.0.0.0", "127.0.0.1", "10.0.0.1", "192.168.0.1", "169.254.0.1", "224.0.0.1", "::", "::1", "fe80::1", "fd00::1")) {
			assertFalse(DnsResolverFinder.isPublicIpAddress(address), address);
		}
	}
}
